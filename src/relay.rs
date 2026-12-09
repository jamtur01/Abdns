//! Relais DNS local (UDP et TCP) : chaque requête va au client DoH (chiffré) ou, en dernier
//! recours, au DNS du réseau. Le choix est fait par la garde, jamais requête par requête :
//! un SERVFAIL (signature DNSSEC cassée, par exemple) ne fait pas basculer en clair.
//! Les noms du réseau local (`nas.lan`, inverse de 192.168.x.x…) vont toujours au DNS du
//! réseau, sans être signalés.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::doh::Resolver;
use crate::{dns, logbook, read, rt};

/// Requêtes ou connexions traitées en même temps ; au-delà, les nouvelles sont ignorées
/// (le client réessaie).
const MAX_ACTIVE: usize = 256;
/// Taille du lot pour les notifications. Le journal couvre aussi les noms en excès.
const MAX_PENDING: usize = 1000;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_IDLE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
pub struct PortalDeadline {
    monotonic: Instant,
    wall: SystemTime,
}

impl PortalDeadline {
    pub fn after(duration: Duration) -> Self {
        Self { monotonic: Instant::now() + duration, wall: SystemTime::now() + duration }
    }

    pub fn remaining(self) -> Duration {
        // The wall clock also counts a suspend on platforms whose monotonic clock pauses.
        self.monotonic.saturating_duration_since(Instant::now()).min(self.wall.duration_since(SystemTime::now()).unwrap_or_default())
    }
}

/// Le réseau vu par le relais, tenu à jour par la garde.
#[derive(Default, Clone)]
pub struct Lan {
    pub gateway: Option<IpAddr>,
    pub dhcp_domain: Option<String>,
    pub servers: Vec<SocketAddr>,
    pub domains: Vec<String>,
    pub label: String,
    pub local_until: Option<PortalDeadline>,
}

pub struct Clear {
    pub path: PathBuf,
    pub names: Vec<String>,
    pub omitted: usize,
}

pub struct Shared {
    /// Remplacé à chaud quand la configuration change.
    pub resolver: RwLock<Arc<Resolver>>,
    pub lan: RwLock<Arc<Lan>>,
    /// Domaines demandés en clair depuis le dernier relevé.
    pub clear: Mutex<Clear>,
    active: AtomicUsize,
}

struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

enum Route {
    Blocked,
    Private { suffix: String, resolver: Option<SocketAddr> },
    Encrypted,
    Network(Arc<Lan>, Option<String>),
}

impl Shared {
    pub fn new(resolver: Resolver, clear_log: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            resolver: RwLock::new(Arc::new(resolver)),
            lan: RwLock::new(Arc::default()),
            clear: Mutex::new(Clear { path: clear_log, names: Vec::new(), omitted: 0 }),
            active: AtomicUsize::new(0),
        })
    }

    pub fn resolver(&self) -> Arc<Resolver> {
        read(&self.resolver).clone()
    }

    fn slot(self: &Arc<Self>) -> Option<Slot> {
        if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_ACTIVE {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(self.clone()))
    }

    fn route(&self, name: &str, resolver: &Resolver) -> Route {
        if resolver.blocks(name) {
            return Route::Blocked;
        }
        let lan = read(&self.lan).clone();
        if let Some(zone) = resolver.private_zone(name) {
            let on_network = lan.gateway == Some(zone.gateway)
                && lan.dhcp_domain.as_ref().is_some_and(|domain| domain.eq_ignore_ascii_case(&zone.network_domain));
            return Route::Private { suffix: zone.suffix.clone(), resolver: on_network.then_some(zone.resolver) };
        }
        if dns::is_local(name, None) || lan.domains.iter().any(|domain| dns::is_local(name, Some(domain))) {
            return Route::Network(lan, None);
        }
        if lan.local_until.is_some_and(|until| !until.remaining().is_zero()) && !lan.servers.is_empty() {
            return Route::Network(lan, Some(name.to_owned()));
        }
        Route::Encrypted
    }

    pub(crate) fn explain(&self, name: &str) -> serde_json::Value {
        use serde_json::json;

        match self.route(name, &self.resolver()) {
            Route::Blocked => json!({ "route": "blocked" }),
            Route::Private { suffix, resolver } => {
                json!({ "route": "private", "suffix": suffix, "resolver": resolver })
            }
            Route::Network(lan, None) => json!({ "route": "local", "resolvers": lan.servers }),
            Route::Network(lan, Some(_)) => json!({ "route": "portal", "resolvers": lan.servers }),
            Route::Encrypted => json!({ "route": "encrypted" }),
        }
    }

    fn record_clear(&self, network: &str, name: &str) {
        if let Ok(mut clear) = self.clear.lock() {
            logbook::clear_name(&clear.path, network, name);
            if clear.names.len() < MAX_PENDING {
                clear.names.push(name.to_owned());
            } else {
                clear.omitted += 1;
            }
        }
    }

    async fn resolve(self: &Arc<Self>, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let name = dns::question(query)?;
        let resolver = self.resolver();
        self.answer(self.route(&name, &resolver), &resolver, query, tcp).await
    }

    async fn answer(self: &Arc<Self>, route: Route, resolver: &Resolver, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        match route {
            Route::Blocked => dns::blocked(query),
            Route::Private { resolver, .. } => exchange_with(resolver?, query, tcp, NETWORK_TIMEOUT, || {}).await.ok(),
            Route::Encrypted => resolver.resolve(query).await,
            Route::Network(lan, name) => {
                for &server in &lan.servers {
                    let mut logged = None;
                    let reply = exchange_with(server, query, tcp, NETWORK_TIMEOUT, || {
                        if let Some(name) = &name {
                            let (shared, lan, name) = (self.clone(), lan.clone(), name.clone());
                            logged = Some(tokio::task::spawn_blocking(move || shared.record_clear(&lan.label, &name)));
                        }
                    })
                    .await;
                    if let Some(logged) = logged
                        && let Err(error) = logged.await
                    {
                        logbook::log(&format!("cannot record plaintext query: {error}"));
                    }
                    if let Ok(reply) = reply {
                        return Some(reply);
                    }
                }
                None
            }
        }
    }
}

/// Requête au DNS du réseau, depuis un fil hors du runtime (garde, tests).
pub fn exchange(server: SocketAddr, query: &[u8], tcp: bool, limit: Duration) -> Result<Vec<u8>> {
    rt::block_on(exchange_with(server, query, tcp, limit, || {}))
}

async fn exchange_with(server: SocketAddr, query: &[u8], tcp: bool, limit: Duration, sent: impl FnOnce()) -> Result<Vec<u8>> {
    let reply =
        if tcp { timeout(limit, exchange_tcp(server, query, sent)).await } else { timeout(limit, exchange_udp(server, query, sent)).await };
    reply.map_err(|_| anyhow!("{server} did not answer"))?
}

async fn exchange_udp(server: SocketAddr, query: &[u8], sent: impl FnOnce()) -> Result<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    let id = dns::id(query).context("missing DNS query ID")?;
    socket.send(query).await?;
    sent();
    let mut buf = vec![0; 65_535];
    loop {
        let n = socket.recv(&mut buf).await.with_context(|| format!("{server} did not answer"))?;
        // Réponse d'une autre requête : ignorée (protection contre les réponses forgées).
        if dns::valid_response(query, &buf[..n], id) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let len = stream.read_u16().await?;
    let mut msg = vec![0; usize::from(len)];
    stream.read_exact(&mut msg).await?;
    Ok(msg)
}

async fn write_frame(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(msg.len()).map_err(|_| std::io::Error::other("message too long"))?;
    let mut frame = Vec::with_capacity(msg.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(msg);
    stream.write_all(&frame).await
}

async fn exchange_tcp(server: SocketAddr, query: &[u8], sent: impl FnOnce()) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server).await?;
    let id = dns::id(query).context("missing DNS query ID")?;
    write_frame(&mut stream, query).await?;
    sent();
    let reply = read_frame(&mut stream).await?;
    ensure!(dns::valid_response(query, &reply, id), "{server}: invalid DNS response");
    Ok(reply)
}

async fn serve_udp(socket: UdpSocket, shared: Arc<Shared>) {
    let socket = Arc::new(socket);
    let mut buf = vec![0; 65_535];
    loop {
        let Ok((n, client)) = socket.recv_from(&mut buf).await else { continue };
        if n < 12 {
            continue;
        }
        let query = &buf[..n];
        let Some(name) = dns::question(query) else {
            if let Some(reply) = dns::servfail(query) {
                socket.send_to(&reply, client).await.ok();
            }
            continue;
        };
        let resolver = shared.resolver();
        let route = shared.route(&name, &resolver);
        // Déjà en cache : réponse tout de suite, sans tâche.
        if let Route::Encrypted = route
            && let Some(reply) = resolver.from_cache(query)
            && reply.len() <= dns::udp_limit(query)
        {
            socket.send_to(&reply, client).await.ok();
            continue;
        }
        let Some(slot) = shared.slot() else { continue };
        let (socket, query) = (socket.clone(), query.to_vec());
        tokio::spawn(async move {
            let reply = slot.0.answer(route, &resolver, &query, false).await.or_else(|| dns::servfail(&query));
            // Réponse DoH plus grande que ce que le client accepte en UDP : il repassera en TCP.
            let reply = reply.and_then(|r| if r.len() > dns::udp_limit(&query) { dns::truncated(&r) } else { Some(r) });
            if let Some(reply) = reply {
                socket.send_to(&reply, client).await.ok();
            }
        });
    }
}

async fn serve_tcp(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else { continue };
        let Some(slot) = shared.slot() else { continue };
        tokio::spawn(async move {
            while let Ok(Ok(query)) = timeout(TCP_IDLE, read_frame(&mut stream)).await {
                let Some(reply) = slot.0.resolve(&query, true).await.or_else(|| dns::servfail(&query)) else { return };
                if !matches!(timeout(TCP_IDLE, write_frame(&mut stream, &reply)).await, Ok(Ok(()))) {
                    return;
                }
            }
        });
    }
}

/// Ouvre toutes les adresses d'écoute avant de rendre la main : une adresse prise fait
/// échouer le démarrage (le DNS du réseau est alors remis).
pub fn start(addresses: &[SocketAddr], shared: &Arc<Shared>) -> Result<()> {
    let mut sockets = Vec::new();
    for &addr in addresses {
        let udp = std::net::UdpSocket::bind(addr).with_context(|| format!("cannot listen on UDP {addr}"))?;
        let tcp = std::net::TcpListener::bind(addr).with_context(|| format!("cannot listen on TCP {addr}"))?;
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        sockets.push((udp, tcp));
    }
    let _runtime = rt::handle().enter();
    for (udp, tcp) in sockets {
        let (udp, tcp) = (UdpSocket::from_std(udp)?, TcpListener::from_std(tcp)?);
        rt::handle().spawn(serve_udp(udp, shared.clone()));
        rt::handle().spawn(serve_tcp(tcp, shared.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::net::UdpSocket;
    use std::thread;

    fn shared(local_mode: bool, lan: bool) -> Arc<Shared> {
        let config = Config::parse(include_str!("../config.example.toml")).unwrap();
        let shared = Shared::new(Resolver::new(&config).unwrap(), config.clear_log.clone());
        let local_until = local_mode.then(|| PortalDeadline::after(Duration::from_secs(300)));
        Arc::make_mut(&mut shared.lan.write().unwrap()).local_until = local_until;
        if lan {
            *shared.lan.write().unwrap() = Arc::new(Lan {
                servers: vec![SocketAddr::from(([192, 168, 1, 1], 53))],
                domains: vec!["home".into(), "office.example".into()],
                local_until,
                ..Lan::default()
            });
        }
        shared
    }

    fn network(route: Route) -> Option<Vec<SocketAddr>> {
        match route {
            Route::Encrypted | Route::Blocked | Route::Private { .. } => None,
            Route::Network(lan, _) => Some(lan.servers.clone()),
        }
    }

    #[test]
    fn routing() {
        let lan = Some(vec![SocketAddr::from(([192, 168, 1, 1], 53))]);
        let encrypted = shared(false, true);
        assert_eq!(network(encrypted.route("example.com", &encrypted.resolver())), None);
        assert_eq!(network(encrypted.route("12.1.168.192.in-addr.arpa", &encrypted.resolver())), lan);
        assert_eq!(network(encrypted.route("nas.home", &encrypted.resolver())), lan);
        assert_eq!(network(encrypted.route("nas.office.example", &encrypted.resolver())), lan);
        assert!(encrypted.clear.lock().unwrap().names.is_empty());

        let local = shared(true, true);
        assert_eq!(network(local.route("example.com", &local.resolver())), lan);
        assert_eq!(network(local.route("printer.local", &local.resolver())), lan);
        Arc::make_mut(&mut local.lan.write().unwrap()).local_until = Some(PortalDeadline::after(Duration::ZERO));
        assert!(matches!(local.route("example.com", &local.resolver()), Route::Encrypted));
        assert_eq!(network(local.route("printer.local", &local.resolver())), lan);
        assert!(local.clear.lock().unwrap().names.is_empty());
    }

    #[test]
    fn local_names_fail_closed_without_network_dns() {
        let shared = shared(true, false);
        assert!(rt::block_on(shared.resolve(&dns::query(1, "nas.lan", 1), false)).is_none());
        assert!(matches!(shared.route("example.com", &shared.resolver()), Route::Encrypted));
    }

    /// Faux DNS du réseau : répond à chaque requête UDP en la renvoyant avec le bit « réponse ».
    /// Si `forged_first`, envoie d'abord une réponse d'un autre identifiant (NXDOMAIN).
    fn fake_network_dns(forged_first: bool) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0; 512];
            while let Ok((n, client)) = socket.recv_from(&mut buf) {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                if forged_first {
                    let mut forged = reply.clone();
                    forged[1] ^= 0xff;
                    forged[3] = (forged[3] & 0xf0) | dns::NXDOMAIN;
                    socket.send_to(&forged, client).ok();
                }
                socket.send_to(&reply, client).ok();
            }
        });
        addr
    }

    #[test]
    fn private_zone_never_falls_through_to_portal_dns() {
        let mut config = Config::parse(concat!(
            include_str!("../config.example.toml"),
            "\n[[private_zone]]\nsuffix = \"Private.Example.\"\n",
            "resolver = \"192.168.1.1:53\"\ngateway = \"192.168.1.1\"\nnetwork_domain = \"home.arpa\"\n",
        ))
        .unwrap();
        let server = fake_network_dns(false);
        config.private_zone[0].resolver = server;
        let shared = Shared::new(Resolver::new(&config).unwrap(), config.clear_log);
        *shared.lan.write().unwrap() = Arc::new(Lan {
            gateway: Some("192.168.1.1".parse().unwrap()),
            servers: vec![fake_network_dns(false)],
            local_until: Some(PortalDeadline::after(Duration::from_secs(30))),
            ..Lan::default()
        });
        let query = dns::query(7, "nas.private.example", 1);
        assert!(rt::block_on(shared.resolve(&query, false)).is_none());
        Arc::make_mut(&mut shared.lan.write().unwrap()).domains.push("home.arpa".into());
        assert!(rt::block_on(shared.resolve(&query, false)).is_none());
        Arc::make_mut(&mut shared.lan.write().unwrap()).dhcp_domain = Some("home.arpa".into());
        assert_eq!(rt::block_on(shared.resolve(&query, false)).and_then(|reply| dns::rcode(&reply)), Some(0));
        Arc::make_mut(&mut shared.lan.write().unwrap()).gateway = Some("192.168.1.2".parse().unwrap());
        assert!(rt::block_on(shared.resolve(&query, false)).is_none());
    }

    fn free_udp_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    fn forged_answers_are_ignored() {
        let server = fake_network_dns(true);
        let query = dns::query(0x1234, "example.com", 1);
        let reply = exchange(server, &query, false, Duration::from_secs(2)).unwrap();
        assert_eq!(dns::id(&reply), Some(0x1234));
        assert_eq!(dns::rcode(&reply), Some(0), "the forged NXDOMAIN must not be taken");
    }

    #[test]
    fn silent_server_times_out() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let query = dns::query(1, "example.com", 1);
        assert!(exchange(silent.local_addr().unwrap(), &query, false, Duration::from_millis(200)).is_err());
    }

    #[test]
    fn tcp_framing_checks_response_and_identifier() {
        for (answer_id_xor, response, ok) in [(0, true, true), (1, true, false), (0, false, false)] {
            let listener = rt::block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
            let addr = listener.local_addr().unwrap();
            rt::handle().spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut msg = read_frame(&mut stream).await.unwrap();
                msg[0] ^= answer_id_xor;
                msg[2] |= u8::from(response) << 7;
                write_frame(&mut stream, &msg).await.unwrap();
            });
            let query = dns::query(0x0a0b, "example.com", 1);
            assert_eq!(exchange(addr, &query, true, Duration::from_secs(2)).is_ok(), ok);
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_mode_relays_to_the_network_dns_and_reports_only_foreign_names() {
        let shared = shared(true, false);
        *shared.lan.write().unwrap() = Arc::new(Lan {
            servers: vec![fake_network_dns(false)],
            domains: vec!["home".into(), "office.example".into()],
            local_until: Some(PortalDeadline::after(Duration::from_secs(300))),
            ..Lan::default()
        });
        let log = std::env::temp_dir().join(format!("abdns-clear-{}.log", std::process::id()));
        use std::os::unix::fs::PermissionsExt;
        let rotated = log.with_extension("log.1");
        std::fs::write(&rotated, "").unwrap();
        std::fs::set_permissions(&rotated, std::fs::Permissions::from_mode(0o644)).unwrap();
        logbook::prepare_clear_log(&log).unwrap();
        assert_eq!(std::fs::metadata(&rotated).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(rotated).unwrap();
        shared.clear.lock().unwrap().path.clone_from(&log);
        let blocklist = log.with_extension("blocklist");
        std::fs::write(&blocklist, "blocked.example\n").unwrap();
        let mut config = Config::parse(include_str!("../config.example.toml")).unwrap();
        config.blocklist_file = Some(blocklist.clone());
        *shared.resolver.write().unwrap() = Arc::new(Resolver::new(&config).unwrap());
        std::fs::remove_file(blocklist).unwrap();

        let listen = SocketAddr::from(([127, 0, 0, 1], free_udp_port()));
        start(&[listen], &shared).unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let ask = |id: u16, name: &str| {
            client.send_to(&dns::query(id, name, 1), listen).unwrap();
            let mut buf = [0; 512];
            let n = client.recv(&mut buf).expect("the relay answers");
            assert_eq!(dns::id(&buf[..n]), Some(id));
            assert!(buf[2] & 0x80 != 0, "a response");
            dns::rcode(&buf[..n])
        };
        assert_eq!(ask(1, "example.com"), Some(0));
        assert_eq!(ask(2, "nas.home"), Some(0));
        assert_eq!(ask(3, "printer.local"), Some(0));
        assert_eq!(ask(5, "child.blocked.example"), Some(dns::NXDOMAIN));
        {
            let mut clear = shared.clear.lock().unwrap();
            assert_eq!(clear.names, vec!["example.com".to_owned()]);
            clear.names.resize(MAX_PENDING, "example.com".to_owned());
        }
        assert_eq!(ask(4, "overflow.example"), Some(0));
        assert_eq!(shared.clear.lock().unwrap().omitted, 1);
        let names = std::fs::read_to_string(&log).unwrap();
        assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(&log).unwrap();
        assert!(names.lines().any(|line| line.ends_with(" example.com")));
        assert!(names.lines().any(|line| line.ends_with(" overflow.example")));
        assert!(!names.contains("nas.home") && !names.contains("printer.local") && !names.contains("blocked.example"));
    }

    #[test]
    fn encrypted_failure_answers_servfail_without_leaking() {
        // Mode chiffré, serveur DoH injoignable : SERVFAIL au client, rien en clair.
        let dead = Config::parse("[[server]]\nname = \"dead\"\nurl = \"https://127.0.0.1:9/dns-query\"\n").unwrap();
        let shared = Shared::new(Resolver::new(&dead).unwrap(), dead.clear_log.clone());
        *shared.lan.write().unwrap() = Arc::new(Lan { servers: vec![SocketAddr::from(([192, 0, 2, 1], 53))], ..Lan::default() });
        let listen = SocketAddr::from(([127, 0, 0, 1], free_udp_port()));
        start(&[listen], &shared).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        client.send_to(&dns::query(9, "example.com", 1), listen).unwrap();
        let mut buf = [0; 512];
        let n = client.recv(&mut buf).expect("the relay answers");
        assert_eq!((dns::id(&buf[..n]), dns::rcode(&buf[..n])), (Some(9), Some(2)));
        assert!(shared.clear.lock().unwrap().names.is_empty());
    }
}
