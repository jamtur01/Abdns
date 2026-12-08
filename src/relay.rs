//! Relais DNS local (UDP et TCP) : chaque requête va au client DoH (chiffré) ou, en dernier
//! recours, au DNS du réseau. Le choix est fait par la garde, jamais requête par requête :
//! un SERVFAIL (signature DNSSEC cassée, par exemple) ne fait pas basculer en clair.
//! Les noms du réseau local (`nas.lan`, inverse de 192.168.x.x…) vont toujours au DNS du
//! réseau, sans être signalés.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::doh::Resolver;
use crate::{dns, logbook};

/// Requêtes ou connexions traitées en même temps ; au-delà, les nouvelles sont ignorées
/// (le client réessaie).
const MAX_ACTIVE: usize = 256;
/// Taille du lot pour les notifications. Le journal couvre aussi les noms en excès.
const MAX_PENDING: usize = 1000;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(2);

/// Le réseau vu par le relais, tenu à jour par la garde.
#[derive(Default, Clone)]
pub struct Lan {
    pub servers: Vec<SocketAddr>,
    pub domains: Vec<String>,
    pub label: String,
    pub local_mode: bool,
}

pub struct Clear {
    pub path: PathBuf,
    pub names: Vec<String>,
    pub omitted: usize,
}

pub struct Shared {
    /// Remplacé à chaud quand la configuration change.
    pub resolver: RwLock<Arc<Resolver>>,
    pub lan: RwLock<Lan>,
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
    Encrypted,
    Network(Lan, Option<String>),
    Unavailable,
}

impl Shared {
    pub fn new(resolver: Resolver, clear_log: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            resolver: RwLock::new(Arc::new(resolver)),
            lan: RwLock::new(Lan::default()),
            clear: Mutex::new(Clear { path: clear_log, names: Vec::new(), omitted: 0 }),
            active: AtomicUsize::new(0),
        })
    }

    pub fn resolver(&self) -> Arc<Resolver> {
        self.resolver.read().map(|r| r.clone()).expect("resolver lock")
    }

    fn slot(self: &Arc<Self>) -> Option<Slot> {
        if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_ACTIVE {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(self.clone()))
    }

    fn route(&self, query: &[u8]) -> Route {
        let lan = self.lan.read().map(|l| l.clone()).unwrap_or_default();
        let Some(name) = dns::question(query) else { return Route::Unavailable };
        if dns::is_local(&name, None) || lan.domains.iter().any(|domain| dns::is_local(&name, Some(domain))) {
            return if lan.servers.is_empty() { Route::Unavailable } else { Route::Network(lan, None) };
        }
        if lan.local_mode && !lan.servers.is_empty() {
            return Route::Network(lan, Some(name));
        }
        Route::Encrypted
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

    fn resolve(&self, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        match self.route(query) {
            Route::Encrypted => self.resolver().resolve(query),
            Route::Network(lan, name) => lan.servers.into_iter().find_map(|server| {
                exchange_with(server, query, tcp, NETWORK_TIMEOUT, || {
                    if let Some(name) = &name {
                        self.record_clear(&lan.label, name);
                    }
                })
                .ok()
            }),
            Route::Unavailable => None,
        }
    }
}

pub fn exchange(server: SocketAddr, query: &[u8], tcp: bool, timeout: Duration) -> Result<Vec<u8>> {
    exchange_with(server, query, tcp, timeout, || {})
}

fn exchange_with(server: SocketAddr, query: &[u8], tcp: bool, timeout: Duration, sent: impl FnOnce()) -> Result<Vec<u8>> {
    if tcp { exchange_tcp(server, query, timeout, sent) } else { exchange_udp(server, query, timeout, sent) }
}

fn exchange_udp(server: SocketAddr, query: &[u8], timeout: Duration, sent: impl FnOnce()) -> Result<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = UdpSocket::bind(local)?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.send(query)?;
    sent();
    let mut buf = vec![0; 65_535];
    loop {
        let n = socket.recv(&mut buf).with_context(|| format!("{server} did not answer"))?;
        // Réponse d'une autre requête : ignorée (protection contre les réponses forgées).
        if n >= 12 && dns::id(&buf[..n]) == dns::id(query) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0; 2];
    stream.read_exact(&mut len)?;
    let mut msg = vec![0; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut msg)?;
    Ok(msg)
}

fn write_frame(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(msg.len()).map_err(|_| std::io::Error::other("message too long"))?;
    let mut frame = Vec::with_capacity(msg.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(msg);
    stream.write_all(&frame)
}

fn exchange_tcp(server: SocketAddr, query: &[u8], timeout: Duration, sent: impl FnOnce()) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write_frame(&mut stream, query)?;
    sent();
    let reply = read_frame(&mut stream)?;
    anyhow::ensure!(dns::id(&reply) == dns::id(query), "{server}: unexpected id");
    Ok(reply)
}

fn spawn_worker(work: impl FnOnce() + Send + 'static) {
    if let Err(error) = thread::Builder::new().spawn(work) {
        logbook::log(&format!("cannot start DNS worker: {error}"));
    }
}

fn serve_udp(socket: UdpSocket, shared: Arc<Shared>) {
    let socket = Arc::new(socket);
    let mut buf = vec![0; 65_535];
    loop {
        let Ok((n, client)) = socket.recv_from(&mut buf) else { continue };
        if n < 12 {
            continue;
        }
        let Some(slot) = shared.slot() else { continue };
        let query = buf[..n].to_vec();
        let (socket, shared) = (socket.clone(), shared.clone());
        spawn_worker(move || {
            let _slot = slot;
            let reply = shared.resolve(&query, false).or_else(|| dns::servfail(&query));
            // Réponse DoH plus grande que ce que le client accepte en UDP : il repassera en TCP.
            let reply = reply.and_then(|r| if r.len() > dns::udp_limit(&query) { dns::truncated(&r) } else { Some(r) });
            if let Some(reply) = reply {
                socket.send_to(&reply, client).ok();
            }
        });
    }
}

fn serve_tcp(listener: TcpListener, shared: Arc<Shared>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let Some(slot) = shared.slot() else { continue };
        let shared = shared.clone();
        spawn_worker(move || {
            let _slot = slot;
            let timeout = Some(Duration::from_secs(10));
            if stream.set_read_timeout(timeout).and_then(|()| stream.set_write_timeout(timeout)).is_err() {
                return;
            }
            while let Ok(query) = read_frame(&mut stream) {
                let Some(reply) = shared.resolve(&query, true).or_else(|| dns::servfail(&query)) else { return };
                if write_frame(&mut stream, &reply).is_err() {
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
        let udp = UdpSocket::bind(addr).with_context(|| format!("cannot listen on UDP {addr}"))?;
        let tcp = TcpListener::bind(addr).with_context(|| format!("cannot listen on TCP {addr}"))?;
        sockets.push((udp, tcp));
    }
    for (udp, tcp) in sockets {
        let (a, b) = (shared.clone(), shared.clone());
        thread::spawn(move || serve_udp(udp, a));
        thread::spawn(move || serve_tcp(tcp, b));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn shared(local_mode: bool, lan: bool) -> Arc<Shared> {
        let config = Config::parse(include_str!("../config.example.toml")).unwrap();
        let shared = Shared::new(Resolver::new(&config).unwrap(), config.clear_log.clone());
        shared.lan.write().unwrap().local_mode = local_mode;
        if lan {
            *shared.lan.write().unwrap() = Lan {
                servers: vec![SocketAddr::from(([192, 168, 1, 1], 53))],
                domains: vec!["home".into(), "office.example".into()],
                local_mode,
                ..Lan::default()
            };
        }
        shared
    }

    fn network(route: Route) -> Option<Vec<SocketAddr>> {
        match route {
            Route::Encrypted | Route::Unavailable => None,
            Route::Network(lan, _) => Some(lan.servers),
        }
    }

    #[test]
    fn routing() {
        let lan = Some(vec![SocketAddr::from(([192, 168, 1, 1], 53))]);
        let encrypted = shared(false, true);
        assert_eq!(network(encrypted.route(&dns::query(1, "example.com", 1))), None);
        assert_eq!(network(encrypted.route(&dns::query(1, "12.1.168.192.in-addr.arpa", 12))), lan);
        assert_eq!(network(encrypted.route(&dns::query(1, "nas.home", 1))), lan);
        assert_eq!(network(encrypted.route(&dns::query(1, "nas.office.example", 1))), lan);
        assert!(encrypted.clear.lock().unwrap().names.is_empty());

        let local = shared(true, true);
        assert_eq!(network(local.route(&dns::query(1, "example.com", 1))), lan);
        assert_eq!(network(local.route(&dns::query(1, "printer.local", 1))), lan);
        assert!(local.clear.lock().unwrap().names.is_empty());
    }

    #[test]
    fn local_names_fail_closed_without_network_dns() {
        let shared = shared(true, false);
        assert!(matches!(shared.route(&dns::query(1, "nas.lan", 1)), Route::Unavailable));
        assert!(matches!(shared.route(&dns::query(1, "example.com", 1)), Route::Encrypted));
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
    fn tcp_framing_and_identifier_check() {
        for (answer_id_xor, ok) in [(0, true), (1, false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut msg = read_frame(&mut stream).unwrap();
                msg[0] ^= answer_id_xor;
                write_frame(&mut stream, &msg).unwrap();
            });
            let query = dns::query(0x0a0b, "example.com", 1);
            assert_eq!(exchange(addr, &query, true, Duration::from_secs(2)).is_ok(), ok);
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_mode_relays_to_the_network_dns_and_reports_only_foreign_names() {
        let shared = shared(true, false);
        *shared.lan.write().unwrap() = Lan {
            servers: vec![fake_network_dns(false)],
            domains: vec!["home".into(), "office.example".into()],
            local_mode: true,
            ..Lan::default()
        };
        let log = std::env::temp_dir().join(format!("abdns-clear-{}.log", std::process::id()));
        use std::os::unix::fs::PermissionsExt;
        let rotated = log.with_extension("log.1");
        std::fs::write(&rotated, "").unwrap();
        std::fs::set_permissions(&rotated, std::fs::Permissions::from_mode(0o644)).unwrap();
        logbook::prepare_clear_log(&log).unwrap();
        assert_eq!(std::fs::metadata(&rotated).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(rotated).unwrap();
        shared.clear.lock().unwrap().path.clone_from(&log);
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
        };
        ask(1, "example.com");
        ask(2, "nas.home");
        ask(3, "printer.local");
        {
            let mut clear = shared.clear.lock().unwrap();
            assert_eq!(clear.names, vec!["example.com".to_owned()]);
            clear.names.resize(MAX_PENDING, "example.com".to_owned());
        }
        ask(4, "overflow.example");
        assert_eq!(shared.clear.lock().unwrap().omitted, 1);
        let names = std::fs::read_to_string(&log).unwrap();
        assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(&log).unwrap();
        assert!(names.lines().any(|line| line.ends_with(" example.com")));
        assert!(names.lines().any(|line| line.ends_with(" overflow.example")));
        assert!(!names.contains("nas.home") && !names.contains("printer.local"));
    }

    #[test]
    fn encrypted_failure_answers_servfail_without_leaking() {
        // Mode chiffré, serveur DoH injoignable : SERVFAIL au client, rien en clair.
        let dead = Config::parse("[[server]]\nname = \"dead\"\nurl = \"https://127.0.0.1:9/dns-query\"\n").unwrap();
        let shared = Shared::new(Resolver::new(&dead).unwrap(), dead.clear_log.clone());
        *shared.lan.write().unwrap() = Lan { servers: vec![SocketAddr::from(([192, 0, 2, 1], 53))], ..Lan::default() };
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
