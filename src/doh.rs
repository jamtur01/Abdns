//! Client DNS-over-HTTPS (RFC 8484) : serveurs essayés dans l'ordre de la configuration, cache
//! qui respecte les durées de vie, réponse périmée en dernier recours (RFC 8767).
//!
//! Un serveur qui échoue est mis de côté (30 s, puis jusqu'à 5 min) : les requêtes suivantes
//! passent directement au suivant, et la garde le réessaie à chaque contrôle.
//!
//! HTTP/2 (ou HTTP/1.1 si le serveur ne le propose pas) par hyper, sur le runtime d'`rt` : une
//! connexion par serveur, partagée par toutes les requêtes en cours.

use std::collections::HashMap;
use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, CONTENT_TYPE};
use hyper::{Request, Uri};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::{TokioExecutor, TokioTimer};

use crate::blocklist::Blocklist;
use crate::config::{self, Config};
use crate::{dns, lock, logbook, rt};

const MEDIA_TYPE: &str = "application/dns-message";
const QUERY_TIMEOUT: Duration = Duration::from_millis(1750);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Plus grand message DNS possible : au-delà, la réponse n'en est pas une.
const MAX_ANSWER: usize = 65_535;
const DOWN_FIRST: u64 = 30;
const DOWN_MAX: u64 = 300;
const CACHE_MAX: usize = 20_000;
/// Une réponse périmée sert encore jusqu'à un jour si aucun serveur ne répond.
const STALE_FOR: u64 = 86_400;
const STALE_TTL: u32 = 30;
const NONE: usize = usize::MAX;

type Https = Client<HttpsConnector<HttpConnector<Fixed>>, Full<Bytes>>;

/// Adresse d'un serveur nommé, prise dans la configuration : le client HTTPS ne fait jamais de
/// requête DNS (elle partirait en clair, ou reviendrait à abdns lui-même).
#[derive(Clone)]
struct Fixed(Option<IpAddr>);

impl tower_service::Service<Name> for Fixed {
    type Response = std::iter::Once<SocketAddr>;
    type Error = std::io::Error;
    type Future = std::future::Ready<std::io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        // Port 0 : remplacé par celui de l'adresse du serveur.
        std::future::ready(
            self.0.map(|ip| std::iter::once(SocketAddr::new(ip, 0))).ok_or_else(|| std::io::Error::other(format!("no ip for {name}"))),
        )
    }
}

struct Upstream {
    name: String,
    url: Uri,
    ip: Option<IpAddr>,
    client: Mutex<Https>,
}

#[derive(Default, Clone, Copy)]
struct Health {
    failures: u32,
    down_until: u64,
}

struct Entry {
    reply: Vec<u8>,
    stored: u64,
    ttl: u32,
}

pub struct Resolver {
    upstreams: Vec<Upstream>,
    blocklist: Blocklist,
    private_zones: Vec<config::PrivateZone>,
    health: Mutex<Vec<Health>>,
    cache: Mutex<HashMap<Vec<u8>, Entry>>,
    /// Dernier serveur qui a répondu, `NONE` avant la première réponse.
    last: AtomicUsize,
}

fn client(name: &str, ip: Option<IpAddr>) -> Result<Https> {
    let mut http = HttpConnector::new_with_resolver(Fixed(ip));
    http.enforce_http(false);
    http.set_connect_timeout(Some(CONNECT_TIMEOUT));
    http.set_keepalive(Some(Duration::from_secs(30)));
    http.set_nodelay(true);
    // ring : se compile partout (Windows et musl compris) sans outil externe ; certificats
    // vérifiés par le système (trousseau, magasin de Windows, certificats de la distribution).
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_platform_verifier(rustls::crypto::ring::default_provider())
        .with_context(|| format!("{name}: cannot build the TLS client"))?
        .https_only()
        .enable_all_versions()
        .wrap_connector(http);
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_timer(TokioTimer::new())
        .timer(TokioTimer::new())
        .build(https))
}

fn request_failure(error: hyper_util::client::legacy::Error, elapsed: Duration) -> anyhow::Error {
    let connecting = error.is_connect();
    let mut stage = if connecting { "TCP/TLS setup" } else { "HTTPS before response headers" };
    let connect_failures = [ErrorKind::ConnectionRefused, ErrorKind::HostUnreachable, ErrorKind::NetworkUnreachable];
    let mut next_cause = error.source();
    while let Some(cause) = next_cause {
        let io_error = cause.downcast_ref::<io::Error>();
        next_cause = io_error.and_then(io::Error::get_ref).map(|error| error as &dyn Error).or_else(|| cause.source());
        if cause.is::<rustls::Error>() {
            stage = "TLS handshake";
            break;
        }
        if connecting && io_error.is_some_and(|error| connect_failures.contains(&error.kind())) {
            stage = "TCP connection";
        }
    }
    anyhow!("{stage} failed after {} ms", elapsed.as_millis())
}

/// Même réponse, identifiant de la requête du client.
fn with_id(mut reply: Vec<u8>, query: &[u8]) -> Vec<u8> {
    reply[..2].copy_from_slice(&query[..2]);
    reply
}

impl Resolver {
    pub fn new(config: &Config) -> Result<Self> {
        let upstreams = config
            .server
            .iter()
            .map(|s| {
                let url = url::Url::parse(&s.full_url()?).with_context(|| format!("{}: invalid DoH URL", s.name))?;
                let url = url.as_str().parse().with_context(|| format!("{}: invalid DoH URI", s.name))?;
                Ok(Upstream { name: s.name.clone(), url, ip: s.ip, client: Mutex::new(client(&s.name, s.ip)?) })
            })
            .collect::<Result<Vec<_>>>()?;
        let health = Mutex::new(vec![Health::default(); upstreams.len()]);
        let blocklist = Blocklist::read(config.blocklist_file.as_deref())?;
        Ok(Self {
            upstreams,
            blocklist,
            private_zones: config.private_zone.clone(),
            health,
            cache: Mutex::new(HashMap::new()),
            last: AtomicUsize::new(NONE),
        })
    }

    pub(crate) fn private_zone(&self, name: &str) -> Option<&config::PrivateZone> {
        self.private_zones.iter().find(|zone| dns::under_suffix(name, &zone.suffix))
    }

    pub(crate) fn blocks(&self, name: &str) -> bool {
        self.blocklist.blocks(name)
    }

    pub(crate) fn blocked_suffixes(&self) -> usize {
        self.blocklist.len()
    }

    /// Open fresh connections after roaming while retaining cached DNS answers.
    pub(crate) fn reconnect(&self) -> Result<()> {
        let clients = self.upstreams.iter().map(|server| client(&server.name, server.ip)).collect::<Result<Vec<_>>>()?;
        for (server, client) in self.upstreams.iter().zip(clients) {
            *lock(&server.client) = client;
        }
        lock(&self.health).fill(Health::default());
        self.last.store(NONE, Ordering::Relaxed);
        Ok(())
    }

    pub fn name(&self, index: usize) -> &str {
        self.upstreams.get(index).map_or("?", |u| u.name.as_str())
    }

    /// Serveur qui a répondu en dernier.
    pub fn active(&self) -> Option<usize> {
        Some(self.last.load(Ordering::Relaxed)).filter(|&i| i != NONE)
    }

    /// (nom, disponible) pour chaque serveur, dans l'ordre.
    pub fn snapshot(&self) -> Vec<(String, bool)> {
        let now = logbook::now();
        let health = lock(&self.health).clone();
        self.upstreams.iter().zip(health).map(|(u, h)| (u.name.clone(), h.down_until <= now)).collect()
    }

    async fn exchange(&self, index: usize, query: &[u8], limit: Duration) -> Result<Vec<u8>> {
        let upstream = &self.upstreams[index];
        // Identifiant 0 (RFC 8484, §4.1) : mieux mis en cache par les serveurs.
        let mut body = query.to_vec();
        body[..2].fill(0);
        let request = Request::post(upstream.url.clone())
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header(ACCEPT, MEDIA_TYPE)
            .body(Full::new(Bytes::from(body)))
            .context("invalid request")?;
        let client = lock(&upstream.client).clone();
        let started = Instant::now();
        let reply = tokio::time::timeout(limit, async {
            let response = client.request(request).await.map_err(|error| request_failure(error, started.elapsed()))?;
            ensure!(response.status().is_success(), "HTTP {}", response.status().as_u16());
            let content_type = response.headers().get(CONTENT_TYPE).and_then(|value| value.to_str().ok());
            let is_dns =
                content_type.and_then(|value| value.split(';').next()).is_some_and(|mime| mime.trim().eq_ignore_ascii_case(MEDIA_TYPE));
            ensure!(is_dns, "unexpected DoH content type");
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map_err(|_| anyhow!("HTTPS response body failed after {} ms", started.elapsed().as_millis()))?;
            Ok(body.to_bytes().to_vec())
        })
        .await
        .map_err(|_| anyhow!("HTTPS query timed out after {} ms", limit.as_millis()))??;
        ensure!(dns::valid_response(query, &reply, 0), "invalid DNS answer");
        Ok(reply)
    }

    fn mark_healthy(&self, index: usize) {
        let mut health = lock(&self.health);
        if health[index].failures > 0 {
            logbook::log(&format!("{} answers again", self.name(index)));
        }
        health[index] = Health::default();
    }

    fn succeeded(&self, index: usize) {
        self.mark_healthy(index);
        self.last.store(index, Ordering::Relaxed);
    }

    fn failed(&self, index: usize, error: &anyhow::Error) {
        let mut health = lock(&self.health);
        let h = &mut health[index];
        if h.failures == 0 {
            logbook::log(&format!("{} unreachable: {error:#}", self.name(index)));
        }
        h.failures += 1;
        let wait = DOWN_FIRST.saturating_mul(1 << (h.failures - 1).min(4)).min(DOWN_MAX);
        h.down_until = logbook::now() + wait;
    }

    /// Serveurs disponibles dans l'ordre, puis les serveurs mis de côté.
    fn order(&self) -> Vec<usize> {
        let now = logbook::now();
        let health = lock(&self.health);
        let (mut up, down): (Vec<_>, Vec<_>) = (0..self.upstreams.len()).partition(|&i| health[i].down_until <= now);
        up.extend(down);
        up
    }

    fn cached(&self, key: &[u8], stale: bool) -> Option<Vec<u8>> {
        let cache = lock(&self.cache);
        let entry = cache.get(key)?;
        let age = logbook::now().saturating_sub(entry.stored);
        let mut reply = entry.reply.clone();
        if age < u64::from(entry.ttl) {
            let age = age as u32;
            dns::map_ttls(&mut reply, |t| t.saturating_sub(age));
        } else if stale && age < u64::from(entry.ttl) + STALE_FOR {
            dns::map_ttls(&mut reply, |_| STALE_TTL);
        } else {
            return None;
        }
        Some(reply)
    }

    fn store(&self, key: Vec<u8>, reply: &[u8]) {
        let Some(ttl) = dns::cache_ttl(reply).filter(|&t| t > 0) else { return };
        let mut cache = lock(&self.cache);
        if cache.len() >= CACHE_MAX {
            let now = logbook::now();
            cache.retain(|_, e| now.saturating_sub(e.stored) < u64::from(e.ttl) + STALE_FOR);
            if cache.len() >= CACHE_MAX {
                cache.clear();
            }
        }
        cache.insert(key, Entry { reply: reply.to_vec(), stored: logbook::now(), ttl });
    }

    /// Réponse encore valide du cache, avec l'identifiant de la requête.
    pub fn from_cache(&self, query: &[u8]) -> Option<Vec<u8>> {
        dns::cache_key(query).and_then(|key| self.cached(&key, false)).map(|reply| with_id(reply, query))
    }

    /// Réponse chiffrée à une requête, ou `None` si aucun serveur ne répond et que le cache
    /// n'a rien, même périmé.
    pub async fn resolve(&self, query: &[u8]) -> Option<Vec<u8>> {
        let deadline = Instant::now() + QUERY_TIMEOUT;
        let key = dns::cache_key(query);
        if let Some(reply) = key.as_deref().and_then(|k| self.cached(k, false)) {
            return Some(with_id(reply, query));
        }
        let mut upstreams = self.order().into_iter();
        while let Some(index) = upstreams.next() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            // Réserver une part du délai à chaque serveur encore à essayer.
            let attempts_left = u32::try_from(upstreams.len() + 1).unwrap_or(u32::MAX);
            let timeout = remaining / attempts_left;
            match self.exchange(index, query, timeout).await {
                Ok(reply) => {
                    self.succeeded(index);
                    if let Some(key) = key {
                        self.store(key, &reply);
                    }
                    return Some(with_id(reply, query));
                }
                Err(error) => self.failed(index, &error),
            }
        }
        key.as_deref().and_then(|k| self.cached(k, true)).map(|r| with_id(r, query))
    }

    /// Un nom jamais demandé, posé à tous les serveurs en même temps (même mis de côté) : un
    /// résultat par serveur, dans l'ordre, avec le temps de réponse. Depuis un fil hors du
    /// runtime (garde, canal de commande).
    fn ask_all(self: &Arc<Self>, name: &str) -> Vec<Result<(Duration, u8)>> {
        let query = dns::query(0, name, 1);
        rt::block_on(async {
            let runs: Vec<_> = (0..self.upstreams.len())
                .map(|index| {
                    let (resolver, query) = (self.clone(), query.clone());
                    rt::handle().spawn(async move {
                        let started = Instant::now();
                        let reply = resolver.exchange(index, &query, REQUEST_TIMEOUT).await?;
                        let rcode = dns::rcode(&reply).context("missing DNS response code")?;
                        Ok((started.elapsed(), rcode))
                    })
                })
                .collect();
            let mut results = Vec::with_capacity(runs.len());
            for run in runs {
                results.push(run.await.unwrap_or_else(|_| Err(anyhow!("probe panicked"))));
            }
            results
        })
    }

    /// Contrôle de la garde : joignabilité et premier serveur donnant une réponse utile.
    pub fn probe(self: &Arc<Self>, name: &str) -> (bool, Option<usize>) {
        self.observe_probes(&self.ask_all(name))
    }

    fn observe_probes(&self, results: &[Result<(Duration, u8)>]) -> (bool, Option<usize>) {
        let mut first = None;
        let mut reachable = false;
        for (index, result) in results.iter().enumerate() {
            match result {
                Ok((_, rcode)) => {
                    self.mark_healthy(index);
                    reachable = true;
                    if matches!(*rcode, 0 | dns::NXDOMAIN) && first.is_none() {
                        first = Some(index);
                    }
                }
                Err(error) => self.failed(index, error),
            }
        }
        (reachable, first)
    }

    /// `abdns test` : chaque serveur avec son temps de réponse ; l'état des serveurs n'est pas
    /// modifié.
    pub fn test(self: &Arc<Self>, name: &str) -> Vec<(String, std::result::Result<Duration, String>)> {
        self.ask_all(name)
            .into_iter()
            .enumerate()
            .map(|(index, result)| {
                let result = result.and_then(|(elapsed, rcode)| match rcode {
                    0 | dns::NXDOMAIN => Ok(elapsed),
                    rcode => Err(anyhow!("rcode {rcode}")),
                });
                (self.name(index).to_owned(), result.map_err(|e| format!("{e:#}")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver() -> Resolver {
        let config = Config::parse(include_str!("../config.example.toml")).unwrap();
        Resolver::new(&config).unwrap()
    }

    fn answer(id: u16, ttl: u32) -> Vec<u8> {
        let mut r = dns::query(id, "example.com", 1);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4, 93, 184, 216, 34]);
        r
    }

    #[test]
    fn cache_survives_a_panic_while_locked() {
        let r = resolver();
        let key = dns::cache_key(&dns::query(1, "example.com", 1)).unwrap();
        r.store(key.clone(), &answer(0, 300));
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = lock(&r.cache);
            panic!("request thread panics");
        }));
        assert!(poisoned.is_err() && r.cache.is_poisoned());
        assert!(r.cached(&key, false).is_some(), "the cache still answers");
    }

    #[test]
    fn cache_and_ids() {
        let r = resolver();
        let key = dns::cache_key(&dns::query(1, "example.com", 1)).unwrap();
        r.store(key.clone(), &answer(0, 300));
        r.succeeded(1);
        r.failed(0, &anyhow!("test outage"));
        r.reconnect().unwrap();
        assert_eq!(r.order(), vec![0, 1]);
        assert_eq!(r.active(), None);
        let hit = with_id(r.cached(&key, false).unwrap(), &dns::query(0xabcd, "example.com", 1));
        assert_eq!(dns::id(&hit), Some(0xabcd));
        assert_eq!(dns::cache_ttl(&hit), Some(300));
        // Expirée : plus servie normalement, encore servie en dernier recours.
        r.cache.lock().unwrap().get_mut(&key).unwrap().stored -= 400;
        assert!(r.cached(&key, false).is_none());
        assert_eq!(dns::cache_ttl(&r.cached(&key, true).unwrap()), Some(STALE_TTL));
    }

    #[test]
    fn failing_servers_are_skipped() {
        let r = resolver();
        assert_eq!(r.order(), vec![0, 1]);
        r.failed(0, &anyhow::anyhow!("test"));
        assert_eq!(r.order(), vec![1, 0]);
        r.failed(1, &anyhow::anyhow!("test"));
        assert_eq!(r.order(), vec![0, 1]);
        r.succeeded(0);
        assert_eq!(r.order(), vec![0, 1]);
        assert_eq!(r.active(), Some(0));
        assert_eq!(r.snapshot(), vec![("Google".to_owned(), true), ("Cloudflare".to_owned(), false)]);
    }

    #[test]
    fn a_dns_error_keeps_doh_reachable() {
        let resolver = resolver();
        let unreachable = || Err(anyhow::anyhow!("offline"));
        assert_eq!(resolver.observe_probes(&[unreachable(), unreachable()]), (false, None));
        assert_eq!(resolver.observe_probes(&[Ok((Duration::ZERO, 2)), unreachable()]), (true, None));
        assert_eq!(resolver.observe_probes(&[Ok((Duration::ZERO, 2)), Ok((Duration::ZERO, 0))]), (true, Some(1)));
        assert_eq!(resolver.active(), None);
    }

    #[test]
    fn stalled_upstreams_leave_time_for_the_last_server() {
        let listeners = [(); 3].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let config = listeners
            .iter()
            .enumerate()
            .map(|(index, listener)| {
                let addr = listener.local_addr().unwrap();
                format!("[[server]]\nname = \"upstream {index}\"\nurl = \"https://{addr}/dns-query\"\n")
            })
            .collect::<String>();
        let resolver = Resolver::new(&Config::parse(&config).unwrap()).unwrap();

        assert!(rt::block_on(resolver.resolve(&dns::query(0, "deadline.test", 1))).is_none());
        for (index, listener) in listeners.iter().enumerate() {
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_ok(), "upstream {index} was not attempted");
        }
    }

    #[test]
    fn backoff_grows() {
        let r = resolver();
        for _ in 0..10 {
            r.failed(0, &anyhow::anyhow!("test"));
        }
        let down = r.health.lock().unwrap()[0].down_until - logbook::now();
        assert!((DOWN_MAX - 2..=DOWN_MAX).contains(&down));
    }
}
