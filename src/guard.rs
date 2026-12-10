//! La garde : choisit entre le DNS chiffré et le DNS du réseau, signale ce qui part en clair,
//! ouvre la page d'un portail captif et recharge la configuration quand elle change.
//!
//! Après deux échecs DoH, une réponse de portail peut autoriser une session DNS temporaire.
//! Un administrateur peut aussi demander une session manuelle, même si DoH répond.
//!
//! Notifications limitées : un changement de mode à la fois, les nouveaux domaines en clair au
//! plus toutes les 5 min, un rappel toutes les 30 min, au plus 6 notifications par 10 min.

use std::collections::{BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;

use crate::config::Config;
use crate::control::Signals;
use crate::doh::Resolver;
use crate::i18n::Text;
use crate::platform::{self, Network, NetworkEvent};
use crate::relay::{Lan, PortalDeadline, Shared, exchange};
use crate::{dns, logbook, rt, write};

const NETWORK_EVERY: u64 = 5;
const WAKE_GAP: u64 = 30;
const CHECK_EVERY: u64 = 30;
const RETRY_AFTER: u64 = 3;
const LOCAL_CHECK_EVERY: u64 = 10;
const FIRST_NAMES_AFTER: u64 = 60;
const NAMES_EVERY: u64 = 300;
const PORTAL_EVERY: u64 = 60;
const PORTAL_SESSION: Duration = Duration::from_secs(300);
const REMINDER_EVERY: u64 = 30 * 60;
/// Secours utilisé depuis au moins une minute avant de le signaler.
const FALLBACK_NOTICE_AFTER: u64 = 60;
const NOTICE_WINDOW: u64 = 600;
const NOTICES_PER_WINDOW: usize = 6;
const FAILURES_BEFORE_LOCAL: u32 = 2;
/// Noms cités dans une notification ; les suivants sont comptés.
const NAMES_SHOWN: usize = 4;
const PORTAL_EXPIRED: &str = "deadline reached";
const PORTAL_PROBE: &str = "http://captive.apple.com/hotspot-detect.html";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Force {
    Auto,
    Encrypted,
    Local,
}

impl Force {
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "auto" => Some(Self::Auto),
            "encrypted" => Some(Self::Encrypted),
            "local" => Some(Self::Local),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Encrypted => "encrypted",
            Self::Local => "local",
        }
    }
}

pub fn force_file(config: &Config) -> PathBuf {
    config.state_dir.join("mode")
}

pub fn state_file(config: &Config) -> PathBuf {
    config.state_dir.join("status.json")
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Nom jamais demandé (donc jamais en cache) d'une zone signée : NXDOMAIN attendu.
pub fn probe_name() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    format!("abdns-{nanos:x}{:x}.example.org", COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Sans réponse HTTP exploitable, on ne conclut rien.
fn portal(dns: &[SocketAddr], source: &str) -> Option<String> {
    let started = Instant::now();
    let query = dns::query(0x7074, "captive.apple.com", 1);
    let ip = dns.iter().copied().find_map(|s| {
        let reply = match exchange(s, &query, false, Duration::from_secs(2)) {
            Ok(reply) => reply,
            Err(_) => {
                logbook::log(&format!("portal probe DNS: source={source} server={s} result=exchange_failed"));
                return None;
            }
        };
        let answers = dns::ipv4_answers(&reply);
        logbook::log(&format!("portal probe DNS: source={source} server={s} rcode={:?} ipv4={}", dns::rcode(&reply), answers.len()));
        answers.first().copied()
    })?;
    let mut stage = "connect";
    let mut fetch = || -> std::io::Result<Vec<u8>> {
        let mut stream = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), 80), Duration::from_secs(3))?;
        stage = "write";
        let timeout = Some(Duration::from_secs(4));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        stream.write_all(b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\nUser-Agent: CaptiveNetworkSupport\r\n\r\n")?;
        stage = "read";
        let mut response = Vec::new();
        let mut buffer = [0; 2048];
        let deadline = Instant::now() + Duration::from_secs(4);
        while response.len() < 65_536 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(remaining))?;
            let limit = buffer.len().min(65_536 - response.len());
            let read = stream.read(&mut buffer[..limit])?;
            if read == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..read]);
        }
        Ok(response)
    };
    match fetch() {
        Ok(bytes) => {
            logbook::log(&format!(
                "portal probe HTTP: source={source} peer={ip} bytes={} elapsed_ms={}",
                bytes.len(),
                started.elapsed().as_millis()
            ));
            portal_destination(&String::from_utf8_lossy(&bytes))
        }
        Err(error) => {
            logbook::log(&format!(
                "portal probe failed: source={source} peer={ip} stage={stage} error={:?} elapsed_ms={}",
                error.kind(),
                started.elapsed().as_millis()
            ));
            None
        }
    }
}

fn portal_destination(response: &str) -> Option<String> {
    let mut end = 0;
    for line in response.split_inclusive('\n') {
        if matches!(line, "\n" | "\r\n") {
            let headers = &response[..end];
            let body = &response[end + line.len()..];
            let decision = portal_http_decision(headers, body);
            let (reason, destination) = decision.unwrap_or(("invalid_response", None));
            let delimiter = if line == "\n" { "lf" } else { "crlf" };
            let status = headers.split_whitespace().nth(1).and_then(|code| code.parse::<u16>().ok());
            logbook::log(&format!(
                "portal probe decision: result={reason} status={status:?} blank_line={delimiter} body_bytes={}",
                body.len()
            ));
            return destination;
        }
        end += line.len();
    }
    logbook::log("portal probe decision: result=incomplete_headers");
    None
}

fn portal_http_decision(headers: &str, body: &str) -> Option<(&'static str, Option<String>)> {
    let mut lines = headers.lines();
    let mut status = lines.next()?.split_whitespace();
    if !status.next()?.starts_with("HTTP/1.") {
        return None;
    }
    match status.next()?.parse::<u16>().ok()? {
        200 if body.trim().eq_ignore_ascii_case("Success")
            || body.trim().eq_ignore_ascii_case("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>") =>
        {
            Some(("internet_reachable", None))
        }
        200 | 511 => Some(("open_probe_page", Some(PORTAL_PROBE.to_owned()))),
        301 | 302 | 303 | 307 | 308 => {
            let location = lines.find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("location").then_some(value.trim())
            })?;
            let url = url::Url::parse(PORTAL_PROBE).ok()?.join(location).ok()?;
            Some(if matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().is_none() {
                ("open_http_redirect", Some(url.to_string()))
            } else {
                ("rejected_redirect", None)
            })
        }
        _ => Some(("unsupported_status", None)),
    }
}

fn log_portal_dns(shared: &Arc<Shared>, host: &str) {
    let host = host.to_owned();
    rt::block_on(async {
        let Some((rcode, network)) = shared.portal_ipv4(&host).await else { return };
        let lookup = tokio::task::spawn_blocking(move || {
            (host.as_str(), 0).to_socket_addrs().map(|addresses| {
                addresses
                    .filter_map(|address| match address.ip() {
                        IpAddr::V4(ip) => Some(ip),
                        IpAddr::V6(_) => None,
                    })
                    .collect::<BTreeSet<Ipv4Addr>>()
            })
        });
        let system = tokio::time::timeout(Duration::from_secs(2), lookup).await;
        let outcome = match system {
            Ok(Ok(Ok(addresses))) if network.is_empty() && addresses.is_empty() => "no IPv4 answers",
            Ok(Ok(Ok(addresses))) if network.iter().any(|ip| addresses.contains(ip)) => "shared IPv4 answer",
            Ok(Ok(Ok(_))) => "different IPv4 answers",
            Ok(Ok(Err(_))) => "system lookup failed",
            Ok(Err(_)) => "system lookup task failed",
            Err(_) => "system lookup timed out",
        };
        let reply = rcode.map_or_else(|| "no reply".to_owned(), |rcode| format!("rcode={rcode}"));
        logbook::log(&format!("portal DNS comparison: network {reply} IPv4 answers={} system={outcome}", network.len()));
    });
}

/// Noms pas encore signalés, ordre d'arrivée gardé ; `reported` retient les signalés.
fn new_names(names: &[String], reported: &mut BTreeSet<String>) -> Vec<String> {
    names.iter().filter(|n| reported.insert((*n).clone())).cloned().collect()
}

/// (noms cités, nombre de noms en plus).
fn summary(names: &[String]) -> (String, usize) {
    (names[..names.len().min(NAMES_SHOWN)].join(", "), names.len().saturating_sub(NAMES_SHOWN))
}

#[derive(Clone, Copy)]
enum Notice {
    Routine,
    Protection,
}

/// Au plus `NOTICES_PER_WINDOW` notifications par fenêtre ; les autres vont au journal seul.
#[derive(Default)]
struct Limiter {
    sent: VecDeque<u64>,
}

impl Limiter {
    fn allow(&mut self, now: u64, notice: Notice) -> bool {
        if let Notice::Protection = notice {
            return true;
        }
        while self.sent.front().is_some_and(|&t| now.saturating_sub(t) >= NOTICE_WINDOW) {
            self.sent.pop_front();
        }
        if self.sent.len() >= NOTICES_PER_WINDOW {
            return false;
        }
        self.sent.push_back(now);
        true
    }
}

struct PortalSession {
    deadline: PortalDeadline,
    manual: bool,
    saw_doh_outage: bool,
    destination: String,
}

pub struct Guard {
    config: Arc<Config>,
    config_path: PathBuf,
    config_stamp: Option<SystemTime>,
    signals: Arc<Signals>,
    system: bool,
    shared: Arc<Shared>,
    text: Text,
    network: Option<Network>,
    network_watch: platform::NetworkWatch,
    wifi_identity: Option<Vec<u8>>,
    last_tick: u64,
    dns_coverage: Option<bool>,
    local: bool,
    failures: u32,
    next_check: u64,
    next_network: u64,
    local_since: u64,
    clear_total: usize,
    reported: BTreeSet<String>,
    next_report: u64,
    next_portal: u64,
    next_reminder: u64,
    portal_session: Option<PortalSession>,
    portal_used: bool,
    fallback_since: Option<u64>,
    fallback_notified: bool,
    local_disabled_notified: bool,
    limiter: Limiter,
}

fn stamp(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

impl Guard {
    pub fn new(config: Arc<Config>, config_path: PathBuf, system: bool, shared: Arc<Shared>, signals: Arc<Signals>) -> Self {
        let text = Text(config.language);
        Self {
            config_stamp: stamp(&config_path),
            signals,
            config,
            config_path,
            system,
            shared,
            text,
            network: None,
            network_watch: platform::NetworkWatch::default(),
            wifi_identity: None,
            last_tick: logbook::now(),
            dns_coverage: None,
            local: false,
            failures: 0,
            next_check: 0,
            next_network: 0,
            local_since: 0,
            clear_total: 0,
            reported: BTreeSet::new(),
            next_report: 0,
            next_portal: 0,
            next_reminder: 0,
            portal_session: None,
            portal_used: false,
            fallback_since: None,
            fallback_notified: false,
            local_disabled_notified: false,
            limiter: Limiter::default(),
        }
    }

    fn notify(&mut self, now: u64, notice: Notice, title: &str, body: &str) {
        if self.limiter.allow(now, notice) && self.system {
            platform::notify(title, body);
        } else {
            logbook::log(&format!("notification held back: {title}"));
        }
    }

    fn network_label(&self) -> String {
        self.network.as_ref().map_or_else(|| self.text.unknown_network(), |n| n.label.clone())
    }

    fn network_dns(&self) -> Vec<SocketAddr> {
        self.network.as_ref().map(Network::dns_servers).unwrap_or_default()
    }

    fn force(&self) -> Force {
        std::fs::read_to_string(force_file(&self.config))
            .ok()
            .and_then(|t| Force::parse(&t))
            .filter(|force| *force != Force::Local)
            .unwrap_or(Force::Auto)
    }

    fn set_local_mode(&self, until: Option<PortalDeadline>) {
        if let Ok(mut lan) = self.shared.lan.write()
            && lan.local_until != until
        {
            Arc::make_mut(&mut lan).local_until = until;
        }
    }

    fn start_portal(&mut self, now: u64, manual: bool, reachable: bool, destination: String) {
        let renewing = self.portal_session.is_some();
        if renewing && !manual {
            return;
        }
        let deadline = PortalDeadline::after(PORTAL_SESSION);
        self.portal_session = Some(PortalSession { deadline, manual, saw_doh_outage: !reachable, destination: destination.clone() });
        let event = if renewing { "renewed" } else { "started" };
        let source = if manual { "manual request" } else { "captive portal detected" };
        logbook::log(&format!("portal session {event}: {source}"));
        self.portal_used = true;
        let reason = if manual { self.text.forced_local() } else { self.text.no_encrypted() };
        self.go_local(now, &reason, deadline);
        if !renewing {
            self.notify(now, Notice::Protection, &self.text.portal_title(), &self.text.portal_body());
        }
        self.open_portal_browser(destination);
    }

    fn open_portal_browser(&self, destination: String) {
        if !self.system {
            return;
        }
        let shared = self.shared.clone();
        if let Err(error) = thread::Builder::new().spawn(move || {
            let url = url::Url::parse(&destination).ok();
            if let Some(url) = &url {
                logbook::log(&format!("portal browser target: scheme={} host={}", url.scheme(), url.host_str().unwrap_or("-")));
            }
            match platform::open(&destination) {
                Ok(()) => logbook::log("portal browser launch requested successfully"),
                Err(error) => logbook::log(&format!("portal browser launch failed: {error}")),
            }
            if let Some(host) = url.as_ref().and_then(url::Url::domain) {
                log_portal_dns(&shared, host);
            }
        }) {
            logbook::log(&format!("cannot start portal browser worker: {error}"));
        }
    }

    fn go_local(&mut self, now: u64, reason: &str, deadline: PortalDeadline) {
        self.set_local_mode(Some(deadline));
        if self.local {
            return;
        }
        self.local = true;
        self.local_since = now;
        self.clear_total = 0;
        self.reported.clear();
        self.next_report = now + FIRST_NAMES_AFTER;
        self.next_reminder = now + REMINDER_EVERY;
        let body = self.text.clear_body(reason, &self.network_label());
        self.notify(now, Notice::Protection, &self.text.clear_title(), &body);
    }

    fn go_encrypted(&mut self, now: u64, reason: &str) {
        self.set_local_mode(None);
        self.portal_session = None;
        if !self.local {
            return;
        }
        logbook::log(&format!("portal session ended: {reason}"));
        self.report_clear(now);
        self.local = false;
        if reason == PORTAL_EXPIRED {
            self.notify(now, Notice::Protection, &self.text.portal_expired_title(), &self.text.portal_expired_body());
        } else {
            let minutes = now.saturating_sub(self.local_since).div_ceil(60);
            let body = self.text.restored_body(minutes, self.clear_total);
            self.notify(now, Notice::Protection, &self.text.restored_title(), &body);
        }
    }

    /// Domaines partis en clair depuis le dernier relevé : tous au journal, les nouveaux en
    /// notification.
    fn report_clear(&mut self, now: u64) {
        let (names, omitted) = self
            .shared
            .clear
            .lock()
            .map(|mut clear| (std::mem::take(&mut clear.names), std::mem::take(&mut clear.omitted)))
            .unwrap_or_default();
        if omitted > 0 {
            logbook::log(&format!("{omitted} clear DNS transmissions omitted from the notification summary; see the clear log"));
        }
        if names.is_empty() {
            return;
        }
        let fresh = new_names(&names, &mut self.reported);
        self.clear_total += fresh.len();
        if !fresh.is_empty() {
            let (shown, more) = summary(&fresh);
            let body = self.text.names(&shown, more);
            self.notify(now, Notice::Routine, &self.text.names_title(), &body);
        }
    }

    /// Serveur principal muet depuis une minute : un message ; de retour : un message.
    fn follow_servers(&mut self, now: u64, answering: Option<usize>, resolver: &Resolver) {
        match answering {
            Some(0) => {
                self.fallback_since = None;
                if self.fallback_notified {
                    self.fallback_notified = false;
                    let body = self.text.primary_back_body(resolver.name(0));
                    self.notify(now, Notice::Routine, &self.text.primary_back_title(), &body);
                }
            }
            Some(index) => {
                let since = *self.fallback_since.get_or_insert(now);
                if !self.fallback_notified && now.saturating_sub(since) >= FALLBACK_NOTICE_AFTER {
                    self.fallback_notified = true;
                    let body = self.text.fallback_body(resolver.name(0), resolver.name(index));
                    self.notify(now, Notice::Routine, &self.text.fallback_title(), &body);
                }
            }
            None => {}
        }
    }

    fn check(&mut self, now: u64, manual_requested: bool) {
        let force = self.force();
        let network_dns = self.network_dns();
        let resolver = self.shared.resolver();
        if cfg!(any(target_os = "macos", target_os = "linux")) && self.network.is_none() {
            self.update_portal(now, &network_dns, false, manual_requested);
            self.next_check = now + CHECK_EVERY;
            self.write_state(force, None, &resolver);
            return;
        }
        let (reachable, answering) = resolver.probe(&probe_name());
        self.follow_servers(now, answering, &resolver);

        if !self.update_portal(now, &network_dns, reachable, manual_requested) {
            if reachable {
                self.failures = 0;
                self.local_disabled_notified = false;
                self.portal_used = false;
            } else if force == Force::Auto {
                self.check_local_fallback(now, &network_dns);
            }
        }

        let wait = if self.local {
            LOCAL_CHECK_EVERY
        } else if self.failures > 0 {
            RETRY_AFTER
        } else {
            CHECK_EVERY
        };
        self.next_check = now + wait;
        let forced = if self.portal_session.as_ref().is_some_and(|portal| portal.manual) { Force::Local } else { force };
        self.write_state(forced, answering, &resolver);
    }

    fn update_portal(&mut self, now: u64, network_dns: &[SocketAddr], reachable: bool, manual_requested: bool) -> bool {
        if network_dns.is_empty() {
            if manual_requested {
                logbook::log("portal login requested, but the network announces no DNS");
            }
            self.go_encrypted(now, "network DNS unavailable");
            return false;
        }
        if manual_requested {
            let detected = if self.system { portal(network_dns, "manual") } else { None };
            let destination = detected.unwrap_or_else(|| {
                self.portal_session.as_ref().map_or_else(|| PORTAL_PROBE.to_owned(), |session| session.destination.clone())
            });
            self.start_portal(now, true, reachable, destination);
            return true;
        }
        let Some(session) = &mut self.portal_session else { return false };
        if reachable && session.saw_doh_outage {
            self.go_encrypted(now, "encrypted DNS reachable");
            return false;
        }
        session.saw_doh_outage |= !reachable;
        true
    }

    fn check_local_fallback(&mut self, now: u64, network_dns: &[SocketAddr]) {
        self.failures = self.failures.saturating_add(1);
        if self.failures < FAILURES_BEFORE_LOCAL || self.portal_used || now < self.next_portal {
            return;
        }
        self.next_portal = now + PORTAL_EVERY;
        if !self.config.local_fallback {
            if !self.local_disabled_notified {
                self.local_disabled_notified = true;
                let body = self.text.local_disabled_body(&self.network_label());
                self.notify(now, Notice::Routine, &self.text.no_encrypted(), &body);
            }
            return;
        }
        if let Some(destination) = portal(network_dns, "automatic") {
            self.start_portal(now, false, false, destination);
        }
    }

    fn write_state(&self, force: Force, answering: Option<usize>, resolver: &Resolver) {
        let servers: Vec<_> = resolver.snapshot().into_iter().map(|(name, up)| json!({ "name": name, "up": up })).collect();
        let state = json!({
            "pid": std::process::id(),
            "service": "running",
            "system_dns": match (self.system, self.dns_coverage) {
                (false, _) => "unmanaged",
                (true, Some(true)) => "relay",
                (true, Some(false)) => "other",
                (true, None) => "unknown",
            },
            "mode": if self.local { "local" } else { "encrypted" },
            "forced": force.name(),
            "answering_server": answering.map(|i| resolver.name(i)),
            "last_used_server": resolver.active().map(|i| resolver.name(i)),
            "servers": servers,
            "local_fallback": self.config.local_fallback,
            "blocked_suffixes": resolver.blocked_suffixes(),
            "network": self.network.as_ref().map(|n| json!({
                "name": n.label, "interface": n.interface, "gateway": n.gateway,
                "dns": n.dns.iter().map(IpAddr::to_string).collect::<Vec<_>>(),
                "domain": n.domains.first(), "domains": n.domains,
            })),
            "clear_since": self.local.then(|| logbook::date(self.local_since)),
            "portal_remaining_seconds": self.portal_session.as_ref().map(|portal| {
                let remaining = portal.deadline.remaining();
                remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0)
            }),
            "clear_names": self.clear_total,
            "checked": logbook::date(logbook::now()),
        });
        let path = state_file(&self.config);
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, format!("{state:#}\n")).and_then(|()| std::fs::rename(&tmp, &path)).is_err() {
            logbook::log(&format!("cannot write {}", path.display()));
        }
    }

    fn set_network(&mut self, current: Option<Network>, now: u64, reason: Option<&str>) -> bool {
        if reason.is_none() && current == self.network {
            return false;
        }
        let reason = reason.unwrap_or("network changed");
        self.go_encrypted(now, reason);
        self.failures = 0;
        self.next_check = now;
        self.portal_used = false;
        self.next_portal = now;
        let description = current.as_ref().map_or_else(|| "none".to_owned(), |n| format!("{} {} (DNS {:?})", n.label, n.key(), n.dns));
        logbook::log(&format!("network: {description}"));
        let lan = current
            .as_ref()
            .map(|n| Lan {
                gateway: n.gateway.parse().ok(),
                dhcp_domain: n.dhcp_domain.clone(),
                servers: n.dns_servers(),
                domains: n.domains.clone(),
                label: n.label.split_whitespace().collect::<Vec<_>>().join("_"),
                ..Lan::default()
            })
            .unwrap_or_default();
        *write(&self.shared.lan) = Arc::new(lan);
        self.network = current;
        if let Err(error) = self.shared.resolver().reconnect() {
            logbook::log(&format!("cannot refresh DoH connections: {error:#}"));
        } else {
            logbook::log(&format!("DoH connections refreshed: {reason}"));
        }
        true
    }

    fn apply_network_snapshot(&mut self, network: Option<Network>, wifi: Option<Vec<u8>>, event: NetworkEvent, now: u64) -> bool {
        let association_changed =
            event == NetworkEvent::Link || wifi != self.wifi_identity || (event == NetworkEvent::Wifi && wifi.is_none());
        self.wifi_identity = wifi;
        let reason = if event == NetworkEvent::Wake {
            Some("system resumed")
        } else if association_changed {
            Some("network changed")
        } else {
            None
        };
        self.set_network(network, now, reason)
    }

    fn refresh_network(&mut self, now: u64, reload: bool, event: NetworkEvent) -> bool {
        let previous_lan = (event != NetworkEvent::None).then(|| std::mem::take(&mut *write(&self.shared.lan)));
        let current = platform::network(&self.config);
        let wifi = current.as_ref().and_then(|network| self.network_watch.wifi_identity(&network.interface));
        let changed = self.apply_network_snapshot(current, wifi, event, now);
        if !changed && let Some(previous) = previous_lan {
            *write(&self.shared.lan) = Arc::new((*previous).clone());
        }
        self.reload(now, reload);
        self.keep_system_dns();
        let coverage = self
            .network
            .as_ref()
            .filter(|_| self.system)
            .and_then(|network| platform::system_dns_uses_relay(&self.config, &network.interface));
        if coverage != self.dns_coverage {
            self.dns_coverage = coverage;
            self.next_check = now;
        }
        changed
    }

    /// Le réglage du DNS du poste peut être défait par un autre service : il est refait.
    fn keep_system_dns(&self) {
        if self.system
            && let Err(error) = platform::keep_system_dns(&self.config)
        {
            logbook::log(&format!("{error:#}"));
        }
    }

    /// Fichier de configuration modifié : relu ; s'il est valide, appliqué sans redémarrer.
    fn reload(&mut self, now: u64, forced: bool) {
        let current = stamp(&self.config_path);
        if !forced && current == self.config_stamp {
            return;
        }
        self.config_stamp = current;
        let next = Config::read(&self.config_path).and_then(|next| self.apply_config(next, now));
        if let Err(error) = next {
            logbook::log(&format!("configuration ignored: {error:#}"));
            let first_line = format!("{error:#}").lines().next().unwrap_or_default().to_owned();
            let body = self.text.invalid_config_body(&first_line);
            self.notify(now, Notice::Routine, &self.text.invalid_config_title(), &body);
        }
    }

    fn apply_config(&mut self, mut next: Config, now: u64) -> anyhow::Result<()> {
        if next.listen != self.config.listen || next.state_dir != self.config.state_dir {
            logbook::log("listen or state_dir changed: restart abdns to apply it");
            next.listen.clone_from(&self.config.listen);
            next.state_dir.clone_from(&self.config.state_dir);
        }
        let resolver = Arc::new(Resolver::new(&next)?);
        logbook::prepare_clear_log(&next.clear_log)?;
        let services_changed = next.network_services != self.config.network_services;
        if !next.local_fallback && self.portal_session.as_ref().is_none_or(|portal| !portal.manual) {
            self.go_encrypted(now, "automatic fallback disabled");
        }
        if let Ok(mut shared) = self.shared.resolver.write() {
            *shared = resolver;
        }
        if let Ok(mut clear) = self.shared.clear.lock() {
            clear.path.clone_from(&next.clear_log);
        }
        self.text = Text(next.language);
        self.config = Arc::new(next);
        if self.system
            && services_changed
            && let Err(error) = platform::set_system_dns(&self.config, true)
        {
            logbook::log(&format!("{error:#}"));
        }
        self.fallback_since = None;
        self.fallback_notified = false;
        self.next_check = now;
        let names: Vec<&str> = self.config.server.iter().map(|s| s.name.as_str()).collect();
        logbook::log(&format!("configuration reloaded; servers: {}", names.join(", ")));
        let body = self.text.reloaded_body(&names.join(" → "));
        self.notify(now, Notice::Routine, &self.text.reloaded_title(), &body);
        Ok(())
    }

    fn tick(&mut self, now: u64) {
        // `abdns reload` : relecture même si la date du fichier n'a pas changé.
        let reload = self.signals.reload.swap(false, Ordering::SeqCst);
        if reload {
            self.next_network = now;
        }
        let mode = self.signals.mode.lock().ok().and_then(|mut mode| mode.take());
        if mode.is_some() {
            self.next_check = now;
        }
        if matches!(mode, Some(Force::Auto | Force::Encrypted)) {
            self.go_encrypted(now, "mode changed by user");
            self.next_check = now;
        } else if self.portal_session.as_ref().is_some_and(|portal| portal.deadline.remaining().is_zero()) {
            self.go_encrypted(now, PORTAL_EXPIRED);
            self.next_check = now;
        }
        let woke = self.system && now.saturating_sub(self.last_tick) > WAKE_GAP;
        self.last_tick = now;
        let event = if woke {
            NetworkEvent::Wake
        } else if self.system {
            self.network_watch.changed(self.network.as_ref().map(|network| network.interface.as_str()))
        } else {
            NetworkEvent::None
        };
        let mut changed = false;
        if event != NetworkEvent::None || now >= self.next_network {
            self.next_network = now + NETWORK_EVERY;
            changed = self.refresh_network(now, reload, event);
        }
        let manual_requested = mode == Some(Force::Local);
        if manual_requested && changed {
            logbook::log("portal login request canceled because the network changed; retry on the new network");
        }
        if now >= self.next_check {
            self.check(now, manual_requested && !changed);
        }
        if !self.local {
            return;
        }
        if now >= self.next_report {
            self.next_report = now + NAMES_EVERY;
            self.report_clear(now);
        }
        if now >= self.next_reminder {
            self.next_reminder = now + REMINDER_EVERY;
            let minutes = now.saturating_sub(self.local_since) / 60;
            let body = self.text.still_clear_body(minutes, &self.network_label());
            self.notify(now, Notice::Routine, &self.text.still_clear_title(), &body);
        }
    }

    pub fn run(mut self, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            self.tick(logbook::now());
            thread::sleep(Duration::from_secs(1));
        }
        if self.local {
            self.set_local_mode(None);
            logbook::log("portal session ended: daemon stopping");
        }
        self.report_clear(logbook::now());
    }
}

/// Attend qu'un serveur chiffré réponde (démarrage), au plus `secs` secondes.
pub fn wait_encrypted(resolver: &Arc<Resolver>, secs: u64, stop: &AtomicBool) -> bool {
    let start = logbook::now();
    while !stop.load(Ordering::SeqCst) && logbook::now().saturating_sub(start) < secs {
        if resolver.probe(&probe_name()).0 {
            return true;
        }
        thread::sleep(Duration::from_secs(1));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_names_are_reported() {
        let mut reported = BTreeSet::new();
        let first: Vec<String> = ["wifi.sncf", "captive.apple.com", "wifi.sncf"].map(str::to_owned).to_vec();
        assert_eq!(new_names(&first, &mut reported), vec!["wifi.sncf".to_owned(), "captive.apple.com".to_owned()]);
        let second: Vec<String> = ["wifi.sncf", "lemonde.fr"].map(str::to_owned).to_vec();
        assert_eq!(new_names(&second, &mut reported), vec!["lemonde.fr".to_owned()]);
        let many: Vec<String> = (0..7).map(|i| format!("n{i}.fr")).collect();
        assert_eq!(summary(&many), ("n0.fr, n1.fr, n2.fr, n3.fr".to_owned(), 3));
    }

    #[test]
    fn notifications_are_capped() {
        let mut limiter = Limiter::default();
        assert!((0..NOTICES_PER_WINDOW).all(|i| limiter.allow(100 + i as u64, Notice::Routine)));
        assert!(!limiter.allow(200, Notice::Routine));
        assert!(limiter.allow(200, Notice::Protection));
        assert!(!limiter.allow(200, Notice::Routine));
        assert!(limiter.allow(100 + NOTICE_WINDOW, Notice::Routine));
    }

    #[test]
    fn forced_mode() {
        assert_eq!(Force::parse("local\n"), Some(Force::Local));
        assert_eq!(Force::parse("encrypted"), Some(Force::Encrypted));
        assert!(Force::parse("whatever").is_none());
    }

    #[test]
    fn portal_response_distinguishes_success_and_redirects() {
        let success = "HTTP/1.0 200 OK\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        assert!(portal_destination(success).is_none());
        assert_eq!(portal_destination("HTTP/1.0 200 OK\r\n\r\n<p>Success after you sign in</p>").as_deref(), Some(PORTAL_PROBE),);
        assert_eq!(
            portal_destination("HTTP/1.0 302 Found\r\nLocation: https://login.example/sign-in\r\n\r\n").as_deref(),
            Some("https://login.example/sign-in"),
        );
        assert!(portal_destination("HTTP/1.0 302 Found\r\nLocation: file:///example\r\n\r\n").is_none());
        assert_eq!(portal_destination("HTTP/1.0 200 OK\nContent-Length: 16\n\n<p>Sign in</p>\n\n").as_deref(), Some(PORTAL_PROBE),);
        assert_eq!(
            portal_destination("HTTP/1.0 302 Found\r\nLocation: /sign-in\n\r\n").as_deref(),
            Some("http://captive.apple.com/sign-in"),
        );
        assert!(portal_destination("HTTP/1.0 200 OK\n\nSuccess").is_none());
        assert!(portal_destination("HTTP/1.0 200 OK\nContent-Length: 16\n<p>Sign in</p>").is_none());
    }

    fn test_guard() -> Guard {
        let mut config = Config::parse(include_str!("../config.example.toml")).unwrap();
        config.clear_log = "clear.log".into();
        config.state_dir = PathBuf::new();
        let shared = Shared::new(Resolver::new(&config).unwrap(), config.clear_log.clone());
        let mut guard = Guard::new(Arc::new(config), PathBuf::new(), false, shared, Arc::new(Signals::default()));
        for _ in 0..NOTICES_PER_WINDOW {
            assert!(guard.limiter.allow(0, Notice::Routine));
        }
        guard
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn health_checks_pause_offline_and_resume_on_a_new_route() {
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let endpoint = upstream.local_addr().unwrap();
        let mut config = Config::parse(&format!("[[server]]\nname='test'\nurl='https://{endpoint}/dns-query'")).unwrap();
        config.state_dir = std::env::temp_dir().join(probe_name());
        std::fs::create_dir(&config.state_dir).unwrap();
        let shared = Shared::new(Resolver::new(&config).unwrap(), config.clear_log.clone());
        let config = Arc::new(config);
        let mut guard = Guard::new(config.clone(), PathBuf::new(), false, shared, Arc::new(Signals::default()));

        guard.check(10, true);
        let offline_probe = upstream.accept();
        let status: serde_json::Value = serde_json::from_slice(&std::fs::read(state_file(&config)).unwrap()).unwrap();
        let network = Network {
            interface: "wifi".into(),
            gateway: "192.0.2.1".into(),
            label: "Wi-Fi".into(),
            dns: Vec::new(),
            dhcp_domain: None,
            scope_id: 0,
            domains: Vec::new(),
        };
        guard.set_network(Some(network), 11, None);
        let due = guard.next_check;
        guard.check(11, false);
        let online_probe = upstream.accept();
        std::fs::remove_file(state_file(&config)).unwrap();
        std::fs::remove_dir(&config.state_dir).unwrap();

        assert_eq!(offline_probe.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        assert!(status["answering_server"].is_null());
        assert_eq!(status["servers"][0]["up"], true);
        assert_eq!(due, 11);
        assert!(online_probe.is_ok());
    }

    #[test]
    fn network_change_requires_a_fresh_auto_fallback_decision() {
        let mut guard = test_guard();
        let network = Network {
            interface: "wifi".into(),
            gateway: "192.0.2.1".into(),
            dhcp_domain: None,
            label: "Wi-Fi".into(),
            dns: vec!["192.0.2.1".parse().unwrap()],
            scope_id: 0,
            domains: Vec::new(),
        };
        guard.apply_network_snapshot(Some(network.clone()), Some(vec![1]), NetworkEvent::Link, 1);
        guard.start_portal(2, true, true, PORTAL_PROBE.to_owned());
        guard.failures = 2;
        let deadline = guard.portal_session.as_ref().unwrap().deadline.remaining();
        assert!(!guard.apply_network_snapshot(Some(network.clone()), Some(vec![1]), NetworkEvent::Wifi, 3));
        guard.start_portal(3, false, false, PORTAL_PROBE.to_owned());
        let remaining = guard.portal_session.as_ref().unwrap().deadline.remaining();
        assert!(!remaining.is_zero() && remaining <= deadline);
        assert!(guard.shared.lan.read().unwrap().local_until.is_some());
        assert!(guard.apply_network_snapshot(Some(network), Some(vec![2]), NetworkEvent::Wifi, 4));
        assert!(guard.shared.lan.read().unwrap().local_until.is_none());
        assert!(!guard.local);
        assert!(guard.portal_session.is_none());
        assert_eq!(guard.failures, 0);
    }

    #[test]
    fn manual_retry_renews_the_session_and_reuses_the_detected_destination() {
        let mut guard = test_guard();
        let dns = ["192.0.2.1:53".parse().unwrap()];
        let destination = "http://login.example/sign-in";
        guard.start_portal(1, false, false, destination.to_owned());
        let original = PortalDeadline::after(Duration::from_secs(2));
        guard.portal_session.as_mut().unwrap().deadline = original;
        guard.set_local_mode(Some(original));

        assert!(guard.update_portal(2, &dns, false, true));
        let session = guard.portal_session.as_ref().unwrap();
        assert!(session.manual);
        assert_eq!(session.destination, destination);
        assert!(session.deadline.remaining() > original.remaining());
        assert!(guard.shared.lan.read().unwrap().local_until == Some(session.deadline));

        guard.go_encrypted(3, PORTAL_EXPIRED);
        assert!(guard.shared.lan.read().unwrap().local_until.is_none());
        assert!(guard.portal_used);
        assert!(guard.update_portal(4, &dns, false, true));
        assert!(guard.shared.lan.read().unwrap().local_until.is_some());
    }

    #[test]
    fn manual_login_can_start_with_doh_available_and_ends_after_doh_recovers() {
        let mut guard = test_guard();
        let dns = ["192.0.2.1:53".parse().unwrap()];
        assert!(guard.update_portal(1, &dns, true, true));
        assert!(guard.update_portal(2, &dns, true, false));
        assert!(guard.update_portal(3, &dns, false, false));
        assert!(!guard.update_portal(4, &dns, true, false));
        assert!(guard.portal_session.is_none());
        assert!(guard.shared.lan.read().unwrap().local_until.is_none());
    }

    #[test]
    fn reload_disables_auto_fallback_and_keeps_startup_paths() {
        let mut guard = test_guard();
        guard.go_local(1, "test", PortalDeadline::after(PORTAL_SESSION));
        let mut config = (*guard.config).clone();
        config.local_fallback = false;
        config.state_dir = "other-state".into();
        config.listen = vec!["127.0.0.1:12345".parse().unwrap()];
        guard.apply_config(config, 2).unwrap();
        assert!(guard.shared.lan.read().unwrap().local_until.is_none());
        assert!(!guard.config.local_fallback);
        assert_eq!(guard.config.listen[0].port(), 53);
        assert!(guard.config.state_dir.as_os_str().is_empty());
    }

    #[test]
    fn unique_probe_names() {
        assert_ne!(probe_name(), probe_name());
    }
}
