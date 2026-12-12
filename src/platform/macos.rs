//! macOS : outils du système uniquement (route, ipconfig, networksetup, osascript, launchctl).

use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use anyhow::{Context, Result, ensure};

use super::Network;
use super::dns_journal::DnsJournal;
use crate::config::Config;
use crate::logbook;

const LABEL: &str = "com.abnd.abdns";
const PLIST: &str = "/Library/LaunchDaemons/com.abnd.abdns.plist";
const NEWSYSLOG: &str = "/etc/newsyslog.d/abdns.conf";
const LOG_DIR: &str = "/var/log/abdns";
const DNS_JOURNAL: &str = "/var/db/abdns/system-dns.json";
static DNS_WRITE: Mutex<()> = Mutex::new(());

fn output(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Valeur d'une ligne « clé: valeur » de `route -n get default`.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix(':').map(str::trim))
}

/// Option d'un bail DHCP affiché par `ipconfig getpacket` : « nom (type): valeur ».
fn dhcp_option<'a>(packet: &'a str, name: &str) -> Option<&'a str> {
    packet.lines().find_map(|l| {
        let rest = l.trim_start().strip_prefix(name)?.trim_start();
        rest.starts_with('(').then(|| rest.split_once(':').map(|(_, v)| v.trim()))?
    })
}

/// Retire les adresses de boucle locale : le DNS du réseau ne peut pas être le relais.
fn external(dns: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    dns.into_iter().filter(|ip| !ip.is_loopback() && !ip.is_unspecified()).collect()
}

/// DNS du bail : « domain_name_server (ip_mult): {a, b} ».
fn dhcp_dns(packet: &str) -> Vec<IpAddr> {
    let list = dhcp_option(packet, "domain_name_server").and_then(|v| v.strip_prefix('{')?.strip_suffix('}')).unwrap_or("");
    external(list.split(',').filter_map(|a| a.trim().parse().ok()))
}

/// Domaine du bail, en minuscules, s'il est un nom plausible.
fn dhcp_domain(packet: &str) -> Option<String> {
    let domain = dhcp_option(packet, "domain_name")?.trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty() && domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')).then_some(domain)
}

/// Groupe des administrateurs du Mac (`admin`), qui pilotent abdnsd sans sudo.
pub fn admin_gid() -> Option<u32> {
    Some(80)
}

fn default_route(mut read: impl FnMut(&[&str]) -> Option<String>) -> Option<String> {
    read(&["-n", "get", "default"]).or_else(|| read(&["-n", "get", "-inet6", "default"]))
}

pub fn network(_config: &Config) -> Option<Network> {
    let route = default_route(|args| output("/sbin/route", args))?;
    let interface = field(&route, "interface")?.to_owned();
    let gateway = field(&route, "gateway").unwrap_or("-").to_owned();
    // Un VPN (utun) n'a pas de bail DHCP : pas de DNS du réseau à proposer.
    let packet = output("/usr/sbin/ipconfig", &["getpacket", &interface]).unwrap_or_default();
    let ports = output("/usr/sbin/networksetup", &["-listallhardwareports"]).unwrap_or_default();
    let label = hardware_port(&ports, &interface).unwrap_or(&interface).to_owned();
    let dhcp_domain = dhcp_domain(&packet);
    let domains = dhcp_domain.iter().cloned().collect();
    Some(Network { dns: dhcp_dns(&packet), scope_id: 0, dhcp_domain, domains, label, interface, gateway })
}

/// Décrit le résolveur supplémentaire qui correspond au suffixe le plus précis.
pub fn supplemental_dns(name: &str) -> serde_json::Value {
    let Some(text) = output("/usr/sbin/scutil", &["--dns"]) else {
        return serde_json::json!({ "route": "unknown" });
    };
    supplemental_dns_in(&text, name).unwrap_or_else(|| serde_json::json!({ "route": "no_supplemental_match" }))
}

fn supplemental_dns_in(text: &str, name: &str) -> Option<serde_json::Value> {
    let primary = text.split("DNS configuration (for scoped queries)").next().unwrap_or("");
    let mut best = None;
    let mut matches = Vec::new();
    for section in primary.split("resolver #").skip(1) {
        if !field(section, "flags").is_some_and(|flags| flags.split(',').any(|f| f.trim() == "Supplemental")) {
            continue;
        }
        let Some(domain) = field(section, "domain") else { continue };
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !crate::dns::under_suffix(name, &domain) {
            continue;
        }
        let order = field(section, "order").and_then(|s| s.parse::<u32>().ok());
        let rank = (domain.len(), std::cmp::Reverse(order.unwrap_or(u32::MAX)));
        if best.is_some_and(|current| rank < current) {
            continue;
        }
        if best.is_some_and(|current| rank > current) {
            matches.clear();
        }
        best = Some(rank);
        let nameservers: Vec<_> = section
            .lines()
            .filter_map(|line| {
                let (key, value) = line.trim().split_once(':')?;
                key.trim_end().starts_with("nameserver[").then_some(value.trim())
            })
            .collect();
        let interface = field(section, "if_index").and_then(|s| s.split_once('(')?.1.strip_suffix(')'));
        matches.push(serde_json::json!({ "suffix": domain, "nameservers": nameservers, "interface": interface }));
    }
    best.map(|_| serde_json::json!({ "route": "supplemental", "resolvers": matches }))
}

/// Nom du port matériel d'une interface : « Hardware Port: Wi-Fi » suivi de « Device: en0 ».
fn hardware_port<'a>(ports: &'a str, interface: &str) -> Option<&'a str> {
    let mut port = None;
    for line in ports.lines() {
        if let Some(name) = line.strip_prefix("Hardware Port: ") {
            port = Some(name.trim());
        } else if line.strip_prefix("Device: ").map(str::trim) == Some(interface) {
            return port;
        }
    }
    None
}

/// Le réglage est attaché au service réseau (« Wi-Fi »), pas au réseau rejoint : rien à refaire.
pub fn keep_system_dns(_config: &Config) -> Result<()> {
    Ok(())
}

fn service_for_interface(text: &str, interface: &str) -> Option<String> {
    let mut service = None;
    for line in text.lines() {
        if let Some((order, name)) = line.split_once(") ")
            && let Some(order) = order.strip_prefix('(')
        {
            service = order.parse::<u32>().is_ok().then_some(name.trim());
        }
        if let Some((_, device)) = line.split_once(", Device: ")
            && device.trim_end_matches(')') == interface
        {
            return service.map(str::to_owned);
        }
    }
    None
}

pub fn system_dns_uses_relay(config: &Config, interface: &str) -> Option<bool> {
    let services = output("/usr/sbin/networksetup", &["-listnetworkserviceorder"])?;
    let service = service_for_interface(&services, interface)?;
    let current = manual_dns(&service).ok()?;
    let mut addresses: Vec<_> = config.listen.iter().map(|a| a.ip().to_string()).collect();
    addresses.dedup();
    Some(current == addresses)
}

fn manual_dns(service: &str) -> Result<Vec<String>> {
    let current = output("/usr/sbin/networksetup", &["-getdnsservers", service])
        .with_context(|| format!("cannot read DNS settings for {service}"))?;
    parse_manual_dns(&current).with_context(|| format!("unrecognized DNS settings for {service}"))
}

fn parse_manual_dns(current: &str) -> Option<Vec<String>> {
    if current.starts_with("There aren't any DNS Servers set on ") {
        return Some(Vec::new());
    }
    let servers: Vec<_> = current.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    (!servers.is_empty() && servers.iter().all(|s| s.split('%').next().is_some_and(|s| s.parse::<IpAddr>().is_ok())))
        .then(|| servers.into_iter().map(str::to_owned).collect())
}

fn write_dns(service: &str, servers: &[String]) -> bool {
    let mut command = Command::new("/usr/sbin/networksetup");
    command.args(["-setdnsservers", service]).stdin(Stdio::null());
    if servers.is_empty() {
        command.arg("Empty");
    } else {
        command.args(servers);
    }
    command.status().is_ok_and(|s| s.success())
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(untagged)]
enum SavedDns {
    Owned { previous: Vec<String>, applied: Vec<String> },
    // Les anciens journaux ne contiennent que le réglage précédent.
    Legacy(Vec<String>),
}

impl SavedDns {
    fn settings<'a>(&'a self, configured: &'a [String]) -> (&'a [String], &'a [String]) {
        match self {
            Self::Owned { previous, applied } => (previous, applied),
            Self::Legacy(previous) => (previous, configured),
        }
    }

    fn restore(
        &self,
        service: &str,
        configured: &[String],
        current: Result<Vec<String>>,
        write: impl FnOnce(&[String]) -> bool,
    ) -> Result<()> {
        let current = current?;
        let (previous, applied) = self.settings(configured);
        ensure!(!applied.is_empty(), "missing listener addresses for {service}; restore the configuration to retry");
        if current == applied {
            ensure!(write(previous), "cannot restore DNS for {service}");
        } else {
            logbook::log(&format!("preserving changed DNS settings for {service}"));
        }
        Ok(())
    }
}

/// Rétablit les réglages manuels précédents des services que le relais cesse de gérer.
pub fn set_system_dns(config: &Config, relay: bool) -> Result<()> {
    let mut ips: Vec<_> = config.listen.iter().map(|a| a.ip().to_string()).collect();
    ips.dedup();
    update_services(if relay { &config.network_services } else { &[] }, &ips)
}

fn update_services(services: &[String], ips: &[String]) -> Result<()> {
    let _write = DNS_WRITE.try_lock().map_err(|_| anyhow::anyhow!("system DNS is already being updated"))?;
    let mut journal = DnsJournal::<SavedDns>::load(Path::new(DNS_JOURNAL))?;
    let mut failures = Vec::new();
    let before = journal.entries.len();
    journal.entries.retain(|service, saved| {
        if services.contains(service) {
            return true;
        }
        if let Err(error) = saved.restore(service, ips, manual_dns(service), |previous| write_dns(service, previous)) {
            failures.push(format!("{error:#}"));
            return true;
        }
        false
    });
    if journal.entries.len() != before {
        journal.save()?;
    }
    if !services.is_empty() {
        let known = output("/usr/sbin/networksetup", &["-listallnetworkservices"]).context("networksetup")?;
        for service in services {
            if known.lines().any(|l| l.trim_start_matches('*') == service)
                && let Err(error) = take_over_dns(service, ips, &mut journal)
            {
                failures.push(format!("{error:#}"));
            }
        }
    }
    ensure!(failures.is_empty(), "DNS not set for: {}", failures.join(", "));
    Ok(())
}

fn take_over_dns(service: &str, ips: &[String], journal: &mut DnsJournal<SavedDns>) -> Result<()> {
    let mut current = manual_dns(service)?;
    if let Some(saved) = journal.entries.get(service) {
        let (previous, applied) = saved.settings(ips);
        if current != applied {
            logbook::log(&format!("preserving changed DNS settings for {service}"));
            return Ok(());
        }
        if current == ips {
            if matches!(saved, SavedDns::Legacy(_)) {
                journal.entries.insert(service.to_owned(), SavedDns::Owned { previous: previous.to_vec(), applied: ips.to_vec() });
                journal.save()?;
            }
            return Ok(());
        }
        // Un redémarrage change les adresses d'écoute : rendre l'ancien réglage
        // avant de journaliser la nouvelle prise en charge.
        ensure!(write_dns(service, previous), "cannot restore DNS for {service}");
        journal.entries.remove(service);
        journal.save()?;
        current = manual_dns(service)?;
    }
    if current == ips {
        return Ok(());
    }
    journal.entries.insert(service.to_owned(), SavedDns::Owned { previous: current, applied: ips.to_vec() });
    if let Err(error) = journal.save() {
        journal.entries.remove(service);
        return Err(error);
    }
    if write_dns(service, ips) {
        return Ok(());
    }
    let saved = &journal.entries[service];
    saved
        .restore(service, ips, manual_dns(service), |previous| write_dns(service, previous))
        .with_context(|| format!("cannot roll back failed DNS takeover for {service}"))?;
    journal.entries.remove(service);
    journal.save()?;
    anyhow::bail!("cannot set DNS for {service}")
}

/// Utilisateur de la session graphique : (uid, nom). Personne à l'écran de connexion.
fn console_user() -> Option<(String, String)> {
    let uid = output("/usr/bin/stat", &["-f", "%u", "/dev/console"])?.trim().to_owned();
    let name = output("/usr/bin/stat", &["-f", "%Su", "/dev/console"])?.trim().to_owned();
    (uid != "0").then_some((uid, name))
}

/// Lance un programme dans la session de l'utilisateur (le service tourne en root).
fn as_console_user(program: &str, args: &[&str]) -> Result<()> {
    let (uid, name) = console_user().context("no graphical user session")?;
    let mut command = Command::new("/bin/launchctl");
    command.args(["asuser", &uid, "/usr/bin/sudo", "-u", &name, program]).args(args);
    let status = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    ensure!(status.success(), "{program}: {status}");
    Ok(())
}

/// Titre et texte passés en arguments à osascript : aucun échappement à faire.
pub fn notify(title: &str, body: &str) {
    logbook::log(&format!("notification: {title}"));
    if let Err(error) = as_console_user(
        "/usr/bin/osascript",
        &["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", title, body],
    ) {
        logbook::log(&format!("notification delivery failed: {error}"));
    }
}

/// `abdns logs` : le journal écrit par launchd (installation manuelle, Homebrew ou Nix).
pub fn logs(follow: bool, lines: u32) -> Command {
    let mut command = Command::new("/usr/bin/tail");
    command.arg("-n").arg(lines.to_string());
    if follow {
        command.arg("-F");
    }
    command.arg(format!("{LOG_DIR}/abdns.log"));
    command
}

pub fn open(url: &str) -> Result<()> {
    as_console_user("/usr/bin/open", &[url])
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn plist(program: &Path, config: &Path) -> String {
    let arguments = [program.to_string_lossy().into_owned(), "--config".into(), config.to_string_lossy().into_owned()]
        .iter()
        .map(|a| format!("\t\t<string>{}</string>\n", xml_escape(a)))
        .collect::<String>();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>{LABEL}</string>\n\t<key>ProgramArguments</key>\n\t<array>\n{arguments}\t</array>\n\
\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ThrottleInterval</key>\n\t<integer>30</integer>\n\t<key>SoftResourceLimits</key>\n\t<dict><key>NumberOfFiles</key><integer>1024</integer></dict>\n\
\t<key>StandardOutPath</key>\n\t<string>{LOG_DIR}/abdns.log</string>\n\t<key>StandardErrorPath</key>\n\t<string>{LOG_DIR}/abdns.log</string>\n</dict>\n</plist>\n"
    )
}

fn launchctl(args: &[&str]) -> bool {
    Command::new("/bin/launchctl").args(args).stdin(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Service launchd sans gestionnaire de paquets : abdnsd installé à côté d'abdns.
pub fn prepare_service_log() -> Result<()> {
    let entries = match std::fs::read_dir(LOG_DIR) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_file() && (name == "abdns.log" || name.starts_with("abdns.log.")) {
            logbook::restrict_existing_log(&entry.path()).with_context(|| format!("cannot restrict {}", entry.path().display()))?;
        }
    }
    Ok(())
}

pub fn install(config: &Path) -> Result<()> {
    let program = std::env::current_exe()?.canonicalize()?.with_file_name("abdnsd");
    ensure!(program.exists(), "{} not found next to abdns", program.display());
    let config = config.canonicalize().with_context(|| format!("{} not found", config.display()))?;
    std::fs::create_dir_all(LOG_DIR)?;
    std::fs::write(PLIST, plist(&program, &config)).with_context(|| format!("cannot write {PLIST} (run with sudo)"))?;
    // Rotation à 1 Mio, 3 générations compressées.
    std::fs::write(NEWSYSLOG, format!("{LOG_DIR}/abdns.log 600 3 1024 * Z\n"))?;
    launchctl(&["bootout", &format!("system/{LABEL}")]);
    ensure!(launchctl(&["bootstrap", "system", PLIST]), "launchctl bootstrap {PLIST} failed");
    Ok(())
}

pub fn uninstall(config: Option<&Config>) -> Result<()> {
    launchctl(&["bootout", &format!("system/{LABEL}")]);
    for path in [PLIST, NEWSYSLOG] {
        if Path::new(path).exists() {
            std::fs::remove_file(path).with_context(|| format!("cannot remove {path} (run with sudo)"))?;
        }
    }
    match config {
        Some(config) => set_system_dns(config, false),
        None => update_services(&[], &[]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplemental_resolvers_pick_the_most_specific_suffix_and_order() {
        let text = "
DNS configuration
resolver #1
  domain : example.com.
  nameserver[0] : 192.0.2.1
  flags : Supplemental, Request A records
  order : 1
resolver #2
  domain : vpn.example.com.
  nameserver[0] : 100.100.100.100
  if_index : 28 (utun5)
  flags : Supplemental
  order : 2
resolver #3
  domain : vpn.example.com.
  nameserver[0] : 192.0.2.3
  flags : Supplemental
  order : 3
DNS configuration (for scoped queries)
resolver #1
  domain : host.vpn.example.com.
  flags : Supplemental
  order : 0";
        let route = supplemental_dns_in(text, "host.vpn.example.com").unwrap();
        assert_eq!(route["resolvers"].as_array().unwrap().len(), 1);
        assert_eq!(route["resolvers"][0]["nameservers"][0], "100.100.100.100");
        assert_eq!(route["resolvers"][0]["interface"], "utun5");
        assert!(supplemental_dns_in(text, "notexample.com").is_none());
    }

    #[test]
    fn default_route() {
        let ipv6 =
            super::default_route(|args| args.contains(&"-inet6").then(|| "gateway: fe80::1%en0\ninterface: en0".to_owned())).unwrap();
        assert_eq!(field(&ipv6, "interface"), Some("en0"));
        let route =
            "   route to: default\ndestination: default\n    gateway: 172.20.10.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE>\n";
        assert_eq!(field(route, "interface"), Some("en0"));
        assert_eq!(field(route, "gateway"), Some("172.20.10.1"));
    }

    #[test]
    fn lease() {
        let packet = "op = BOOTREPLY\nrouter (ip_mult): {172.20.10.1}\ndomain_name_server (ip_mult): {172.20.10.1, 127.0.0.1, 10.0.0.53}\ndomain_name (string): Home.\nend (none):\n";
        assert_eq!(dhcp_dns(packet), vec!["172.20.10.1".parse::<IpAddr>().unwrap(), "10.0.0.53".parse().unwrap()]);
        assert_eq!(dhcp_domain(packet).as_deref(), Some("home"));
        assert!(dhcp_dns("op = BOOTREPLY\n").is_empty());
        assert_eq!(dhcp_domain("domain_name (string): a b\n"), None);
    }

    #[test]
    fn selects_dns_coverage_for_the_active_device() {
        let services = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) USB Ethernet\n(Hardware Port: USB Ethernet, Device: en5)\n";
        assert_eq!(service_for_interface(services, "en5").as_deref(), Some("USB Ethernet"));
        assert_eq!(service_for_interface(services, "utun1"), None);
    }

    #[test]
    fn reads_manual_dns_before_takeover() {
        assert_eq!(parse_manual_dns("There aren't any DNS Servers set on Wi-Fi.\n"), Some(Vec::new()));
        assert_eq!(parse_manual_dns("192.0.2.4\nfe80::1%en0\n"), Some(vec!["192.0.2.4".to_owned(), "fe80::1%en0".to_owned()]),);
        assert!(parse_manual_dns("networksetup error").is_none());
    }

    #[test]
    fn restores_only_settings_still_owned_by_abdns() {
        let previous = vec!["192.0.2.4".to_owned()];
        let applied = vec!["127.0.0.1".to_owned(), "::1".to_owned()];
        let saved = SavedDns::Owned { previous: previous.clone(), applied: applied.clone() };
        let changed_config = vec!["127.0.0.2".to_owned()];
        let mut written = None;
        saved
            .restore("Wi-Fi", &changed_config, Ok(applied.clone()), |servers| {
                written = Some(servers.to_vec());
                true
            })
            .unwrap();
        assert_eq!(written.as_ref(), Some(&previous));
        for current in [Vec::new(), previous.clone(), vec![applied[1].clone(), applied[0].clone()]] {
            saved.restore("Wi-Fi", &applied, Ok(current), |_| panic!("overwrote a manual change")).unwrap();
        }
        assert!(saved.restore("Wi-Fi", &applied, Err(anyhow::anyhow!("unreadable")), |_| panic!("wrote without reading")).is_err());
        assert!(saved.restore("Wi-Fi", &applied, Ok(applied.clone()), |_| false).is_err());

        let legacy: SavedDns = serde_json::from_str("[]").unwrap();
        let mut restored_dhcp = false;
        legacy
            .restore("Wi-Fi", &applied, Ok(applied.clone()), |servers| {
                restored_dhcp = servers.is_empty();
                true
            })
            .unwrap();
        assert!(restored_dhcp);
        assert!(legacy.restore("Wi-Fi", &[], Ok(Vec::new()), |_| panic!("unknown legacy owner")).is_err());
        saved.restore("Wi-Fi", &[], Ok(applied), |servers| servers == previous).unwrap();
    }

    #[test]
    fn hardware_ports() {
        let ports = "\nHardware Port: Ethernet Adapter (en4)\nDevice: en4\nEthernet Address: x\n\nHardware Port: Wi-Fi\nDevice: en0\nEthernet Address: y\n";
        assert_eq!(hardware_port(ports, "en0"), Some("Wi-Fi"));
        assert_eq!(hardware_port(ports, "en4"), Some("Ethernet Adapter (en4)"));
        assert_eq!(hardware_port(ports, "utun3"), None);
    }

    #[test]
    fn launchd_plist() {
        let p = plist(Path::new("/usr/local/bin/abdnsd"), Path::new("/etc/abdns/config.toml"));
        assert!(p.contains("<string>com.abnd.abdns</string>"));
        assert!(p.contains(
            "<string>/usr/local/bin/abdnsd</string>\n\t\t<string>--config</string>\n\t\t<string>/etc/abdns/config.toml</string>\n\t</array>"
        ));
    }
}
