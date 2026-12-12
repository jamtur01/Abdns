//! abdns : l'outil de l'utilisateur. Pilote abdnsd par son canal local, vérifie la
//! configuration, montre les journaux ; installe le service quand aucun gestionnaire de
//! paquets ne s'en charge.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use abdns::config::{self, Config};
use abdns::control::{self, Request};
use abdns::guard;
use abdns::i18n::{Lang, Text};
use abdns::platform;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

const USAGE: &str = "Usage: abdns [--config FILE] [--json] <command>
  status                       mode, servers, network, names sent in clear
  explain NAME                 show system DNS and the relay policy for a name
  test                         query the local listener and each upstream
  mode auto|encrypted|local    select automatic, encrypted, or temporary portal DNS (administrators); auto by default
  reload                       read the configuration again now (administrators)
  check                        validate the configuration file, like sshd -t
  logs [-f] [-n LINES]         show the service log (-f: follow)
  token [SERVER]               store a server token pasted or piped as one line (as root)
  install                      install and start abdnsd without a package manager (as root, macOS and Linux)
  uninstall                    stop and remove abdnsd, restore the network DNS (as root, macOS and Linux)
  completions bash|zsh|fish    print a shell completion script
  version                      print the version
See abdns(1) and abdnsd(8).";

fn say(lang: Lang, en: &str, fr: &str) -> String {
    if lang == Lang::Fr { fr.to_owned() } else { en.to_owned() }
}

/// Le service par son canal ; pour `status` sans droit sur le canal, le fichier d'état.
fn ask(config: &Config, request: &Request) -> Result<Value> {
    match control::request(&control::socket_path(config), request) {
        Ok(value) => Ok(value),
        Err(error) if *request == Request::Status => control::status(config).with_context(|| format!("{error:#}")),
        Err(error) => Err(error.context(say(
            config.language,
            "is abdnsd running, and are you an administrator?",
            "abdnsd tourne-t-il, et êtes-vous administrateur ?",
        ))),
    }
}

fn print_status(lang: Lang, status: &Value) {
    let mode = match (status["mode"].as_str(), status["forced"].as_str()) {
        (Some("local"), Some("local")) => say(lang, "network DNS, in clear (forced)", "DNS du réseau, en clair (imposé)"),
        (Some("local"), _) => say(lang, "network DNS, in clear", "DNS du réseau, en clair"),
        (_, Some("encrypted")) => say(lang, "encrypted (forced)", "chiffré (imposé)"),
        _ => say(lang, "encrypted", "chiffré"),
    };
    println!("{:<12}{mode}", "Mode");
    let coverage = match status["system_dns"].as_str() {
        Some("relay") => say(lang, "active interface uses abdns", "l’interface active utilise abdns"),
        Some("other") => say(lang, "active interface uses another resolver", "l’interface active utilise un autre résolveur"),
        Some("unmanaged") => say(lang, "unmanaged (--no-system)", "non géré (--no-system)"),
        _ => say(lang, "coverage unknown", "couverture inconnue"),
    };
    println!("{:<12}{coverage}", say(lang, "System DNS", "DNS système"));
    let answering = status["answering_server"].as_str();
    let servers: Vec<String> = status["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let name = s["name"].as_str().unwrap_or("?");
            let mark = if Some(name) == answering {
                "●"
            } else if s["up"] == true {
                "✓"
            } else {
                "✗"
            };
            format!("{mark} {name}")
        })
        .collect();
    println!("{:<12}{}", say(lang, "Servers", "Serveurs"), servers.join("   "));
    if let Some(network) = status["network"].as_object() {
        let dns: Vec<&str> = network["dns"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        println!(
            "{:<12}{} ({}), DNS {}",
            say(lang, "Network", "Réseau"),
            network["name"].as_str().unwrap_or("?"),
            network["interface"].as_str().unwrap_or("?"),
            if dns.is_empty() { "-".to_owned() } else { dns.join(", ") }
        );
    }
    if let Some(count) = status["blocked_suffixes"].as_u64().filter(|count| *count > 0) {
        println!("{:<12}{count}", say(lang, "Blocklist", "Blocages"));
    }
    if let Some(seconds) = status["portal_remaining_seconds"].as_u64() {
        println!("{:<12}{} s", say(lang, "Portal", "Portail"), seconds);
    }
    if let Some(since) = status["clear_since"].as_str() {
        println!("{:<12}{since}", say(lang, "In clear", "En clair"));
    }
    println!("{:<12}{}", say(lang, "Names", "Domaines"), status["clear_names"]);
    println!("{:<12}{}", say(lang, "Checked", "Contrôle"), status["checked"].as_str().unwrap_or("-"));
}

fn explain(config: &Config, name: &str, json: bool) -> Result<()> {
    let mut result = ask(config, &Request::Explain { name: name.to_owned() })?;
    #[cfg(target_os = "macos")]
    let system = platform::supplemental_dns(result["name"].as_str().context("missing DNS name")?);
    #[cfg(not(target_os = "macos"))]
    let system = serde_json::json!({ "route": "uninspected" });
    result["system"] = system;
    if json {
        println!("{result:#}");
    } else {
        println!("{}", result["name"].as_str().unwrap_or(name));
        println!("{}: {}", say(config.language, "System resolver", "Résolveur du système"), result["system"]);
        println!("{}: {}", say(config.language, "If sent to Abdns", "Si envoyé à Abdns"), result["relay"]);
    }
    Ok(())
}

/// Interroge le relais depuis le processus client, indépendamment du canal de commande.
fn listener_test(config: &Config) -> Value {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    let name = say(config.language, "Local listener", "Relais local");
    let mut addr =
        config.listen.iter().find(|addr| addr.ip().is_loopback() || addr.ip().is_unspecified()).copied().unwrap_or(config.listen[0]);
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() });
    }
    let query = abdns::dns::query(0x6162, &guard::probe_name(), 1);
    let started = Instant::now();
    let mut row = json!({ "kind": "listener", "name": name, "address": addr, "ok": false });
    match abdns::relay::exchange(addr, &query, false, Duration::from_secs(4)) {
        Ok(reply) => {
            let code = abdns::dns::rcode(&reply);
            row["rcode"] = json!(code);
            match code {
                Some(0 | abdns::dns::NXDOMAIN) => row["ok"] = json!(true),
                Some(abdns::dns::SERVFAIL) => row["error"] = json!("SERVFAIL"),
                Some(other) => row["error"] = json!(format!("unexpected DNS RCODE {other}")),
                None => row["error"] = json!("missing DNS response code"),
            }
        }
        Err(error) => row["error"] = json!(format!("{error:#}")),
    }
    row["ms"] = json!(started.elapsed().as_millis());
    row
}

fn run_test(config: &Config, json: bool) -> Result<()> {
    let listener = listener_test(config);
    let mut results = match ask(config, &Request::Test) {
        Ok(Value::Array(upstreams)) => upstreams,
        Ok(_) => bail!("invalid upstream test results"),
        Err(error) if !json => {
            print_test(&[listener]);
            return Err(error);
        }
        Err(error) => vec![json!({ "kind": "control", "name": "Upstream tests", "ok": false, "error": format!("{error:#}") })],
    };
    results.push(listener);
    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        print_test(&results);
    }
    if results.iter().any(|row| row["ok"] != true) {
        std::process::exit(1);
    }
    Ok(())
}

fn print_test(results: &[Value]) {
    for server in results {
        let name = server["name"].as_str().unwrap_or("?");
        if server["ok"] == true {
            let answer = match server["rcode"].as_u64() {
                Some(0) => " NOERROR",
                Some(3) => " NXDOMAIN",
                _ => "",
            };
            println!("✓ {name:<28}{:>6} ms{answer}", server["ms"]);
        } else {
            println!("✗ {name:<28}{}", server["error"].as_str().unwrap_or("error"));
        }
    }
}

/// `abdns check` : la configuration se lit, et chaque jeton existe.
fn check(path: &Path) -> Result<()> {
    let config = Config::read(path)?;
    config.check_blocklist()?;
    let lang = config.language;

    let mut servers = Vec::new();
    for (index, server) in config.server.iter().enumerate() {
        let token = match &server.token_file {
            None => String::new(),
            Some(file) => match std::fs::metadata(file) {
                Ok(info) if info.is_file() => format!(" ({} {})", say(lang, "token", "jeton"), file.display()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    bail!("{}: {} {}", server.name, say(lang, "missing token file", "fichier de jeton absent :"), file.display())
                }
                Ok(_) => bail!("{}: expected a token file at {}", server.name, file.display()),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    format!(" ({} {})", say(lang, "token metadata inaccessible:", "métadonnées du jeton inaccessibles :"), file.display())
                }
                Err(error) => return Err(error).with_context(|| format!("cannot check {}", file.display())),
            },
        };
        servers.push(format!("  {}. {}  {}{token}", index + 1, server.name, server.url.trim_end_matches('/')));
    }
    let fallback = if config.local_fallback { say(lang, "yes", "oui") } else { say(lang, "no", "non") };
    println!("{} {}", say(lang, "Configuration OK:", "Configuration valide :"), path.display());
    for server in servers {
        println!("{server}");
    }
    println!("  {}: {fallback}", say(lang, "local fallback", "dernier recours local"));
    Ok(())
}

/// Jeton seul, ou adresse DoH complète dont il est le dernier segment ; pour le serveur nommé,
/// ou le seul serveur qui a un `token_file`.
fn store_token(config: &Config, server: Option<&str>) -> Result<()> {
    let candidates: Vec<_> = config.server.iter().filter(|s| s.token_file.is_some() && server.is_none_or(|n| s.name == n)).collect();
    let target = match candidates.as_slice() {
        [one] => *one,
        [] => bail!("no server with token_file{}", server.map(|n| format!(" named {n}")).unwrap_or_default()),
        _ => bail!("several servers have a token_file: name one (abdns token \"NAME\")"),
    };
    let path = target.token_file.as_ref().context("token_file")?;
    if cfg!(unix) && std::io::stdin().is_terminal() {
        eprint!("{} ", say(config.language, "Paste the URL or token, then Enter:", "Collez l'adresse ou le jeton, puis Entrée :"));
        std::io::stderr().flush()?;
    }
    let input = platform::read_secret_line().context("cannot read token from standard input")?;
    let token = input.trim().trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    ensure!(config::valid_token(token), "no valid token on standard input");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut f| f.write_all(format!("{token}\n").as_bytes()))
        .with_context(|| format!("cannot write {}", path.display()))?;
    println!("{}", Text(config.language).token_saved(&path.display().to_string()));
    let socket = control::socket_path(config);
    if socket.exists() {
        control::request(&socket, &Request::Reload).context("token saved, but could not request a reload from abdnsd")?;
        println!("{}", say(config.language, "abdnsd reload requested", "relecture demandée à abdnsd"));
    }
    Ok(())
}

fn completions(shell: &str) -> Result<()> {
    let script = match shell {
        "bash" => include_str!("../../completions/abdns.bash"),
        "zsh" => include_str!("../../completions/_abdns"),
        "fish" => include_str!("../../completions/abdns.fish"),
        other => bail!("unknown shell: {other} (bash, zsh, fish)"),
    };
    print!("{script}");
    Ok(())
}

fn logs(args: &[&str]) -> Result<()> {
    let mut follow = false;
    let mut lines = 50;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "-f" | "--follow" => follow = true,
            "-n" => lines = args.next().context("-n needs a number")?.parse()?,
            other => bail!("unknown option: {other}"),
        }
    }
    let status = platform::logs(follow, lines).status().context("cannot show the log")?;
    std::process::exit(status.code().unwrap_or(1));
}

fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path: Option<PathBuf> = None;
    if let Some(i) = args.iter().position(|a| a == "--config") {
        ensure!(i + 1 < args.len(), "--config needs a file\n{USAGE}");
        config_path = Some(PathBuf::from(args.remove(i + 1)));
        args.remove(i);
    }
    let json = args.iter().position(|a| a == "--json").map(|i| args.remove(i)).is_some();
    let path = config_path.unwrap_or_else(config::default_path);
    let read = || Config::read(&path);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["status"] => {
            let config = read()?;
            let status = ask(&config, &Request::Status)?;
            if json {
                println!("{status:#}");
            } else {
                print_status(config.language, &status);
            }
            Ok(())
        }
        ["explain", name] => explain(&read()?, name, json),
        ["test"] => run_test(&read()?, json),
        ["mode", mode] => {
            let config = read()?;
            guard::Force::parse(mode).with_context(|| format!("unknown mode: {mode} (auto, encrypted, local)"))?;
            ask(&config, &Request::Mode { mode: (*mode).to_owned() })?;
            if *mode == "local" {
                println!(
                    "{}",
                    say(config.language, "Portal login requested (up to 5 minutes)", "Connexion au portail demandée (5 minutes maximum)")
                );
            } else {
                println!("{}", Text(config.language).mode_set(mode));
            }
            Ok(())
        }
        ["reload"] => {
            let config = read()?;
            ask(&config, &Request::Reload)?;
            println!("{}", say(config.language, "reload requested", "relecture demandée"));
            Ok(())
        }
        ["check"] => check(&path),
        ["logs", rest @ ..] => logs(rest),
        ["token"] => store_token(&read()?, None),
        ["token", server] => store_token(&read()?, Some(server)),
        ["install"] => {
            read()?;
            platform::install(&path)
        }
        ["uninstall"] => platform::uninstall(read().ok().as_ref()),
        ["completions", shell] => completions(shell),
        ["version" | "--version" | "-V"] => {
            println!("abdns {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}
