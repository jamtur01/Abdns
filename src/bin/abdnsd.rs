//! abdnsd : le service. Relais DNS local, client DoH, garde et canal de commande.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use abdns::config::{self, Config};
use abdns::i18n::Text;
use abdns::{control, doh, guard, logbook, platform, relay, rt};
use anyhow::{Context, Result, ensure};

const USAGE: &str = "Usage: abdnsd [--config FILE] [--no-system]
  Run the abdns service (as root). The configuration is read again whenever it changes.
  --no-system   leave the system DNS untouched (testing)
See abdnsd(8) and abdns(1).";

/// Relancé toutes les 30 s par le système après un échec : une notification par heure suffit.
fn notify_failure(config: &Config, error: &anyhow::Error) {
    let marker = config.state_dir.join("failure-notified");
    let recent = std::fs::metadata(&marker).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e.as_secs() < 3600));
    if !recent {
        std::fs::write(&marker, b"").ok();
        let text = Text(config.language);
        platform::notify(&text.stopped_title(), &text.stopped_body(&format!("{error:#}")));
    }
}

#[cfg(unix)]
fn lock_system_dns(path: &Path) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot open DNS ownership lock {}", path.display()))?;
    // SAFETY: the File owns a valid descriptor for the lifetime of the lock.
    if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            anyhow::bail!("another abdnsd instance already manages system DNS");
        }
        return Err(error).context("cannot lock system DNS ownership");
    }
    Ok(file)
}

fn run(config_path: &Path, system: bool) -> Result<()> {
    let config = Config::read(config_path)?;
    #[cfg(unix)]
    let _system_lock = system.then(|| lock_system_dns(Path::new("/var/run/abdns-system.lock"))).transpose()?;
    ensure!(
        !system || config.listen.iter().all(|addr| addr.port() == 53),
        "system DNS requires listen on port 53; use --no-system to test other ports"
    );

    std::fs::create_dir_all(&config.state_dir).with_context(|| format!("cannot create {}", config.state_dir.display()))?;
    logbook::prepare_clear_log(&config.clear_log)?;
    #[cfg(target_os = "macos")]
    if system {
        platform::prepare_service_log()?;
    }
    let config = Arc::new(config);
    if system {
        // Le panic hook restaure les réglages que ce processus a modifiés.
        let config = config.clone();
        let owner = std::thread::current().id();
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().id() == owner
                && let Err(error) = platform::set_system_dns(&config, false)
            {
                logbook::log(&format!("cannot restore system DNS: {error:#}"));
            }
            default(info);
        }));
    }
    let stop = Arc::new(AtomicBool::new(false));
    rt::on_stop(&stop).context("cannot handle stop signals")?;
    let signals = Arc::new(control::Signals::default());
    let started = doh::Resolver::new(&config).and_then(|resolver| {
        let shared = relay::Shared::new(resolver, config.clear_log.clone());
        relay::start(&config.listen, &shared)?;
        // Sans canal de commande, le DNS doit continuer : `abdns status` lit alors le fichier d'état.
        if let Err(error) = control::serve(config.clone(), shared.clone(), signals.clone()) {
            logbook::log(&format!("control channel unavailable: {error:#}"));
        }
        Ok(shared)
    });
    let shared = match started {
        Ok(shared) => shared,
        Err(error) => {
            if system {
                if let Err(error) = platform::set_system_dns(&config, false) {
                    logbook::log(&format!("cannot restore system DNS: {error:#}"));
                }
                notify_failure(&config, &error);
            }
            return Err(error);
        }
    };
    if let Err(error) = remove_status(&config) {
        logbook::log(&format!("{error:#}"));
    }
    std::fs::remove_file(config.state_dir.join("failure-notified")).ok();
    if !guard::wait_encrypted(&shared.resolver(), 15, &stop) {
        logbook::log("no encrypted server answers yet: the guard will decide");
    }
    if system
        && !stop.load(Ordering::SeqCst)
        && let Err(error) = platform::set_system_dns(&config, true)
    {
        logbook::log(&format!("{error:#}"));
        platform::notify("abdns", &format!("{error:#}"));
    }
    let servers: Vec<&str> = config.server.iter().map(|s| s.name.as_str()).collect();
    logbook::log(&format!("abdnsd {} ready on {:?}; servers: {}", env!("CARGO_PKG_VERSION"), config.listen, servers.join(", ")));
    guard::Guard::new(config.clone(), config_path.to_path_buf(), system, shared, signals).run(&stop);
    let restored = if system { platform::set_system_dns(&config, false) } else { Ok(()) };
    std::fs::remove_file(control::socket_path(&config)).ok();
    let removed = remove_status(&config);
    restored.context("cannot restore system DNS")?;
    removed?;
    logbook::log("stopped");
    Ok(())
}

fn remove_status(config: &Config) -> Result<()> {
    let path = guard::state_file(config);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot remove {}", path.display())),
    }
}

fn main() -> Result<()> {
    let mut config_path = config::default_path();
    let mut system = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = PathBuf::from(args.next().context("--config needs a file")?),
            "--no-system" => system = false,
            "--version" | "-V" => {
                println!("abdnsd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => {
                ensure!(false, "unknown argument: {other}\n{USAGE}");
            }
        }
    }
    run(&config_path, system)
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn only_one_instance_owns_system_dns() {
        let path = std::env::temp_dir().join(format!("abdns-lock-test-{}", std::process::id()));
        let owner = super::lock_system_dns(&path).unwrap();
        assert!(super::lock_system_dns(&path).is_err());
        drop(owner);
        drop(super::lock_system_dns(&path).unwrap());
        std::fs::remove_file(path).unwrap();
    }
}
