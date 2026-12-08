//! Journal du service (sortie d'erreur, recueillie par launchd, systemd ou Windows) et
//! journal des domaines demandés en clair.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Au-delà, le journal des domaines en clair passe en `.1` (une seule génération gardée).
const CLEAR_LOG_MAX: u64 = 5 * 1024 * 1024;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Date UTC « AAAA-MM-JJ HH:MM:SS UTC » (algorithme des jours civils de H. Hinnant).
pub fn date(secs: u64) -> String {
    let days = (secs / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let t = secs % 86_400;
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC", t / 3600, t / 60 % 60, t % 60)
}

pub fn log(message: &str) {
    eprintln!("{} {message}", date(now()));
}

#[cfg(unix)]
fn private_file(file: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let permissions = file.metadata()?.permissions();
    if permissions.mode() & 0o777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_file(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn restrict_existing_log(path: &Path) -> std::io::Result<()> {
    match OpenOptions::new().append(true).open(path) {
        Ok(file) => private_file(&file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn prepare_clear_log(path: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    for path in [path.to_path_buf(), path.with_extension("log.1")] {
        restrict_existing_log(&path).with_context(|| format!("cannot restrict {}", path.display()))?;
    }
    Ok(())
}

fn append_clear(path: &Path, line: &str) -> std::io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.len() > CLEAR_LOG_MAX) {
        restrict_existing_log(path)?;
        fs::rename(path, path.with_extension("log.1"))?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    private_file(&file)?;
    file.write_all(line.as_bytes())
}

pub fn clear_name(path: &Path, network: &str, name: &str) {
    let line = format!("{} {network} {name}\n", date(now()));
    if let Err(error) = append_clear(path, &line) {
        log(&format!("{}: {error}", path.display()));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn date() {
        assert_eq!(super::date(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(super::date(1_793_630_460), "2026-11-02 14:41:00 UTC");
        assert_eq!(super::date(951_782_400), "2000-02-29 00:00:00 UTC");
    }
}
