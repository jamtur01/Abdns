//! Snapshot persistant des réglages DNS avant une écriture système.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

static WRITE_ID: AtomicU64 = AtomicU64::new(0);

pub(super) struct DnsJournal<T> {
    pub(super) entries: BTreeMap<String, T>,
    path: PathBuf,
}

impl<T: Serialize + DeserializeOwned> DnsJournal<T> {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let read = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(Self { entries: read, path: path.to_owned() })
    }

    pub(super) fn save(&self) -> Result<()> {
        if self.entries.is_empty() {
            return match fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error).with_context(|| format!("cannot remove {}", self.path.display())),
            };
        }
        self.write().with_context(|| format!("cannot save {}", self.path.display()))
    }

    fn write(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = serde_json::to_vec(&self.entries)?;
        let id = WRITE_ID.fetch_add(1, Ordering::Relaxed);
        let temp_path = self.path.with_extension(format!("{}.{}.tmp", std::process::id(), id));
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp_path)?;
        let result = file.write_all(&payload).and_then(|()| file.sync_all()).and_then(|()| fs::rename(&temp_path, &self.path));
        if result.is_err()
            && let Err(error) = fs::remove_file(&temp_path)
        {
            crate::logbook::log(&format!("cannot remove {}: {error}", temp_path.display()));
        }
        result.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_saved_values_in_a_new_process_view() {
        let path = std::env::temp_dir().join(format!("abdns-journal-{}.json", std::process::id()));
        let mut journal = DnsJournal::<Vec<String>>::load(&path).unwrap();
        journal.entries.insert("Wi-Fi".into(), vec!["192.0.2.1".into()]);
        journal.save().unwrap();

        let mut restarted = DnsJournal::<Vec<String>>::load(&path).unwrap();
        assert_eq!(restarted.entries["Wi-Fi"], ["192.0.2.1"]);
        restarted.entries.clear();
        restarted.save().unwrap();
        assert!(!path.exists());
    }
}
