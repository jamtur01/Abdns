//! Filtrage local des suffixes avant le cache ou un envoi réseau.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result, ensure};

#[derive(Default)]
pub(crate) struct Blocklist(HashSet<String>);

impl Blocklist {
    pub(crate) fn read(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else { return Ok(Self::default()) };
        let contents = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&contents).with_context(|| format!("invalid blocklist {}", path.display()))
    }

    fn parse(contents: &str) -> Result<Self> {
        let mut names = HashSet::new();
        for (number, line) in contents.lines().enumerate() {
            let name = line.split('#').next().unwrap_or_default().trim();
            if name.is_empty() {
                continue;
            }
            let name = name.strip_suffix('.').unwrap_or(name);
            ensure!(valid_suffix(name), "line {}: expected one ASCII domain suffix", number + 1);
            names.insert(name.to_ascii_lowercase());
        }
        Ok(Self(names))
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn blocks(&self, mut name: &str) -> bool {
        loop {
            if self.0.contains(name) {
                return true;
            }
            let Some((_, parent)) = name.split_once('.') else { return false };
            name = parent;
        }
    }
}

pub(crate) fn valid_suffix(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_complete_labels_and_accepts_comments() {
        let blocklist = Blocklist::parse("# example\nAds.Example. # note\nads.example\n").unwrap();
        assert_eq!(blocklist.len(), 1);
        assert!(blocklist.blocks("ads.example"));
        assert!(blocklist.blocks("sub.ads.example"));
        assert!(!blocklist.blocks("goodads.example"));
        assert!(!blocklist.blocks("ads.example.org"));
        assert!(Blocklist::parse("https://ads.example").is_err());
    }
}
