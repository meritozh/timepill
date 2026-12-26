//! Snapshot manifest (`manifest.json`): what was backed up, from where, and
//! what the privacy filter removed.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::modules::Group;

pub const MANIFEST_FILE: &str = "manifest.json";
pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub tool_version: String,
    /// RFC 3339 local time.
    pub created_at: String,
    pub host: HostInfo,
    pub groups: Vec<Group>,
    pub items: Vec<ItemRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// True when only some of the configured groups were backed up
    /// (`timepill backup --groups …`). Such a snapshot is never chosen as the
    /// default restore source while a full one exists, and never pushes a full
    /// snapshot out during pruning. Missing in old manifests (= full).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostInfo {
    /// Hardware model identifier, e.g. `Mac15,9` (no computer name: it often
    /// contains the owner's real name).
    pub machine: String,
    /// Absolute home directory at backup time (used to rewrite paths on restore).
    pub home: String,
    pub macos_version: String,
    pub arch: String,
    /// Random per-install id from `config.toml` (never derived from the
    /// computer name or hardware serial). Empty in old manifests.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine_id: String,
    /// User-editable machine label (`machine_label` in `config.toml`,
    /// defaults to the hardware model). Empty in old manifests.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

impl HostInfo {
    /// Human readable machine name: the label, else the hardware model.
    pub fn display_name(&self) -> &str {
        if !self.label.trim().is_empty() {
            self.label.trim()
        } else if !self.machine.is_empty() {
            &self.machine
        } else {
            "Unknown model"
        }
    }

    /// First characters of the machine id (to tell same-label Macs apart).
    pub fn short_id(&self) -> &str {
        self.machine_id.get(..6).unwrap_or(&self.machine_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemStatus {
    /// Something was backed up.
    Ok,
    /// Nothing found on this machine.
    Empty,
    /// The item failed; see `error`.
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemRecord {
    pub id: String,
    pub group: Group,
    pub name: String,
    pub status: ItemStatus,
    /// Short human readable summary, e.g. "152 formulae, 12 taps".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defaults: Vec<DefaultsEntry>,
    /// Generated artifacts (relative to the item directory), e.g. `Brewfile`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
    /// Paths the privacy filter (or size/binary checks) refused to store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<Excluded>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ItemRecord {
    pub fn new(id: &str, group: Group, name: &str) -> Self {
        ItemRecord {
            id: id.to_string(),
            group,
            name: name.to_string(),
            status: ItemStatus::Ok,
            summary: String::new(),
            files: Vec::new(),
            defaults: Vec::new(),
            artifacts: Vec::new(),
            excluded: Vec::new(),
            notes: Vec::new(),
            warnings: Vec::new(),
            error: None,
        }
    }

    /// True when the item stored anything restorable.
    pub fn has_content(&self) -> bool {
        !self.files.is_empty() || !self.defaults.is_empty() || !self.artifacts.is_empty()
    }

    pub fn redaction_count(&self) -> usize {
        self.files.iter().map(|f| f.redactions.len()).sum()
    }

    /// One-line description for listings.
    pub fn describe(&self) -> String {
        if !self.summary.is_empty() {
            return self.summary.clone();
        }
        let mut parts = Vec::new();
        if !self.files.is_empty() {
            let n = self.files.len();
            parts.push(format!("{n} {}", if n == 1 { "file" } else { "files" }));
        }
        if !self.defaults.is_empty() {
            let domains = self.defaults.len();
            let keys: usize = self.defaults.iter().map(|d| d.keys.len()).sum();
            parts.push(format!(
                "{domains} {} / {keys} {}",
                if domains == 1 { "preference domain" } else { "preference domains" },
                if keys == 1 { "key" } else { "keys" },
            ));
        }
        if !self.artifacts.is_empty() {
            parts.push(self.artifacts.join(", "));
        }
        parts.join(", ")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Path relative to `$HOME`.
    pub rel: String,
    /// Path of the stored copy relative to the item directory.
    pub stored: String,
    pub size: u64,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions: Vec<Redaction>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub was_symlink: bool,
}

/// A scrubbed secret. Only the location and kind are recorded — never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redaction {
    pub line: usize,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefaultsEntry {
    pub domain: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub current_host: bool,
    /// Stored plist relative to the item directory.
    pub stored: String,
    /// Keys stored.
    pub keys: Vec<String>,
    /// Keys dropped by the privacy filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<String>,
    /// Nested keys stripped from the stored values (see `DefaultsSpec::strip_nested`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strip_nested: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Excluded {
    pub path: String,
    pub reason: String,
}

impl Manifest {
    pub fn load(snapshot_dir: &Path) -> Result<Manifest> {
        let path = snapshot_dir.join(MANIFEST_FILE);
        let text = fs::read_to_string(&path).with_context(|| {
            format!(
                "Failed to read {} (is this a timepill snapshot?)",
                path.display()
            )
        })?;
        let manifest: Manifest = serde_json::from_str(&text)
            .with_context(|| format!("Failed to parse {}", path.display()))?;
        if manifest.format > FORMAT_VERSION {
            bail!(
                "Snapshot format version {} is newer than supported version {}; please upgrade timepill",
                manifest.format,
                FORMAT_VERSION
            );
        }
        Ok(manifest)
    }

    pub fn save(&self, snapshot_dir: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        crate::fsutil::write_file(
            &snapshot_dir.join(MANIFEST_FILE),
            text.as_bytes(),
            Some(0o600),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_manifests_load_and_new_fields_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let old = r#"{"format":1,"tool_version":"0.1.0","created_at":"2026-12-17T18:56:14+08:00",
            "host":{"machine":"Mac15,9","home":"/Users/x","macos_version":"26.1","arch":"aarch64"},
            "groups":["shell"],"items":[]}"#;
        fs::write(tmp.path().join(MANIFEST_FILE), old).unwrap();
        let m = Manifest::load(tmp.path()).unwrap();
        assert!(!m.partial);
        assert_eq!(
            (m.host.machine_id.as_str(), m.host.display_name()),
            ("", "Mac15,9")
        );
        let mut m = m;
        m.partial = true;
        m.host.machine_id = "0123456789abcdef".into();
        m.host.label = "Work MacBook".into();
        m.save(tmp.path()).unwrap();
        let m = Manifest::load(tmp.path()).unwrap();
        assert!(m.partial);
        assert_eq!(
            (m.host.display_name(), m.host.short_id()),
            ("Work MacBook", "012345")
        );
    }
}
