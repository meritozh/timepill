//! User configuration (`~/.config/timepill/config.toml`).

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::catalog::ConfigItemSpec;
use crate::fsutil;
use crate::modules::{Group, Item};

pub const DEFAULT_BACKUP_DIR: &str = "~/timepill-backups";
/// iCloud Drive root.
pub const ICLOUD_DRIVE: &str = "~/Library/Mobile Documents/com~apple~CloudDocs";
/// The wizard's iCloud Drive backup location (also searched by `restore` on a
/// Mac without a config).
pub const ICLOUD_BACKUP_DIR: &str = "~/Library/Mobile Documents/com~apple~CloudDocs/timepill";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Where snapshots are written (`~/` allowed). With `repo` set this is
    /// the local clone of that repository.
    pub backup_dir: String,
    /// Private Git repository the backup directory syncs with (like
    /// apple-ship's vault): `backup` commits and pushes, `restore` pulls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Groups selected in the wizard.
    pub groups: Vec<Group>,
    /// Items deselected inside selected groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_items: Vec<String>,
    /// Items that are off by default but were explicitly selected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_items: Vec<String>,
    /// Keep only the newest N snapshots after each backup (0 = keep all).
    #[serde(default)]
    pub keep: usize,
    /// Random id of this Mac (generated on first save). Tells snapshots of
    /// several Macs sharing one backup directory apart; never derived from
    /// the computer name or hardware serial.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine_id: String,
    /// Name shown for this Mac's snapshots (defaults to the hardware model).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine_label: String,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    /// User defined items (same schema as the built-in catalog).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<ConfigItemSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrivacyConfig {
    /// Extra deny globs relative to `$HOME`, e.g. `".config/work/**"`.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Replace API keys / tokens / passwords inside backed-up files with a
    /// placeholder. Off by default: backups go to a private repository and
    /// keep secrets so a restore is complete.
    #[serde(default)]
    pub redact_secrets: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            backup_dir: DEFAULT_BACKUP_DIR.to_string(),
            repo: None,
            groups: Vec::new(),
            disabled_items: Vec::new(),
            enabled_items: Vec::new(),
            keep: 0,
            machine_id: String::new(),
            machine_label: String::new(),
            privacy: PrivacyConfig::default(),
            custom: Vec::new(),
        }
    }
}

const HEADER: &str = "\
# timepill configuration
# Run `timepill init` again to re-select groups and items.
#
# backup_dir      Snapshot destination (local clone path when repo is set)
# repo            Private Git repository URL: auto commit + push after backup, auto pull before restore
# groups          Groups to back up: homebrew apps devtools shell cli terminals editors macos
# disabled_items  Item IDs excluded from selected groups (see `timepill status`)
# enabled_items   Opt-in item IDs explicitly enabled
# keep            Keep only the latest N full snapshots for this Mac after each backup (0 = keep all; other Macs' snapshots are untouched)
# machine_id      Random ID for this Mac to distinguish multiple Macs sharing one backup dir (delete this line if copying config to another Mac)
# machine_label   Display name for this Mac in snapshot listings (defaults to hardware model, e.g. \"Work MacBook\")
# [privacy] exclude = [\".config/work/**\"]   Extra privacy exclude globs relative to HOME
# [privacy] redact_secrets = true   Replace secrets in config files with placeholders (default: false, stored verbatim in private repo)
# [[custom]]      Custom backup items using the same schema as the built-in catalog, e.g.:
#   [[custom]]
#   id = \"cli.mytool\"
#   group = \"cli\"
#   name = \"My Tool\"
#   [[custom.files]]
#   path = \"~/.config/mytool\"
#   include = [\"*.toml\"]

";

impl Config {
    pub fn default_path(home: &Path) -> PathBuf {
        home.join(".config/timepill/config.toml")
    }

    pub fn load(path: &Path) -> Result<Option<Config>> {
        match fs::read_to_string(path) {
            Ok(text) => Ok(Some(toml::from_str(&text).with_context(|| {
                format!(
                    "Invalid config file {} (fix it and retry, or delete it and run `timepill init` to regenerate)",
                    path.display()
                )
            })?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("Failed to read {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let body = toml::to_string_pretty(self)?;
        fsutil::write_file(
            &write_target(path),
            format!("{HEADER}{body}").as_bytes(),
            Some(0o600),
        )
    }

    /// Absolute backup root. `~/` is expanded; a relative value (written by
    /// hand or by an old version) is taken relative to HOME, never to the
    /// current directory.
    pub fn backup_root(&self, home: &Path) -> PathBuf {
        let p = fsutil::expand_tilde(self.backup_dir.trim(), home);
        if p.is_relative() { home.join(p) } else { p }
    }

    /// Fill in `machine_id` (random) and `machine_label` (`default_label()`,
    /// e.g. the hardware model) when missing. Returns true if anything changed.
    pub fn ensure_identity(&mut self, default_label: impl FnOnce() -> String) -> bool {
        let mut changed = false;
        if self.machine_id.trim().is_empty() {
            self.machine_id = new_machine_id();
            changed = true;
        }
        if self.machine_label.trim().is_empty() {
            let label = default_label().trim().to_string();
            if !label.is_empty() {
                self.machine_label = label;
                changed = true;
            }
        }
        changed
    }

    /// Add this config's `machine_id` / `machine_label` to an existing config
    /// file that lacks them, without re-serializing it (the user's comments
    /// and layout are kept). The keys are inserted before the first key or
    /// table header, i.e. always into the root table, and the result is
    /// re-parsed before it is written.
    pub fn persist_identity(&self, path: &Path) -> Result<()> {
        let text =
            fs::read_to_string(path).with_context(|| format!("Failed to read {}", path.display()))?;
        let table: toml::Table = toml::from_str(&text)
            .with_context(|| format!("Invalid config file {}", path.display()))?;
        if let Some(v) = table.get("machine_id")
            && v.as_str() != Some(self.machine_id.as_str())
        {
            bail!("machine_id in config file is empty or invalid: remove that line and re-run to auto-generate one");
        }
        let mut lines = String::new();
        if !table.contains_key("machine_id") && !self.machine_id.is_empty() {
            lines.push_str(&format!(
                "machine_id = {}\n",
                toml::Value::String(self.machine_id.clone())
            ));
        }
        if !table.contains_key("machine_label") && !self.machine_label.is_empty() {
            lines.push_str(&format!(
                "machine_label = {}\n",
                toml::Value::String(self.machine_label.clone())
            ));
        }
        if lines.is_empty() {
            return Ok(());
        }
        let mut at = 0;
        for line in text.split_inclusive('\n') {
            let t = line.trim();
            if !(t.is_empty() || t.starts_with('#')) {
                break;
            }
            at += line.len();
        }
        let sep = if at > 0 && !text[..at].ends_with('\n') {
            "\n"
        } else {
            ""
        };
        let new_text = format!("{}{sep}{lines}{}", &text[..at], &text[at..]);
        let check: Config =
            toml::from_str(&new_text).context("Failed to write machine_id to config file")?;
        if check.machine_id != self.machine_id {
            bail!("Failed to write machine_id to config file");
        }
        fsutil::write_file(&write_target(path), new_text.as_bytes(), Some(0o600))
    }

    /// Whether an item takes part in backups.
    pub fn item_enabled(&self, item: &dyn Item) -> bool {
        if !self.groups.contains(&item.group()) {
            return false;
        }
        if self.disabled_items.iter().any(|i| i == item.id()) {
            return false;
        }
        item.default_enabled() || self.enabled_items.iter().any(|i| i == item.id())
    }

    /// Record the user's choice for one item (keeps the lists minimal).
    pub fn set_item(&mut self, item: &dyn Item, enabled: bool) {
        let id = item.id().to_string();
        self.disabled_items.retain(|i| i != &id);
        self.enabled_items.retain(|i| i != &id);
        match (item.default_enabled(), enabled) {
            (true, false) => self.disabled_items.push(id),
            (false, true) => self.enabled_items.push(id),
            _ => {}
        }
    }
}

/// Write through a symlinked config file (dotfiles repos) instead of
/// replacing the link with a regular file.
fn write_target(path: &Path) -> PathBuf {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    }
}

/// 16 hex characters of randomness (from /dev/urandom; falls back to the
/// randomly keyed std hasher).
pub fn new_machine_id() -> String {
    let mut buf = [0u8; 8];
    let from_urandom = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !from_urandom || buf == [0; 8] {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        h.write_u128(nanos);
        h.write_u32(std::process::id());
        buf = h.finish().to_le_bytes();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Normalize a backup directory entered by the user so that the stored value
/// never depends on the directory timepill is later run from:
/// * `~` / `~/…` and absolute paths are kept;
/// * other relative paths are resolved against `base` (the current directory
///   for `--backup-dir`, HOME in the wizard) and stored as `~/…` when they
///   end up below `home`, otherwise as an absolute path.
pub fn normalize_backup_dir(input: &str, base: &Path, home: &Path) -> Result<String> {
    let input = input.trim();
    if input.is_empty() {
        bail!("Backup directory cannot be empty");
    }
    if input == "~" || input.starts_with("~/") {
        return Ok(input.to_string());
    }
    if input.starts_with('~') {
        bail!("Unsupported path `{input}`: use a ~/ path or an absolute path");
    }
    let p = Path::new(input);
    if p.is_absolute() {
        return Ok(input.to_string());
    }
    let abs = lexical_normalize(&base.join(p));
    Ok(fsutil::tilde(&abs, home))
}

/// Remove `.` and resolve `..` components without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(c);
                }
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("c/config.toml");
        let cfg = Config {
            groups: vec![Group::Shell, Group::Macos],
            disabled_items: vec!["shell.bash".into()],
            ..Default::default()
        };
        cfg.save(&p).unwrap();
        let loaded = Config::load(&p).unwrap().unwrap();
        assert_eq!(loaded.groups, cfg.groups);
        assert_eq!(loaded.disabled_items, cfg.disabled_items);
        assert!(
            Config::load(&tmp.path().join("missing.toml"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn relative_backup_dirs_are_normalized() {
        let home = Path::new("/Users/me");
        let cwd = Path::new("/Users/me/work/dotfiles");
        assert_eq!(
            normalize_backup_dir("rel-backups", cwd, home).unwrap(),
            "~/work/dotfiles/rel-backups"
        );
        assert_eq!(normalize_backup_dir("../b", cwd, home).unwrap(), "~/work/b");
        assert_eq!(
            normalize_backup_dir("./x/./y", Path::new("/Volumes/USB"), home).unwrap(),
            "/Volumes/USB/x/y"
        );
        // Wizard input is HOME-relative.
        assert_eq!(
            normalize_backup_dir(" my backups ", home, home).unwrap(),
            "~/my backups"
        );
        assert_eq!(
            normalize_backup_dir("~/timepill-backups", cwd, home).unwrap(),
            "~/timepill-backups"
        );
        assert_eq!(
            normalize_backup_dir("/Volumes/USB/tp", cwd, home).unwrap(),
            "/Volumes/USB/tp"
        );
        assert!(normalize_backup_dir("", cwd, home).is_err());
        assert!(normalize_backup_dir("~bob/x", cwd, home).is_err());
        // A relative value already in a config never depends on the cwd.
        let cfg = Config {
            backup_dir: "legacy-rel".into(),
            ..Default::default()
        };
        assert_eq!(cfg.backup_root(home), PathBuf::from("/Users/me/legacy-rel"));
        let cfg = Config {
            backup_dir: "~/x".into(),
            ..Default::default()
        };
        assert_eq!(cfg.backup_root(home), PathBuf::from("/Users/me/x"));
    }

    #[test]
    fn machine_identity_is_random_and_saved() {
        let a = new_machine_id();
        let b = new_machine_id();
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        let mut cfg = Config {
            groups: vec![Group::Shell],
            ..Default::default()
        };
        assert!(cfg.ensure_identity(|| "Mac15,9".into()));
        assert_eq!(cfg.machine_label, "Mac15,9");
        let id = cfg.machine_id.clone();
        assert!(!cfg.ensure_identity(|| unreachable!()));
        assert_eq!(cfg.machine_id, id);
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("config.toml");
        cfg.privacy.exclude = vec![".config/work/**".into()];
        cfg.save(&p).unwrap();
        let loaded = Config::load(&p).unwrap().unwrap();
        assert_eq!(
            (loaded.machine_id, loaded.machine_label),
            (id, "Mac15,9".to_string())
        );
    }

    #[test]
    fn identity_is_added_to_an_old_config_without_losing_comments() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("config.toml");
        let old = "# my notes\n\nbackup_dir = \"~/tp\" # inline\ngroups = [\"shell\"]\nkeep = 3\n\n[privacy]\nexclude = [\"x/**\"]\n";
        fs::write(&p, old).unwrap();
        let mut cfg = Config::load(&p).unwrap().unwrap();
        assert!(cfg.machine_id.is_empty());
        cfg.ensure_identity(|| "Mac \"Pro\"".into());
        cfg.persist_identity(&p).unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.starts_with("# my notes\n\nmachine_id = "), "{text}");
        assert!(text.contains("backup_dir = \"~/tp\" # inline"));
        let loaded = Config::load(&p).unwrap().unwrap();
        assert_eq!(loaded.machine_id, cfg.machine_id);
        assert_eq!(loaded.machine_label, "Mac \"Pro\"");
        assert_eq!(
            (loaded.keep, loaded.privacy.exclude),
            (3, vec!["x/**".to_string()])
        );
        // Idempotent.
        cfg.persist_identity(&p).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), text);
        // No leading comments: the keys go first, still in the root table.
        fs::write(
            &p,
            "backup_dir = \"~/x\"\ngroups = []\n[privacy]\nexclude = []\n",
        )
        .unwrap();
        let mut bare = Config::default();
        bare.ensure_identity(String::new);
        bare.persist_identity(&p).unwrap();
        let loaded = Config::load(&p).unwrap().unwrap();
        assert_eq!(
            (loaded.machine_id, loaded.machine_label),
            (bare.machine_id.clone(), String::new())
        );
        // A blank `machine_id = ""` is not silently replaced by a new id every run.
        fs::write(
            &p,
            "backup_dir = \"~/x\"\ngroups = []\nmachine_id = \"\"\nmachine_label = \"M\"\n",
        )
        .unwrap();
        let mut blank = Config::load(&p).unwrap().unwrap();
        assert!(blank.ensure_identity(String::new));
        assert!(blank.persist_identity(&p).is_err());
        // A file that does not parse is left alone.
        fs::write(&p, "groups = [\n").unwrap();
        assert!(bare.persist_identity(&p).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "groups = [\n");
    }

    #[test]
    fn symlinked_config_is_written_through() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("dotfiles/timepill.toml");
        fs::create_dir_all(real.parent().unwrap()).unwrap();
        let cfg = Config {
            groups: vec![Group::Shell],
            ..Default::default()
        };
        cfg.save(&real).unwrap();
        let link = tmp.path().join("config.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut cfg = Config::load(&link).unwrap().unwrap();
        cfg.ensure_identity(String::new);
        cfg.persist_identity(&link).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            Config::load(&real).unwrap().unwrap().machine_id,
            cfg.machine_id
        );
    }

    #[test]
    fn malformed_config_error_says_how_to_recover() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("config.toml");
        fs::write(&p, "backup_dir = \"~/x\"\ngroups = [\"shel\"]\n").unwrap();
        let err = format!("{:#}", Config::load(&p).unwrap_err());
        assert!(
            err.contains("timepill init") && err.contains(&p.display().to_string()),
            "{err}"
        );
    }
}
