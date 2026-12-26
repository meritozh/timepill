//! Data-driven configuration items.
//!
//! Each entry in `assets/catalog/*.toml` describes a set of files (allowlisted
//! paths below `$HOME`) and/or macOS preference domains (allowlisted keys).
//! Users can add their own entries under `[[custom]]` in `config.toml` using
//! exactly the same schema.
//!
//! ```toml
//! [[item]]
//! id = "terminals.ghostty"          # <group>.<name>
//! group = "terminals"
//! name = "Ghostty"
//! description = "Config files and themes"
//! default = true                    # optional, default true
//! app = "Ghostty"                   # optional: process name, warn if running during restore
//! restart = []                      # optional: processes to `killall` after restore
//! notes = ["Some settings require restarting the app"]  # optional: shown after restore
//!
//! [[item.files]]
//! path = "~/.config/ghostty/config" # single file (no include)
//!
//! [[item.files]]
//! path = "~/.config/ghostty"        # directory: `include` is REQUIRED (allowlist)
//! include = ["config", "themes/**"]
//! exclude = ["**/*.bak"]            # optional
//! allow_binary = false              # optional
//! max_size_kb = 1024                # optional
//!
//! [[item.defaults]]
//! domain = "com.apple.dock"         # or "NSGlobalDomain"
//! current_host = false              # optional, `defaults -currentHost`
//! keys = ["autohide", "tilesize"]   # allowlist (exact names or globs)…
//! # all_keys = true                 # …or take everything except
//! # exclude_keys = ["NSWindow*"]    #    these + the privacy key deny-list
//! strip_nested = ["book"]           # optional: drop nested keys inside values
//! ```

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::context::{BackupCx, Env, RestoreCx};
use crate::defaults;
use crate::modules::{Detection, Group, Item};

/// Built-in catalog files, embedded at compile time.
pub const BUILTIN: &[(&str, &str)] = &[
    ("shell.toml", include_str!("../assets/catalog/shell.toml")),
    ("cli.toml", include_str!("../assets/catalog/cli.toml")),
    ("terminals.toml", include_str!("../assets/catalog/terminals.toml")),
    ("editors.toml", include_str!("../assets/catalog/editors.toml")),
    ("macos.toml", include_str!("../assets/catalog/macos.toml")),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogFile {
    #[serde(default, rename = "item")]
    items: Vec<ConfigItemSpec>,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigItemSpec {
    pub id: String,
    pub group: Group,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restart: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defaults: Vec<DefaultsSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    /// `~/…` path. A directory requires a non-empty `include`.
    pub path: String,
    /// Allowlist globs relative to `path` (directory mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_kb: Option<u64>,
}

impl FileSpec {
    /// A single-file spec.
    pub fn file(path: &str) -> Self {
        FileSpec { path: path.to_string(), include: vec![], exclude: vec![], allow_binary: false, max_size_kb: None }
    }

    /// A directory spec with allowlist globs.
    pub fn dir(path: &str, include: &[&str]) -> Self {
        FileSpec {
            path: path.to_string(),
            include: include.iter().map(|s| s.to_string()).collect(),
            exclude: vec![],
            allow_binary: false,
            max_size_kb: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsSpec {
    pub domain: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub current_host: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_keys: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_keys: Vec<String>,
    /// Nested dictionary keys removed anywhere inside the stored values (e.g.
    /// the Dock's per-tile `book` bookmark blobs, which embed volume UUIDs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strip_nested: Vec<String>,
}

/// Parse all built-in catalog files.
pub fn builtin_specs() -> Result<Vec<ConfigItemSpec>> {
    let mut specs = Vec::new();
    for (name, text) in BUILTIN {
        let file: CatalogFile =
            toml::from_str(text).with_context(|| format!("Failed to parse built-in catalog {name}"))?;
        for spec in file.items {
            validate(&spec).with_context(|| format!("Built-in catalog {name}"))?;
            specs.push(spec);
        }
    }
    Ok(specs)
}

/// Validate a spec (also used for user `[[custom]]` entries).
pub fn validate(spec: &ConfigItemSpec) -> Result<()> {
    let prefix = format!("{}.", spec.group.key());
    if !spec.id.starts_with(&prefix) || spec.id.len() <= prefix.len() {
        bail!("Item id `{}` must start with `{prefix}`", spec.id);
    }
    if !spec.id.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        bail!(
            "Item id `{}` may only contain letters, digits, `.`, `_`, and `-`",
            spec.id
        );
    }
    if spec.files.is_empty() && spec.defaults.is_empty() {
        bail!("Item `{}` has neither files nor defaults", spec.id);
    }
    for f in &spec.files {
        if !f.path.starts_with("~/") || f.path.contains("/../") || f.path.ends_with("/..") {
            bail!(
                "Item `{}`: path `{}` must start with ~/ and cannot contain ..",
                spec.id,
                f.path
            );
        }
        for g in f.include.iter().chain(&f.exclude) {
            globset::Glob::new(g)
                .with_context(|| format!("Item `{}`: invalid glob `{g}`", spec.id))?;
        }
    }
    for d in &spec.defaults {
        if d.domain.trim().is_empty() || d.domain.contains('/') {
            bail!(
                "Item `{}`: invalid preference domain `{}`",
                spec.id,
                d.domain
            );
        }
        if d.all_keys == !d.keys.is_empty() {
            bail!(
                "Item `{}` / {}: must specify either `keys` or `all_keys = true` (not both)",
                spec.id,
                d.domain
            );
        }
        for g in d.keys.iter().chain(&d.exclude_keys) {
            globset::Glob::new(g)
                .with_context(|| format!("Item `{}`: invalid key glob `{g}`", spec.id))?;
        }
    }
    Ok(())
}

/// An [`Item`] backed by a [`ConfigItemSpec`].
pub struct ConfigItem {
    spec: ConfigItemSpec,
}

impl ConfigItem {
    pub fn new(spec: ConfigItemSpec) -> Self {
        ConfigItem { spec }
    }
}

impl Item for ConfigItem {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn group(&self) -> Group {
        self.spec.group
    }

    fn name(&self) -> &str {
        &self.spec.name
    }

    fn description(&self) -> &str {
        &self.spec.description
    }

    fn default_enabled(&self) -> bool {
        self.spec.default
    }

    fn detect(&self, env: &Env) -> Detection {
        let mut found = Vec::new();
        for f in &self.spec.files {
            let p = env.expand(&f.path);
            if p.exists() {
                found.push(f.path.clone());
            }
        }
        let mut domains = 0;
        for d in &self.spec.defaults {
            if defaults_domain_exists(env, &d.domain, d.current_host) {
                domains += 1;
            }
        }
        if found.is_empty() && domains == 0 {
            return Detection::missing();
        }
        let mut parts = Vec::new();
        if !found.is_empty() {
            parts.push(found.join(", "));
        }
        if domains > 0 {
            parts.push(format!(
                "{domains} {}",
                if domains == 1 {
                    "preference domain"
                } else {
                    "preference domains"
                }
            ));
        }
        Detection::found(parts.join("; "))
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        for f in &self.spec.files {
            cx.backup_path(f)?;
        }
        for d in &self.spec.defaults {
            cx.backup_defaults(d)?;
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        if let Some(app) = &self.spec.app {
            cx.warn_if_running(app);
        }
        cx.restore_files()?;
        cx.restore_defaults()?;
        for p in &self.spec.restart {
            cx.request_restart(p);
        }
        // Notes ("log out to apply", …) only matter when something changed.
        if !cx.report.done.is_empty() || !cx.report.planned.is_empty() {
            for n in &self.spec.notes {
                cx.note(n.clone());
            }
        }
        Ok(())
    }
}

/// Cheap existence check for a preference domain without spawning `defaults`.
fn defaults_domain_exists(env: &Env, domain: &str, current_host: bool) -> bool {
    if domain == "NSGlobalDomain" || domain == "-g" || domain == "-globalDomain" {
        return true;
    }
    let prefs = env.home.join("Library/Preferences");
    if current_host {
        let byhost = prefs.join("ByHost");
        let prefix = format!("{domain}.");
        return std::fs::read_dir(&byhost)
            .map(|rd| {
                rd.flatten().any(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    name.starts_with(&prefix) && name.ends_with(".plist")
                })
            })
            .unwrap_or(false);
    }
    prefs.join(format!("{domain}.plist")).exists()
        || env
            .home
            .join("Library/Containers")
            .join(domain)
            .join(format!("Data/Library/Preferences/{domain}.plist"))
            .exists()
        // Sandbox mode: settings still come from the real system.
        || (env.sandbox && defaults::export(env, domain, current_host).ok().flatten().is_some_and(|d| !d.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_is_valid() {
        let specs = builtin_specs().unwrap();
        let mut ids = std::collections::HashSet::new();
        for s in &specs {
            assert!(ids.insert(s.id.clone()), "duplicate id {}", s.id);
        }
    }

    #[test]
    fn builtin_catalog_never_names_credential_files() {
        const FORBIDDEN: &[&str] = &[
            "hosts.yml", "auth.json", "oauth_creds.json", ".credentials.json", "credentials", "service.json",
            "id_rsa", "id_ed25519", ".netrc", ".git-credentials", "fish_variables", "history", ".claude.json",
        ];
        let privacy = crate::privacy::PrivacyFilter::new(&[]).unwrap();
        for spec in builtin_specs().unwrap() {
            for f in &spec.files {
                let lower = f.path.to_ascii_lowercase();
                for bad in FORBIDDEN {
                    assert!(!lower.ends_with(bad), "{}: {} names a credential/state file", spec.id, f.path);
                    for inc in &f.include {
                        assert!(!inc.to_ascii_lowercase().ends_with(bad), "{}: include {inc}", spec.id);
                    }
                }
                // Single-file specs must not point at something the privacy filter denies anyway.
                if f.include.is_empty() {
                    let rel = std::path::Path::new(f.path.trim_start_matches("~/"));
                    assert!(privacy.path_denied(rel).is_none(), "{}: {} is privacy-denied", spec.id, f.path);
                }
            }
        }
    }

    #[test]
    fn validation_rules() {
        let mut spec = ConfigItemSpec {
            id: "shell.x".into(),
            group: Group::Shell,
            name: "X".into(),
            description: String::new(),
            default: true,
            app: None,
            restart: vec![],
            notes: vec![],
            files: vec![FileSpec::file("~/.xrc")],
            defaults: vec![],
        };
        assert!(validate(&spec).is_ok());
        spec.id = "cli.x".into();
        assert!(validate(&spec).is_err());
        spec.id = "shell.x".into();
        spec.files = vec![FileSpec::file("/etc/passwd")];
        assert!(validate(&spec).is_err());
        spec.files = vec![FileSpec::file("~/../etc/passwd")];
        assert!(validate(&spec).is_err());
        spec.files = vec![];
        spec.defaults = vec![DefaultsSpec {
            domain: "com.apple.dock".into(),
            current_host: false,
            keys: vec![],
            all_keys: false,
            exclude_keys: vec![],
            strip_nested: vec![],
        }];
        assert!(validate(&spec).is_err());
        spec.defaults[0].keys = vec!["autohide".into()];
        assert!(validate(&spec).is_ok());
    }
}
