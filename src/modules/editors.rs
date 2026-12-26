//! Editor extension lists.
//!
//! * **VS Code family** (VS Code, Cursor, Windsurf, VSCodium, Antigravity):
//!   the installed extensions are read from the offline manifest
//!   (`~/.vscode/extensions/extensions.json` and the forks' equivalents), with
//!   a fallback to `<cli> --list-extensions --show-versions`. Restore installs
//!   the missing ones with `<cli> --install-extension <id>`, using the CLI
//!   bundled inside the `.app` when it is not on `PATH`.
//! * **Zed**: installed extension ids are read from
//!   `~/Library/Application Support/Zed/extensions/installed/`. Zed has no CLI
//!   to install extensions and its `settings.json` is user-owned, so restore
//!   never rewrites it: missing extensions are reported as a manual step with a
//!   ready-to-paste `"auto_install_extensions"` snippet.
//!
//! Settings / keybindings / snippets of these editors are pure catalog data
//! (`assets/catalog/editors.toml`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

/// Artifact written by every item of this module.
const ARTIFACT: &str = "extensions.json";
/// `--list-extensions` starts an Electron process; don't wait forever.
const LIST_TIMEOUT: Duration = Duration::from_secs(90);

pub fn items() -> Vec<Box<dyn Item>> {
    let mut items: Vec<Box<dyn Item>> = VSCODE_FAMILY
        .iter()
        .map(|f| Box::new(VsCodeExtensions(f)) as Box<dyn Item>)
        .collect();
    items.push(Box::new(ZedExtensions));
    items
}

fn is_false(b: &bool) -> bool {
    !*b
}

// ---------------------------------------------------------------------------
// VS Code family
// ---------------------------------------------------------------------------

/// Static description of one VS Code based editor.
pub struct Family {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    /// Display name of the editor.
    editor: &'static str,
    /// Extensions directory (holds `extensions.json` and `.obsolete`).
    ext_dir: &'static str,
    /// App bundle names searched in `/Applications` and `~/Applications`.
    bundles: &'static [&'static str],
    /// CLI names inside `<bundle>/Contents/Resources/app/bin/`.
    bundled_bins: &'static [&'static str],
    /// CLI name looked up on `PATH` (after the bundled one).
    cli: &'static str,
}

pub const VSCODE_FAMILY: &[Family] = &[
    Family {
        id: "editors.vscode-extensions",
        name: "VS Code Extensions",
        description: "Installed extension list; restores missing extensions with `code --install-extension`",
        editor: "VS Code",
        ext_dir: "~/.vscode/extensions",
        bundles: &["Visual Studio Code.app"],
        bundled_bins: &["code"],
        cli: "code",
    },
    Family {
        id: "editors.vscode-insiders-extensions",
        name: "VS Code Insiders Extensions",
        description: "Installed extension list; restores missing extensions with `code-insiders --install-extension`",
        editor: "VS Code Insiders",
        ext_dir: "~/.vscode-insiders/extensions",
        bundles: &["Visual Studio Code - Insiders.app"],
        bundled_bins: &["code-insiders"],
        cli: "code-insiders",
    },
    Family {
        id: "editors.cursor-extensions",
        name: "Cursor Extensions",
        description: "Installed extension list; restores missing extensions with `cursor --install-extension`",
        editor: "Cursor",
        ext_dir: "~/.cursor/extensions",
        bundles: &["Cursor.app"],
        bundled_bins: &["cursor", "code"],
        cli: "cursor",
    },
    Family {
        id: "editors.windsurf-extensions",
        name: "Windsurf Extensions",
        description: "Installed extension list; restores missing extensions with `windsurf --install-extension`",
        editor: "Windsurf",
        ext_dir: "~/.windsurf/extensions",
        bundles: &["Windsurf.app"],
        bundled_bins: &["windsurf"],
        cli: "windsurf",
    },
    Family {
        id: "editors.vscodium-extensions",
        name: "VSCodium Extensions",
        description: "Installed extension list; restores missing extensions with `codium --install-extension`",
        editor: "VSCodium",
        ext_dir: "~/.vscode-oss/extensions",
        bundles: &["VSCodium.app"],
        bundled_bins: &["codium"],
        cli: "codium",
    },
    Family {
        id: "editors.antigravity-extensions",
        name: "Antigravity Extensions",
        description: "Installed Antigravity IDE extensions; restores missing extensions with `antigravity --install-extension`",
        editor: "Antigravity",
        ext_dir: "~/.antigravity/extensions",
        bundles: &["Antigravity.app", "Antigravity IDE.app"],
        bundled_bins: &["antigravity"],
        cli: "antigravity",
    },
];

/// One installed extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Extension {
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    version: String,
    /// Installed from the pre-release channel (`--pre-release` on install).
    #[serde(default, skip_serializing_if = "is_false")]
    pre_release: bool,
    /// Installed from a local VSIX file / folder: cannot be installed by id.
    #[serde(default, skip_serializing_if = "is_false")]
    local: bool,
}

/// The `extensions.json` artifact.
#[derive(Debug, Serialize, Deserialize)]
struct ExtensionList {
    editor: String,
    /// Where the list came from: `manifest` or `cli`.
    source: String,
    extensions: Vec<Extension>,
}

/// `publisher.name` (case-insensitive, ASCII).
fn is_extension_id(id: &str) -> bool {
    let Some((publisher, name)) = id.split_once('.') else {
        return false;
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    ok(publisher) && ok(name) && !name.ends_with('.')
}

/// Sort by id and drop case-insensitive duplicates (first one wins).
fn normalize(mut list: Vec<Extension>) -> Vec<Extension> {
    let mut seen = HashSet::new();
    list.retain(|e| seen.insert(e.id.to_ascii_lowercase()));
    list.sort_by_key(|e| e.id.to_ascii_lowercase());
    list
}

/// Parse the offline manifest (`<ext_dir>/extensions.json`). `obsolete` are
/// folder names listed in `<ext_dir>/.obsolete` (uninstalled, pending
/// cleanup). `None` when the text is not a JSON array.
fn parse_manifest(text: &str, obsolete: &HashSet<String>) -> Option<Vec<Extension>> {
    let value: Value = serde_json::from_str(text).ok()?;
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        let Some(id) = entry
            .pointer("/identifier/id")
            .and_then(Value::as_str)
            .map(str::trim)
        else {
            continue;
        };
        if !is_extension_id(id) {
            continue;
        }
        let folder = entry
            .get("relativeLocation")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                entry
                    .pointer("/location/path")
                    .or_else(|| entry.pointer("/location/fsPath"))
                    .and_then(Value::as_str)
                    .and_then(|p| Path::new(p).file_name())
                    .map(|n| n.to_string_lossy().to_string())
            });
        if folder.is_some_and(|f| obsolete.contains(&f.to_ascii_lowercase())) {
            continue;
        }
        let meta = entry.get("metadata");
        let flag = |key: &str| {
            meta.and_then(|m| m.get(key))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        let source = meta
            .and_then(|m| m.get("source"))
            .and_then(Value::as_str)
            .unwrap_or("gallery");
        out.push(Extension {
            id: id.to_string(),
            version: entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            pre_release: flag("preRelease") || flag("isPreReleaseVersion"),
            local: matches!(source, "vsix" | "resource"),
        });
    }
    Some(normalize(out))
}

/// Folder names from `<ext_dir>/.obsolete` (a JSON object `{ "<folder>": true }`).
fn parse_obsolete(text: &str) -> HashSet<String> {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .map(|o| {
            o.into_iter()
                .filter(|(_, v)| v.as_bool() != Some(false))
                .map(|(k, _)| k.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

/// Parse `<cli> --list-extensions [--show-versions]` output, ignoring noise
/// such as headers or Electron warnings.
fn parse_cli_list(stdout: &str) -> Vec<Extension> {
    let list = stdout
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let (id, version) = match line.split_once('@') {
                Some((id, v)) => (id, v),
                None => (line, ""),
            };
            (is_extension_id(id) && !version.contains(char::is_whitespace)).then(|| Extension {
                id: id.to_string(),
                version: version.to_string(),
                pre_release: false,
                local: false,
            })
        })
        .collect();
    normalize(list)
}

enum Manifest {
    Missing,
    Invalid,
    Found(Vec<Extension>),
}

/// Read the offline manifest of `family` below `env.home`.
fn read_manifest(env: &Env, family: &Family) -> Manifest {
    let dir = env.expand(family.ext_dir);
    let text = match fs::read_to_string(dir.join("extensions.json")) {
        Ok(t) => t,
        Err(_) => return Manifest::Missing,
    };
    let obsolete = fs::read_to_string(dir.join(".obsolete"))
        .map(|t| parse_obsolete(&t))
        .unwrap_or_default();
    match parse_manifest(&text, &obsolete) {
        Some(list) => Manifest::Found(list),
        None => Manifest::Invalid,
    }
}

/// Locate the editor CLI: the copy bundled in the `.app` first (it is always
/// the right binary), then `PATH`.
fn find_cli(env: &Env, family: &Family) -> Option<String> {
    let mut candidates = Vec::new();
    for root in [PathBuf::from("/Applications"), env.expand("~/Applications")] {
        for bundle in family.bundles {
            for bin in family.bundled_bins {
                candidates.push(
                    root.join(bundle)
                        .join("Contents/Resources/app/bin")
                        .join(bin),
                );
            }
        }
    }
    candidates
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .find(|p| env.which(p).is_some())
        .or_else(|| {
            env.which(family.cli)
                .map(|p| p.to_string_lossy().to_string())
        })
}

/// Lowercased ids of the extensions installed on this machine, or `None`
/// when that can't be determined.
fn installed_ids(env: &Env, family: &Family, cli: Option<&str>) -> Option<HashSet<String>> {
    if let Manifest::Found(list) = read_manifest(env, family) {
        return Some(
            list.into_iter()
                .map(|e| e.id.to_ascii_lowercase())
                .collect(),
        );
    }
    let cli = cli?;
    let out = env
        .query(
            Cmd::new(cli)
                .arg("--list-extensions")
                .timeout(Some(LIST_TIMEOUT)),
        )
        .ok()?;
    out.success().then(|| {
        parse_cli_list(&out.stdout)
            .into_iter()
            .map(|e| e.id.to_ascii_lowercase())
            .collect()
    })
}

/// Copy-pasteable install command(s) for the manual fallback.
/// `--pre-release` applies to the whole command line, so pre-release
/// extensions get their own line.
fn install_line(cli: &str, exts: &[&Extension]) -> String {
    let mut lines = Vec::new();
    for pre in [false, true] {
        let ids: Vec<&str> = exts
            .iter()
            .filter(|e| e.pre_release == pre)
            .map(|e| e.id.as_str())
            .collect();
        if ids.is_empty() {
            continue;
        }
        let mut line = cli.to_string();
        for id in ids {
            line.push_str(" --install-extension ");
            line.push_str(id);
        }
        if pre {
            line.push_str(" --pre-release");
        }
        lines.push(line);
    }
    lines.join("\n    ")
}

pub struct VsCodeExtensions(&'static Family);

impl Item for VsCodeExtensions {
    fn id(&self) -> &str {
        self.0.id
    }

    fn group(&self) -> Group {
        Group::Editors
    }

    fn name(&self) -> &str {
        self.0.name
    }

    fn description(&self) -> &str {
        self.0.description
    }

    fn detect(&self, env: &Env) -> Detection {
        match read_manifest(env, self.0) {
            Manifest::Found(list) if !list.is_empty() => {
                let n = list.len();
                Detection::found(format!(
                    "{n} {}",
                    if n == 1 { "extension" } else { "extensions" }
                ))
            }
            manifest => {
                if find_cli(env, self.0).is_some() {
                    Detection::found(format!("{} installed", self.0.editor))
                } else if matches!(manifest, Manifest::Found(_)) {
                    Detection::missing_because("no extensions installed")
                } else {
                    Detection::missing()
                }
            }
        }
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        let f = self.0;
        let (extensions, source) = match read_manifest(cx.env, f) {
            Manifest::Found(list) => (list, "manifest"),
            other => {
                if matches!(other, Manifest::Invalid) {
                    cx.warn(format!(
                        "Failed to parse {}/extensions.json; falling back to CLI to list extensions",
                        f.ext_dir
                    ));
                }
                let Some(cli) = find_cli(cx.env, f) else {
                    return Ok(());
                };
                let cmd = Cmd::new(cli)
                    .args(["--list-extensions", "--show-versions"])
                    .timeout(Some(LIST_TIMEOUT));
                match cx.query(cmd) {
                    Ok(out) if out.success() => (parse_cli_list(&out.stdout), "cli"),
                    Ok(out) => {
                        cx.warn(format!(
                            "`{} --list-extensions` failed (exit code {})",
                            f.cli, out.code
                        ));
                        return Ok(());
                    }
                    Err(e) => {
                        cx.warn(format!("Failed to list {} extensions: {e:#}", f.editor));
                        return Ok(());
                    }
                }
            }
        };
        if extensions.is_empty() {
            return Ok(());
        }
        let local = extensions.iter().filter(|e| e.local).count();
        let n = extensions.len();
        let mut summary = format!("{n} {}", if n == 1 { "extension" } else { "extensions" });
        if local > 0 {
            summary.push_str(&format!(" ({local} from local VSIX)"));
        }
        cx.write_json(
            ARTIFACT,
            &ExtensionList {
                editor: f.editor.to_string(),
                source: source.to_string(),
                extensions,
            },
        )?;
        cx.summary(summary);
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        let f = self.0;
        let Some(list) = cx.read_json::<ExtensionList>(ARTIFACT)? else {
            return Ok(());
        };
        if list.extensions.is_empty() {
            return Ok(());
        }
        let cli = find_cli(cx.env, f);
        let installed = installed_ids(cx.env, f, cli.as_deref()).unwrap_or_default();

        let mut already = 0;
        let mut local = Vec::new();
        let mut missing = Vec::new();
        for ext in &list.extensions {
            if installed.contains(&ext.id.to_ascii_lowercase()) {
                already += 1;
            } else if ext.local {
                local.push(ext.id.as_str());
            } else {
                missing.push(ext);
            }
        }
        if already > 0 {
            let word = if already == 1 {
                "extension"
            } else {
                "extensions"
            };
            cx.skipped(format!(
                "{already} {} {word} already installed",
                f.editor
            ));
        }
        if !local.is_empty() {
            cx.manual(format!(
                "These {} extensions were installed from local VSIX files; install with `{} --install-extension <file.vsix>`: {}",
                f.editor,
                f.cli,
                local.join(", ")
            ));
        }
        if missing.is_empty() {
            return Ok(());
        }
        let Some(cli) = cli else {
            let n = missing.len();
            let word = if n == 1 { "extension" } else { "extensions" };
            cx.manual(format!(
                "{} CLI `{}` not found ({n} {word} not installed). Install {} first, then run:\n    {}",
                f.editor,
                f.cli,
                f.editor,
                install_line(f.cli, &missing)
            ));
            return Ok(());
        };
        // One command per extension: a failing one must not block the others.
        for ext in missing {
            let mut cmd = Cmd::new(cli.as_str())
                .arg("--install-extension")
                .arg(ext.id.as_str());
            if ext.pre_release {
                cmd = cmd.arg("--pre-release");
            }
            cx.exec_quiet(cmd)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Zed
// ---------------------------------------------------------------------------

const ZED_INSTALLED: &str = "~/Library/Application Support/Zed/extensions/installed";
const ZED_INDEX: &str = "~/Library/Application Support/Zed/extensions/index.json";
const ZED_SETTINGS: &str = "~/.config/zed/settings.json";
/// Where the `editors.zed` catalog item stores settings.json inside a snapshot
/// (relative to the group directory).
const ZED_SNAPSHOT_SETTINGS: &str = "zed/home/.config/zed/settings.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ZedExtension {
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    version: String,
    /// Dev extension installed from a local source directory.
    #[serde(default, skip_serializing_if = "is_false")]
    dev: bool,
    /// `~`-relative source directory of a dev extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dev_path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ZedExtensionList {
    extensions: Vec<ZedExtension>,
}

#[derive(Deserialize)]
struct ZedManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

/// Names of the extension directories in `installed/` (hidden entries skipped).
fn zed_installed_dirs(env: &Env) -> Vec<(String, PathBuf)> {
    let dir = env.expand(ZED_INSTALLED);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let path = e.path();
            (!name.starts_with('.') && path.is_dir()).then_some((name, path))
        })
        .collect();
    out.sort();
    out
}

/// Ids flagged as dev extensions in Zed's `index.json`.
fn zed_dev_ids(env: &Env) -> HashSet<String> {
    let Ok(text) = fs::read_to_string(env.expand(ZED_INDEX)) else {
        return HashSet::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return HashSet::new();
    };
    value
        .get("extensions")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(_, v)| v.get("dev").and_then(Value::as_bool) == Some(true))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn scan_zed(env: &Env) -> Vec<ZedExtension> {
    let dev_ids = zed_dev_ids(env);
    zed_installed_dirs(env)
        .into_iter()
        .map(|(id, path)| {
            let manifest = fs::read_to_string(path.join("extension.toml"))
                .ok()
                .and_then(|t| toml::from_str::<ZedManifest>(&t).ok());
            let link = fs::read_link(&path).ok().map(|target| {
                let abs = if target.is_absolute() {
                    target
                } else {
                    env.expand(ZED_INSTALLED).join(target)
                };
                env.display(&abs)
            });
            ZedExtension {
                dev: link.is_some() || dev_ids.contains(&id),
                dev_path: link,
                name: manifest
                    .as_ref()
                    .and_then(|m| m.name.clone())
                    .unwrap_or_default(),
                version: manifest.and_then(|m| m.version).unwrap_or_default(),
                id,
            }
        })
        .collect()
}

/// Strip `//` and `/* */` comments and trailing commas from JSONC (Zed and
/// VS Code settings files) so it can be parsed as JSON.
fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    let mut in_str = false;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(&n) = chars.get(i + 1) {
                    out.push(n);
                    i += 1;
                }
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match (c, chars.get(i + 1)) {
            ('"', _) => {
                in_str = true;
                out.push(c);
                i += 1;
            }
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
                out.push(' ');
            }
            (',', _) => {
                // Trailing comma: drop it when only whitespace / comments sit
                // between it and the closing bracket.
                let mut j = i + 1;
                loop {
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                    if chars.get(j) == Some(&'/') && chars.get(j + 1) == Some(&'/') {
                        while j < chars.len() && chars[j] != '\n' {
                            j += 1;
                        }
                    } else if chars.get(j) == Some(&'/') && chars.get(j + 1) == Some(&'*') {
                        j += 2;
                        while j < chars.len()
                            && !(chars[j] == '*' && chars.get(j + 1) == Some(&'/'))
                        {
                            j += 1;
                        }
                        j += 2;
                    } else {
                        break;
                    }
                }
                if !matches!(chars.get(j), Some('}') | Some(']')) {
                    out.push(c);
                }
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out.into_iter().collect()
}

/// Extension ids set to `true` in `"auto_install_extensions"` of a Zed
/// settings file. Unparsable / missing files yield an empty set.
fn zed_auto_install(path: &Path) -> HashSet<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return HashSet::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&strip_jsonc(&text)) else {
        return HashSet::new();
    };
    value
        .get("auto_install_extensions")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter(|(_, v)| v.as_bool() == Some(true))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// `"auto_install_extensions": { "a": true, … }` ready to paste into settings.json.
fn auto_install_snippet(ids: &[&str]) -> String {
    let body: Vec<String> = ids
        .iter()
        .map(|id| {
            format!(
                "{}: true",
                serde_json::to_string(id).unwrap_or_else(|_| format!("\"{id}\""))
            )
        })
        .collect();
    format!("\"auto_install_extensions\": {{ {} }}", body.join(", "))
}

pub struct ZedExtensions;

impl Item for ZedExtensions {
    fn id(&self) -> &str {
        "editors.zed-extensions"
    }

    fn group(&self) -> Group {
        Group::Editors
    }

    fn name(&self) -> &str {
        "Zed Extensions"
    }

    fn description(&self) -> &str {
        "Installed extension list; prints a ready-to-paste `auto_install_extensions` snippet for settings.json on restore"
    }

    fn detect(&self, env: &Env) -> Detection {
        match zed_installed_dirs(env).len() {
            0 => Detection::missing(),
            1 => Detection::found("1 extension"),
            n => Detection::found(format!("{n} extensions")),
        }
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        let extensions = scan_zed(cx.env);
        if extensions.is_empty() {
            return Ok(());
        }
        let dev = extensions.iter().filter(|e| e.dev).count();
        let n = extensions.len();
        let mut summary = format!("{n} {}", if n == 1 { "extension" } else { "extensions" });
        if dev > 0 {
            summary.push_str(&format!(" ({dev} dev)"));
        }
        cx.write_json(ARTIFACT, &ZedExtensionList { extensions })?;
        cx.summary(summary);
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        let Some(list) = cx.read_json::<ZedExtensionList>(ARTIFACT)? else {
            return Ok(());
        };
        let installed: HashSet<String> = zed_installed_dirs(cx.env)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let live_auto = zed_auto_install(&cx.env.expand(ZED_SETTINGS));
        // settings.json of the `editors.zed` item in the same snapshot.
        let snapshot_auto = cx
            .dir
            .parent()
            .map(|group_dir| zed_auto_install(&group_dir.join(ZED_SNAPSHOT_SETTINGS)))
            .unwrap_or_default();

        let mut already = 0;
        let mut auto = 0;
        let mut from_snapshot = Vec::new();
        let mut dev = Vec::new();
        let mut missing = Vec::new();
        for ext in &list.extensions {
            let id = ext.id.as_str();
            if installed.contains(id) {
                already += 1;
            } else if ext.dev {
                dev.push(match &ext.dev_path {
                    Some(p) => format!("{id} ({p})"),
                    None => id.to_string(),
                });
            } else if live_auto.contains(id) {
                auto += 1;
            } else if snapshot_auto.contains(id) {
                from_snapshot.push(id);
            } else {
                missing.push(id);
            }
        }
        if already > 0 {
            let word = if already == 1 {
                "extension"
            } else {
                "extensions"
            };
            cx.skipped(format!("{already} Zed {word} already installed"));
        }
        if auto > 0 {
            let word = if auto == 1 { "extension is" } else { "extensions are" };
            cx.skipped(format!(
                "{auto} Zed {word} already listed in settings.json `auto_install_extensions` and will install on launch"
            ));
        }
        if !from_snapshot.is_empty() {
            cx.note(format!(
                "Backed-up Zed settings.json already includes `auto_install_extensions` ({}): restore the \"Zed\" settings item and launch Zed to install them automatically",
                from_snapshot.join(", ")
            ));
        }
        if !dev.is_empty() {
            cx.manual(format!(
                "Zed dev extensions must be reinstalled from local source (Command Palette → `zed: install dev extension`): {}",
                dev.join(", ")
            ));
        }
        if !missing.is_empty() {
            let n = missing.len();
            cx.manual(format!(
                "Zed extensions cannot be installed via CLI ({n}): install them from Zed's Extensions panel (⌘⇧X), or merge this into ~/.config/zed/settings.json to auto-install on launch:\n    {}",
                auto_install_snippet(&missing)
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::manifest::ItemRecord;
    use crate::runner::Output;
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    fn vscode() -> &'static Family {
        &VSCODE_FAMILY[0]
    }

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A fake VS Code `extensions.json` (structure of the real file, invented data).
    fn manifest_json(entries: &[(&str, &str, &str, bool)]) -> String {
        let items: Vec<Value> = entries
            .iter()
            .map(|(id, version, source, pre)| {
                serde_json::json!({
                    "identifier": { "id": id, "uuid": "00000000-0000-0000-0000-000000000000" },
                    "version": version,
                    "location": { "$mid": 1, "path": format!("/Users/x/.vscode/extensions/{id}-{version}"), "scheme": "file" },
                    "relativeLocation": format!("{id}-{version}"),
                    "metadata": {
                        "installedTimestamp": 1700000000000u64,
                        "source": source,
                        "preRelease": pre,
                        "isPreReleaseVersion": false,
                        "targetPlatform": "undefined"
                    }
                })
            })
            .collect();
        serde_json::to_string_pretty(&Value::Array(items)).unwrap()
    }

    fn sample_manifest() -> String {
        manifest_json(&[
            ("rust-lang.rust-analyzer", "0.3.2000", "gallery", false),
            ("EditorConfig.EditorConfig", "0.16.4", "gallery", false),
            ("github.copilot-chat", "0.30.0", "gallery", true),
            ("acme.private-tool", "1.0.0", "vsix", false),
            ("old.removed", "1.0.0", "gallery", false),
        ])
    }

    #[test]
    fn parses_manifest_with_obsolete_vsix_and_prerelease() {
        let obsolete = parse_obsolete(r#"{"old.removed-1.0.0": true}"#);
        let list = parse_manifest(&sample_manifest(), &obsolete).unwrap();
        let ids: Vec<&str> = list.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "acme.private-tool",
                "EditorConfig.EditorConfig",
                "github.copilot-chat",
                "rust-lang.rust-analyzer"
            ]
        );
        assert!(
            list.iter()
                .find(|e| e.id == "acme.private-tool")
                .unwrap()
                .local
        );
        assert!(
            list.iter()
                .find(|e| e.id == "github.copilot-chat")
                .unwrap()
                .pre_release
        );
        assert_eq!(
            list.iter()
                .find(|e| e.id == "rust-lang.rust-analyzer")
                .unwrap()
                .version,
            "0.3.2000"
        );

        // Malformed entries are skipped, non-arrays rejected, duplicates folded.
        let weird = r#"[{"identifier":{}}, 3, {"identifier":{"id":"no-dot"}}, {"identifier":{"id":"a.b"}}, {"identifier":{"id":"A.B"}}]"#;
        assert_eq!(parse_manifest(weird, &HashSet::new()).unwrap().len(), 1);
        assert!(parse_manifest("{}", &HashSet::new()).is_none());
        assert!(parse_manifest("not json", &HashSet::new()).is_none());
        assert!(parse_manifest("[]", &HashSet::new()).unwrap().is_empty());
        assert!(parse_obsolete("garbage").is_empty());
    }

    #[test]
    fn parses_cli_output() {
        let out = "Extensions installed on Local:\nms-python.python@2024.2.1\n\n  rust-lang.rust-analyzer@0.3.1\nesbenp.prettier-vscode\n(node:123) Warning: something\nms-python.python@2024.2.1\n";
        let list = parse_cli_list(out);
        let ids: Vec<(&str, &str)> = list
            .iter()
            .map(|e| (e.id.as_str(), e.version.as_str()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("esbenp.prettier-vscode", ""),
                ("ms-python.python", "2024.2.1"),
                ("rust-lang.rust-analyzer", "0.3.1")
            ]
        );
        assert!(parse_cli_list("").is_empty());
        assert!(is_extension_id("ms-vscode.cpptools-extension-pack"));
        assert!(!is_extension_id(".x"));
        assert!(!is_extension_id("a."));
        assert!(!is_extension_id("a b.c"));
    }

    #[test]
    fn backup_reads_offline_manifest() {
        let home = tempfile::tempdir().unwrap();
        let ext = home.path().join(".vscode/extensions");
        write(&ext.join("extensions.json"), &sample_manifest());
        write(&ext.join(".obsolete"), r#"{"old.removed-1.0.0":true}"#);
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner.clone());
        let item = VsCodeExtensions(vscode());
        assert!(item.detect(&env).present);

        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&item, &env, snap.path()).unwrap();
        assert_eq!(record.artifacts, vec![ARTIFACT]);
        assert_eq!(record.summary, "4 extensions (1 from local VSIX)");
        let stored: ExtensionList =
            serde_json::from_str(&fs::read_to_string(snap.path().join(ARTIFACT)).unwrap()).unwrap();
        assert_eq!(stored.source, "manifest");
        assert_eq!(stored.extensions.len(), 4);
        assert!(
            runner.calls().is_empty(),
            "manifest path must not spawn the CLI"
        );
    }

    #[test]
    fn backup_falls_back_to_cli_and_tolerates_missing_editor() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new().with_program("cursor").respond(
            "/mock/bin/cursor --list-extensions --show-versions",
            Output::ok("anysphere.remote-ssh@1.0.0\n"),
        ));
        let env = testing::env(home.path(), runner.clone());
        let cursor = VSCODE_FAMILY
            .iter()
            .find(|f| f.id == "editors.cursor-extensions")
            .unwrap();
        let item = VsCodeExtensions(cursor);
        assert!(item.detect(&env).present);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&item, &env, snap.path()).unwrap();
        assert_eq!(record.summary, "1 extension");
        let stored: ExtensionList =
            serde_json::from_str(&fs::read_to_string(snap.path().join(ARTIFACT)).unwrap()).unwrap();
        assert_eq!(stored.source, "cli");

        // Editor absent: nothing stored, nothing run, no failure.
        let item = VsCodeExtensions(vscode());
        assert!(!item.detect(&env).present);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&item, &env, snap.path()).unwrap();
        assert!(!record.has_content());
        assert!(record.warnings.is_empty());

        // CLI failing: warning, no artifact.
        let runner = Arc::new(MockRunner::new().with_program("code"));
        let env = testing::env(home.path(), runner);
        let record = testing::backup(&item, &env, snap.path()).unwrap();
        assert!(!record.has_content());
        assert_eq!(record.warnings.len(), 1);
    }

    /// Back up `sample_manifest()` from a fresh home and return (snapshot, record).
    fn vscode_snapshot() -> (tempfile::TempDir, ItemRecord) {
        let src = tempfile::tempdir().unwrap();
        write(
            &src.path().join(".vscode/extensions/extensions.json"),
            &sample_manifest(),
        );
        write(
            &src.path().join(".vscode/extensions/.obsolete"),
            r#"{"old.removed-1.0.0":true}"#,
        );
        let env = testing::env(src.path(), Arc::new(MockRunner::new()));
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&VsCodeExtensions(vscode()), &env, snap.path()).unwrap();
        (snap, record)
    }

    const BUNDLED_CODE: &str =
        "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code";

    #[test]
    fn restore_installs_only_missing_extensions_with_bundled_cli() {
        let (snap, record) = vscode_snapshot();
        let dst = tempfile::tempdir().unwrap();
        // Already installed on the target: rust-analyzer (case-insensitive match).
        write(
            &dst.path().join(".vscode/extensions/extensions.json"),
            &manifest_json(&[("Rust-Lang.Rust-Analyzer", "0.3.1", "gallery", false)]),
        );
        let runner = Arc::new(
            MockRunner::new()
                .with_program(BUNDLED_CODE)
                .with_program("code")
                .respond("'/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code' --install-extension EditorConfig", Output::fail(1, "boom"))
                .respond("'/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code' --install-extension", Output::ok("")),
        );
        let env = testing::live_env(dst.path(), runner.clone());
        let report = testing::restore(
            &VsCodeExtensions(vscode()),
            &env,
            snap.path(),
            &record,
            false,
        )
        .unwrap();

        let calls = runner.calls();
        let installs: Vec<&String> = calls
            .iter()
            .filter(|c| c.contains("--install-extension"))
            .collect();
        assert_eq!(installs.len(), 2, "{calls:?}");
        assert!(installs[0].ends_with("--install-extension EditorConfig.EditorConfig"));
        assert!(installs[1].ends_with("--install-extension github.copilot-chat --pre-release"));
        assert!(
            installs
                .iter()
                .all(|c| c.starts_with("'/Applications/Visual Studio Code.app/")),
            "bundled CLI preferred"
        );
        // One failure does not stop the next install.
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.done.len(), 1);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.manual.len(), 1, "VSIX extension is manual");
        assert!(report.manual[0].contains("acme.private-tool"));
        assert!(runner.interactive_calls().is_empty());
    }

    #[test]
    fn restore_is_idempotent_and_dry_run_only_plans() {
        let (snap, record) = vscode_snapshot();
        let dst = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new().with_program("code"));

        // Dry run / sandbox: the plan is computed, nothing is executed.
        let env = testing::env(dst.path(), runner.clone());
        let report = testing::restore(
            &VsCodeExtensions(vscode()),
            &env,
            snap.path(),
            &record,
            true,
        )
        .unwrap();
        assert_eq!(report.planned.len(), 3, "{:?}", report.planned);
        assert!(
            report
                .planned
                .iter()
                .all(|p| p.contains("/mock/bin/code --install-extension"))
        );
        assert!(
            !runner
                .calls()
                .iter()
                .any(|c| c.contains("--install-extension"))
        );

        // Everything already installed: nothing to do.
        write(
            &dst.path().join(".vscode/extensions/extensions.json"),
            &sample_manifest(),
        );
        let env = testing::live_env(dst.path(), runner.clone());
        let report = testing::restore(
            &VsCodeExtensions(vscode()),
            &env,
            snap.path(),
            &record,
            false,
        )
        .unwrap();
        assert!(
            report.planned.is_empty() && report.done.is_empty() && report.manual.is_empty(),
            "{report:?}"
        );
        assert_eq!(report.skipped, vec!["4 VS Code extensions already installed"]);
    }

    #[test]
    fn restore_uses_cli_listing_when_no_manifest() {
        let (snap, record) = vscode_snapshot();
        let dst = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("code")
                .respond(
                    "/mock/bin/code --list-extensions",
                    Output::ok(
                        "rust-lang.rust-analyzer\neditorconfig.editorconfig\ngithub.copilot-chat\n",
                    ),
                )
                .respond("/mock/bin/code --install-extension", Output::ok("")),
        );
        let env = testing::live_env(dst.path(), runner.clone());
        let report = testing::restore(
            &VsCodeExtensions(vscode()),
            &env,
            snap.path(),
            &record,
            false,
        )
        .unwrap();
        assert!(report.done.is_empty(), "{:?}", report.done);
        assert_eq!(report.manual.len(), 1);
    }

    #[test]
    fn restore_without_cli_is_manual() {
        let (snap, record) = vscode_snapshot();
        let dst = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(dst.path(), runner.clone());
        let report = testing::restore(
            &VsCodeExtensions(vscode()),
            &env,
            snap.path(),
            &record,
            false,
        )
        .unwrap();
        assert!(runner.calls().is_empty());
        assert!(report.failed.is_empty());
        assert_eq!(report.manual.len(), 2);
        let line = report.manual.iter().find(|m| m.contains("not found")).unwrap();
        assert!(line.contains(
            "code --install-extension EditorConfig.EditorConfig --install-extension rust-lang.rust-analyzer\n    code --install-extension github.copilot-chat --pre-release"
        ));
    }

    #[test]
    fn restore_without_artifact_is_noop() {
        let snap = tempfile::tempdir().unwrap();
        let record = ItemRecord::new("editors.vscode-extensions", Group::Editors, "VS Code Extensions");
        let env = testing::live_env(snap.path(), Arc::new(MockRunner::new()));
        let report = testing::restore(
            &VsCodeExtensions(vscode()),
            &env,
            snap.path(),
            &record,
            false,
        )
        .unwrap();
        assert!(report.manual.is_empty() && report.failed.is_empty());
    }

    // --- Zed -----------------------------------------------------------------

    fn zed_ext(home: &Path, id: &str, version: &str) {
        write(
            &home.join(format!(
                "Library/Application Support/Zed/extensions/installed/{id}/extension.toml"
            )),
            &format!(
                "id = \"{id}\"\nname = \"{id} name\"\nversion = \"{version}\"\nschema_version = 1\nauthors = [\"Someone\"]\n\n[grammars.x]\nrepository = \"https://example.com/x\"\n"
            ),
        );
    }

    #[test]
    fn strips_jsonc() {
        let text = r#"// Zed settings
{
  "theme": "One // Dark", /* inline */
  "url": "http://x/*y*/",
  "auto_install_extensions": { "html": true, "toml": false, }, // trailing
  "list": [1, 2, /* c */ ],
  "esc": "a\"b,}",
}
"#;
        let v: Value = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(v["theme"], "One // Dark");
        assert_eq!(v["url"], "http://x/*y*/");
        assert_eq!(v["esc"], "a\"b,}");
        assert_eq!(v["list"], serde_json::json!([1, 2]));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        fs::write(&p, text).unwrap();
        assert_eq!(zed_auto_install(&p), HashSet::from(["html".to_string()]));
        assert!(zed_auto_install(&dir.path().join("missing.json")).is_empty());
    }

    #[test]
    fn zed_backup_and_restore_plan() {
        let src = tempfile::tempdir().unwrap();
        let h = src.path();
        for (id, v) in [
            ("catppuccin", "0.2.0"),
            ("html", "0.1.4"),
            ("toml", "0.1.2"),
            ("sql", "1.0.0"),
        ] {
            zed_ext(h, id, v);
        }
        // A dev extension (symlink to a local source dir) and noise.
        write(
            &h.join("src/my-ext/extension.toml"),
            "id = \"my-ext\"\nversion = \"0.0.1\"\n",
        );
        std::os::unix::fs::symlink(
            h.join("src/my-ext"),
            h.join("Library/Application Support/Zed/extensions/installed/my-ext"),
        )
        .unwrap();
        write(
            &h.join("Library/Application Support/Zed/extensions/installed/.DS_Store"),
            "x",
        );
        write(
            &h.join("Library/Application Support/Zed/extensions/installed/broken/README"),
            "no manifest",
        );
        write(
            &h.join("Library/Application Support/Zed/extensions/index.json"),
            r#"{"extensions":{"broken":{"manifest":{},"dev":false}},"themes":{}}"#,
        );

        let runner = Arc::new(MockRunner::new());
        let env = testing::env(h, runner.clone());
        assert_eq!(ZedExtensions.detect(&env).summary, "6 extensions");
        let snap = tempfile::tempdir().unwrap();
        let item_dir = snap.path().join("editors/zed-extensions");
        let record = testing::backup(&ZedExtensions, &env, &item_dir).unwrap();
        assert_eq!(record.summary, "6 extensions (1 dev)");
        let stored: ZedExtensionList =
            serde_json::from_str(&fs::read_to_string(item_dir.join(ARTIFACT)).unwrap()).unwrap();
        let ids: Vec<&str> = stored.extensions.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["broken", "catppuccin", "html", "my-ext", "sql", "toml"]
        );
        let html = stored.extensions.iter().find(|e| e.id == "html").unwrap();
        assert_eq!((html.version.as_str(), html.dev), ("0.1.4", false));
        let dev = stored.extensions.iter().find(|e| e.id == "my-ext").unwrap();
        assert!(dev.dev);
        assert_eq!(dev.dev_path.as_deref(), Some("~/src/my-ext"));

        // Target: html installed, toml in live auto_install, sql in the
        // snapshot's settings.json (editors.zed item).
        let dst = tempfile::tempdir().unwrap();
        zed_ext(dst.path(), "html", "0.1.0");
        write(
            &dst.path().join(".config/zed/settings.json"),
            "// my settings\n{\n  \"auto_install_extensions\": { \"toml\": true, },\n}\n",
        );
        write(
            &snap
                .path()
                .join("editors/zed/home/.config/zed/settings.json"),
            "{ \"auto_install_extensions\": { \"sql\": true } }",
        );
        let env2 = testing::live_env(dst.path(), runner.clone());
        let report = testing::restore(&ZedExtensions, &env2, &item_dir, &record, false).unwrap();
        assert!(runner.calls().is_empty(), "Zed restore never runs commands");
        assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);
        assert_eq!(report.notes.len(), 1);
        assert!(report.notes[0].contains("sql"));
        assert_eq!(report.manual.len(), 2, "{:?}", report.manual);
        assert!(report.manual[0].contains("my-ext (~/src/my-ext)"));
        assert!(
            report.manual[1]
                .contains(r#""auto_install_extensions": { "broken": true, "catppuccin": true }"#)
        );
        assert!(report.done.is_empty() && report.planned.is_empty());
        // Settings were not touched.
        assert!(
            fs::read_to_string(dst.path().join(".config/zed/settings.json"))
                .unwrap()
                .starts_with("// my settings")
        );

        // Everything installed → nothing to report.
        for id in ["broken", "catppuccin", "my-ext", "sql", "toml"] {
            zed_ext(dst.path(), id, "1.0.0");
        }
        let report = testing::restore(&ZedExtensions, &env2, &item_dir, &record, false).unwrap();
        assert!(report.manual.is_empty() && report.notes.is_empty());
        assert_eq!(report.skipped, vec!["6 Zed extensions already installed"]);
    }

    #[test]
    fn zed_missing_is_not_detected() {
        let home = tempfile::tempdir().unwrap();
        let env = testing::env(home.path(), Arc::new(MockRunner::new()));
        assert!(!ZedExtensions.detect(&env).present);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&ZedExtensions, &env, snap.path()).unwrap();
        assert!(!record.has_content());
    }

    // --- catalog data (terminals.toml / editors.toml) ---------------------------

    fn catalog_item(id: &str) -> crate::catalog::ConfigItem {
        let spec = crate::catalog::builtin_specs()
            .unwrap()
            .into_iter()
            .find(|s| s.id == id)
            .unwrap_or_else(|| panic!("catalog item {id} missing"));
        crate::catalog::ConfigItem::new(spec)
    }

    fn backed_up(id: &str, home: &Path) -> Vec<String> {
        let env = testing::env(home, Arc::new(MockRunner::new()));
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&catalog_item(id), &env, snap.path()).unwrap();
        record.files.iter().map(|f| f.rel.clone()).collect()
    }

    #[test]
    fn catalog_has_expected_items() {
        let specs = crate::catalog::builtin_specs().unwrap();
        for id in [
            "terminals.ghostty",
            "terminals.iterm2",
            "terminals.wezterm",
            "terminals.kitty",
            "terminals.alacritty",
            "terminals.warp",
            "terminals.terminal-app",
            "terminals.kaku",
            "terminals.rio",
            "terminals.tabby",
            "terminals.hyper",
            "editors.zed",
            "editors.vscode",
            "editors.cursor",
            "editors.windsurf",
            "editors.vscodium",
            "editors.antigravity",
            "editors.sublime-text",
        ] {
            assert!(specs.iter().any(|s| s.id == id), "{id}");
        }
        let tabby = specs.iter().find(|s| s.id == "terminals.tabby").unwrap();
        assert!(!tabby.default, "Tabby may hold SSH credentials");
        // Module item ids must not collide with catalog ids.
        for item in items() {
            assert!(!specs.iter().any(|s| s.id == item.id()), "{}", item.id());
        }
    }

    #[test]
    fn kaku_only_real_config() {
        let home = tempfile::tempdir().unwrap();
        let k = home.path().join(".config/kaku");
        for f in [
            "kaku.lua",
            "assistant.toml",
            ".kaku_config_version",
            "last_session.json",
            "last_window_session.json",
            "lazygit_state.json",
            "last_cwd",
            "ai_inline_capability",
            "state.json",
            "session_content/session-1",
            "ai_jobs/job.json",
            "zsh/kaku.zsh",
            "zsh/plugins/zsh-z/zsh-z.plugin.zsh",
        ] {
            write(&k.join(f), "x = 1\n");
        }
        let mut got = backed_up("terminals.kaku", home.path());
        got.sort();
        assert_eq!(
            got,
            vec![
                ".config/kaku/.kaku_config_version",
                ".config/kaku/assistant.toml",
                ".config/kaku/kaku.lua"
            ]
        );
    }

    #[test]
    fn zed_and_vscode_settings_skip_state() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        for f in [
            ".config/zed/settings.json",
            ".config/zed/keymap.json",
            ".config/zed/themes/my.json",
            ".config/zed/settings_backup.json",
            ".config/zed/conversations/c1.json",
            ".config/zed/prompts/prompts-library-db.0.mdb/data.mdb",
        ] {
            write(&h.join(f), "{}\n");
        }
        let mut got = backed_up("editors.zed", h);
        got.sort();
        assert_eq!(
            got,
            vec![
                ".config/zed/keymap.json",
                ".config/zed/settings.json",
                ".config/zed/themes/my.json"
            ]
        );

        let user = "Library/Application Support/Code/User";
        for f in [
            "settings.json",
            "keybindings.json",
            "snippets/rust.json",
            "profiles/abc123/settings.json",
            "profiles/abc123/globalStorage/state.vscdb",
            "globalStorage/storage.json",
            "workspaceStorage/x/workspace.json",
            "History/-1a2b/entries.json",
            "sync/settings/lastSyncsettings.json",
        ] {
            write(&h.join(user).join(f), "{}\n");
        }
        let mut got = backed_up("editors.vscode", h);
        got.sort();
        let want: Vec<String> = [
            "keybindings.json",
            "profiles/abc123/settings.json",
            "settings.json",
            "snippets/rust.json",
        ]
        .iter()
        .map(|f| format!("{user}/{f}"))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn preference_key_selection() {
        use plist::{Dictionary, Value as P};
        let privacy = crate::privacy::PrivacyFilter::new(&[]).unwrap();
        let kept = |item: &str, domain: &str, keys: &[&str]| -> Vec<String> {
            let spec = crate::catalog::builtin_specs()
                .unwrap()
                .into_iter()
                .find(|s| s.id == item)
                .unwrap();
            let d = spec.defaults.iter().find(|d| d.domain == domain).unwrap();
            let mut dict = Dictionary::new();
            for k in keys {
                dict.insert(k.to_string(), P::Boolean(true));
            }
            let (kept, _) = crate::defaults::filter(&dict, d, &privacy).unwrap();
            let mut keys: Vec<String> = kept.keys().cloned().collect();
            keys.sort();
            keys
        };

        let iterm = kept(
            "terminals.iterm2",
            "com.googlecode.iterm2",
            &[
                "New Bookmarks",
                "Default Bookmark Guid",
                "GlobalKeyMap",
                "Custom Color Presets",
                "OpenNoWindowsAtStartup",
                "Window Arrangements",
                "OpenArrangementAtStartup",
                "NoSyncTipOfTheDayEligibilityBeganTime",
                "SUEnableAutomaticChecks",
                "NSWindow Frame iTerm Preferences",
                "LoadPrefsFromCustomFolder",
                "iTerm Version",
                "Coprocess MRU",
                "PasteHistory",
            ],
        );
        assert_eq!(
            iterm,
            vec![
                "Custom Color Presets",
                "Default Bookmark Guid",
                "GlobalKeyMap",
                "New Bookmarks",
                "OpenNoWindowsAtStartup"
            ]
        );

        let warp = kept(
            "terminals.warp",
            "dev.warp.Warp-Stable",
            &[
                "Theme",
                "FontSize",
                "FontName",
                "CursorDisplayType",
                "DidNonAnonymousUserLogIn",
                "UserEmail",
                "AuthTokenRefresh",
                "TelemetryEnabled",
                "LastOpenedWorkspace",
            ],
        );
        assert_eq!(
            warp,
            vec!["CursorDisplayType", "FontName", "FontSize", "Theme"]
        );

        let terminal = kept(
            "terminals.terminal-app",
            "com.apple.Terminal",
            &[
                "Window Settings",
                "Default Window Settings",
                "Startup Window Settings",
                "NSWindow Frame TTWindow Basic",
                "LastTerminalStartTime",
                "NSOSPLastRootDirectory",
                "TTAppPreferences Selected Tab",
            ],
        );
        assert_eq!(
            terminal,
            vec![
                "Default Window Settings",
                "Startup Window Settings",
                "Window Settings"
            ]
        );

    }
}
