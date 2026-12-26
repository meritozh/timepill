//! `devtools.mise`: mise global configuration and the runtimes it manages.
//!
//! The configuration files are the source of truth; the tool list recorded
//! from `mise ls --global --json` is used for the summary and for planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{QUERY_TIMEOUT, preview};
use crate::catalog::FileSpec;
use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

const ARTIFACT: &str = "mise.json";
const CONFIG_DIR: &str = "~/.config/mise";
const CONFIG_INCLUDE: &[&str] = &["config.toml", "settings.toml", "conf.d/*.toml"];
/// Global `.tool-versions` and the "default packages" files mise installs
/// together with a runtime.
const EXTRA_FILES: &[&str] = &[
    "~/.tool-versions",
    "~/.default-npm-packages",
    "~/.default-python-packages",
    "~/.default-gems",
    "~/.default-go-packages",
    "~/.default-cargo-crates",
];

pub struct Mise;

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct MiseState {
    #[serde(default)]
    pub tools: Vec<MiseTool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct MiseTool {
    /// Tool name as used by mise (`node`, `github:owner/repo`, …).
    pub name: String,
    /// Resolved version.
    #[serde(default)]
    pub version: String,
    /// Version as requested in the configuration (`latest`, `22`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<String>,
    /// Only meaningful for live listings.
    #[serde(default = "yes", skip_serializing)]
    pub installed: bool,
}

fn yes() -> bool {
    true
}

/// Parse `mise ls --json` output: `{ "<tool>": [ { "version", "requested_version",
/// "installed", "active", "install_path", "source": {…} } ] }`.
pub(super) fn parse_mise_ls(text: &str) -> Option<Vec<MiseTool>> {
    let v: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    let map = v.as_object()?;
    let mut out = Vec::new();
    for (name, entries) in map {
        for e in entries.as_array().into_iter().flatten() {
            let version = e
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let requested = e
                .get("requested_version")
                .and_then(|x| x.as_str())
                .map(str::to_string);
            let installed = e.get("installed").and_then(|x| x.as_bool()).unwrap_or(true);
            if version.is_empty() && requested.is_none() {
                continue;
            }
            out.push(MiseTool {
                name: name.clone(),
                version,
                requested,
                installed,
            });
        }
    }
    Some(out)
}

/// Whether `tool` (from the backup) is satisfied by the installed versions.
fn satisfied(tool: &MiseTool, installed: &BTreeMap<String, Vec<String>>) -> bool {
    let Some(versions) = installed.get(&tool.name) else {
        return false;
    };
    if versions.iter().any(|v| v == &tool.version) {
        return true;
    }
    match tool.requested.as_deref() {
        Some("latest") | Some("lts") => !versions.is_empty(),
        Some(r) if r.starts_with("lts") => !versions.is_empty(),
        Some(r) if !r.is_empty() => versions
            .iter()
            .any(|v| v == r || v.strip_prefix(r).is_some_and(|rest| rest.starts_with('.'))),
        _ => false,
    }
}

fn label(t: &MiseTool) -> String {
    let v = if t.version.is_empty() {
        t.requested.clone().unwrap_or_default()
    } else {
        t.version.clone()
    };
    format!("{} {v}", t.name).trim().to_string()
}

fn query_ls(env: &Env, args: &[&str]) -> Option<Vec<MiseTool>> {
    let cmd = Cmd::new("mise")
        .arg("ls")
        .args(args.iter().copied())
        .arg("--json")
        .cwd(&env.home)
        .timeout(Some(QUERY_TIMEOUT));
    env.query_stdout(cmd).and_then(|s| parse_mise_ls(&s))
}

/// Number of tools declared in `config.toml` (cheap, for `detect`).
fn configured_tools(env: &Env) -> usize {
    fs::read_to_string(env.expand("~/.config/mise/config.toml"))
        .ok()
        .and_then(|t| toml::from_str::<toml::Value>(&t).ok())
        .and_then(|v| v.get("tools").and_then(|t| t.as_table()).map(|t| t.len()))
        .unwrap_or(0)
}

impl Item for Mise {
    fn id(&self) -> &str {
        "devtools.mise"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "mise Runtimes"
    }

    fn description(&self) -> &str {
        "mise global config (config.toml, conf.d, .tool-versions); runs `mise install` on restore"
    }

    fn detect(&self, env: &Env) -> Detection {
        let tools = configured_tools(env);
        if tools > 0 {
            return Detection::found(format!(
                "{tools} {}",
                if tools == 1 { "runtime" } else { "runtimes" }
            ));
        }
        let files: Vec<&str> = std::iter::once("~/.config/mise/config.toml")
            .chain(EXTRA_FILES.iter().copied())
            .filter(|f| env.expand(f).is_file())
            .collect();
        if !files.is_empty() {
            return Detection::found(files.join(", "));
        }
        if env.has("mise") {
            Detection::missing_because("mise installed, no global config")
        } else {
            Detection::missing()
        }
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        cx.backup_path(&FileSpec::dir(CONFIG_DIR, CONFIG_INCLUDE))?;
        for f in EXTRA_FILES {
            cx.backup_file(f)?;
        }
        let files = cx.record.files.len();
        let tools = if cx.env.has("mise") {
            match query_ls(cx.env, &["--global"]) {
                Some(t) => t,
                None => {
                    cx.warn("`mise ls --global --json` failed; backing up config files only");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        if files == 0 && tools.is_empty() {
            return Ok(());
        }
        let mut parts = Vec::new();
        if !tools.is_empty() {
            let labels: Vec<String> = tools.iter().map(label).collect();
            let n = tools.len();
            parts.push(format!(
                "{n} {} ({})",
                if n == 1 { "runtime" } else { "runtimes" },
                preview(&labels, 4)
            ));
            cx.write_json(ARTIFACT, &MiseState { tools })?;
        }
        if files > 0 {
            parts.push(format!(
                "{files} config {}",
                if files == 1 { "file" } else { "files" }
            ));
        }
        cx.summary(parts.join(", "));
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        cx.restore_files()?;
        let state: MiseState = cx.read_json(ARTIFACT)?.unwrap_or_default();
        if !cx.has_tool("mise") {
            cx.manual(
                "mise not found: install mise via Homebrew (`brew install mise`), then run `mise install`",
            );
            return Ok(());
        }

        // What `mise install` would install (`None` = unknown).
        let missing: Option<Vec<String>> = if cx.can_mutate() {
            // The configuration has been restored: ask mise directly.
            let listed = query_ls(cx.env, &["--global"]);
            if listed.is_none() {
                cx.warn("Failed to read `mise ls --global --json`; running `mise install` directly");
            }
            listed.map(|tools| {
                tools
                    .into_iter()
                    .filter(|t| !t.installed)
                    .map(|t| label(&t))
                    .collect()
            })
        } else if state.tools.is_empty() {
            None
        } else {
            // Dry run / sandbox: the configuration was not written, compare
            // the backed-up tool list with what is installed.
            let mut installed: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for t in query_ls(cx.env, &["--installed"]).unwrap_or_default() {
                installed.entry(t.name).or_default().push(t.version);
            }
            Some(
                state
                    .tools
                    .iter()
                    .filter(|t| !satisfied(t, &installed))
                    .map(label)
                    .collect(),
            )
        };

        match &missing {
            Some(m) if m.is_empty() => {
                let names: BTreeSet<&str> = state.tools.iter().map(|t| t.name.as_str()).collect();
                cx.skipped(format!(
                    "All mise runtimes already installed ({})",
                    preview(&names.into_iter().collect::<Vec<_>>(), 6)
                ));
                return Ok(());
            }
            Some(m) => {
                let n = m.len();
                cx.note(format!(
                    "mise will install {n} {}: {}",
                    if n == 1 { "runtime" } else { "runtimes" },
                    preview(m, 8)
                ));
            }
            None => cx.note("`mise install` will install missing runtimes from the restored config"),
        }
        let mut cmd = Cmd::new("mise")
            .arg("install")
            .cwd(&cx.env.home)
            .timeout(None);
        if cx.assume_yes {
            cmd = cmd.arg("--yes");
        }
        if !cx.exec(cmd)? {
            cx.manual("`mise install` did not fully succeed: check the output above and re-run `mise install`");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::runner::Output;
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    // Format observed with mise 2026.12 (`mise ls --global --json`), fake values.
    const LS_FIXTURE: &str = r#"{
  "github:example/tool": [
    {"version": "0.9.0", "requested_version": "latest", "install_path": "/Users/someone/.local/share/mise/installs/github-example-tool/0.9.0", "source": {"type": "mise.toml", "path": "/Users/someone/.config/mise/config.toml"}, "installed": true, "active": true}
  ],
  "node": [
    {"version": "24.1.0", "requested_version": "24", "install_path": "/x", "source": {"type": "mise.toml", "path": "/y"}, "installed": true, "active": true}
  ],
  "rust": [
    {"version": "stable", "requested_version": "stable", "install_path": "/x", "source": {"type": "mise.toml", "path": "/y"}, "symlinked_to": "/z", "installed": true, "active": true}
  ],
  "uv": [
    {"version": "0.9.1", "requested_version": "0.9.1", "install_path": "/x", "source": {"type": "mise.toml", "path": "/y"}, "installed": false, "active": true}
  ]
}"#;

    #[test]
    fn parses_ls_json() {
        let tools = parse_mise_ls(LS_FIXTURE).unwrap();
        assert_eq!(tools.len(), 4);
        assert_eq!(tools[0].name, "github:example/tool");
        assert_eq!(tools[0].requested.as_deref(), Some("latest"));
        assert!(!tools[3].installed);
        assert_eq!(parse_mise_ls("{}").unwrap(), vec![]);
        assert!(parse_mise_ls("oops").is_none());
    }

    #[test]
    fn satisfaction_rules() {
        let installed: BTreeMap<String, Vec<String>> = [
            ("node".to_string(), vec!["24.2.0".to_string()]),
            ("github:example/tool".to_string(), vec!["1.0.0".to_string()]),
        ]
        .into_iter()
        .collect();
        let t = |name: &str, version: &str, req: &str| MiseTool {
            name: name.into(),
            version: version.into(),
            requested: Some(req.into()),
            installed: true,
        };
        assert!(satisfied(&t("node", "24.1.0", "24"), &installed));
        assert!(!satisfied(&t("node", "22.1.0", "22"), &installed));
        assert!(!satisfied(&t("node", "2.1.0", "2"), &installed));
        assert!(satisfied(
            &t("github:example/tool", "0.9.0", "latest"),
            &installed
        ));
        assert!(!satisfied(&t("uv", "0.9.1", "0.9.1"), &installed));
    }

    fn fake_home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        fs::create_dir_all(h.join(".config/mise/conf.d")).unwrap();
        fs::write(
            h.join(".config/mise/config.toml"),
            "[tools]\nnode = \"24\"\nuv = \"0.9.1\"\n",
        )
        .unwrap();
        fs::write(
            h.join(".config/mise/conf.d/extra.toml"),
            "[tools]\njq = \"latest\"\n",
        )
        .unwrap();
        fs::write(h.join(".config/mise/conf.d/notes.txt"), "ignored\n").unwrap();
        fs::write(h.join(".tool-versions"), "python 3.12\n").unwrap();
        home
    }

    #[test]
    fn backup_files_and_tool_list() {
        let home = fake_home();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("mise")
                .respond("mise ls --global --json", Output::ok(LS_FIXTURE)),
        );
        let env = testing::env(home.path(), runner);
        assert_eq!(Mise.detect(&env).summary, "2 runtimes");
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Mise, &env, snap.path()).unwrap();
        let rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                ".config/mise/conf.d/extra.toml",
                ".config/mise/config.toml",
                ".tool-versions"
            ]
        );
        assert!(
            record
                .summary
                .starts_with("4 runtimes (github:example/tool 0.9.0, node 24.1.0"),
            "{}",
            record.summary
        );
        assert!(record.summary.ends_with("3 config files"));
        assert_eq!(record.artifacts, vec![ARTIFACT]);
    }

    fn backed_up() -> (tempfile::TempDir, crate::manifest::ItemRecord) {
        let home = fake_home();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("mise")
                .respond("mise ls --global --json", Output::ok(LS_FIXTURE)),
        );
        let env = testing::env(home.path(), runner);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Mise, &env, snap.path()).unwrap();
        (snap, record)
    }

    #[test]
    fn restore_runs_mise_install_when_something_is_missing() {
        let (snap, record) = backed_up();
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("mise")
                .respond("mise ls --global --json", Output::ok(LS_FIXTURE)),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Mise, &env, snap.path(), &record, false).unwrap();
        assert!(home.path().join(".config/mise/config.toml").exists());
        assert_eq!(runner.interactive_calls(), vec!["mise install --yes"]);
        assert!(
            report.notes.iter().any(|n| n.contains("uv 0.9.1")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn restore_skips_when_everything_is_installed() {
        let (snap, record) = backed_up();
        let home = tempfile::tempdir().unwrap();
        let all_installed = LS_FIXTURE.replace("\"installed\": false", "\"installed\": true");
        let runner = Arc::new(
            MockRunner::new()
                .with_program("mise")
                .respond("mise ls --global --json", Output::ok(all_installed)),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Mise, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert!(report.skipped.iter().any(|s| s.contains("already installed")));
    }

    #[test]
    fn dry_run_compares_with_installed_versions() {
        let (snap, record) = backed_up();
        let home = tempfile::tempdir().unwrap();
        let installed = r#"{"node": [{"version": "24.3.0", "installed": true}], "rust": [{"version": "stable", "installed": true}], "github:example/tool": [{"version": "1.0.0", "installed": true}]}"#;
        let runner = Arc::new(
            MockRunner::new()
                .with_program("mise")
                .respond("mise ls --installed --json", Output::ok(installed)),
        );
        let env = testing::env(home.path(), runner.clone());
        let report = testing::restore(&Mise, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert!(
            report.planned.iter().any(|p| p.contains("mise install")),
            "{:?}",
            report.planned
        );
        assert_eq!(report.notes, vec!["mise will install 1 runtime: uv 0.9.1"]);
    }

    #[test]
    fn missing_mise_is_manual() {
        let (snap, record) = backed_up();
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Mise, &env, snap.path(), &record, false).unwrap();
        assert!(
            home.path().join(".tool-versions").exists(),
            "files are restored anyway"
        );
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains("brew install mise"));
    }
}
