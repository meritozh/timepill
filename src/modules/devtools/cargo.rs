//! `devtools.cargo`: crates installed with `cargo install` plus
//! `~/.cargo/config.toml` (credentials files are globally denied).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{DETECT_TIMEOUT, QUERY_TIMEOUT, is_false, preview, redacted, rehome};
use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

const ARTIFACT: &str = "cargo.json";
const CRATES2: &str = "~/.cargo/.crates2.json";
const CONFIG_FILES: &[&str] = &["~/.cargo/config.toml", "~/.cargo/config"];

pub struct Cargo;

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct CargoState {
    #[serde(default)]
    pub crates: Vec<CrateInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct CrateInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// `registry`, `git`, `path` or `unknown`.
    pub kind: String,
    /// Registry index (only for non crates.io registries), git repository or
    /// local path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub all_features: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_default_features: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bins: Vec<String>,
}

/// `~/.cargo/.crates2.json`.
#[derive(Deserialize)]
struct Crates2 {
    #[serde(default)]
    installs: BTreeMap<String, Crates2Entry>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Crates2Entry {
    bins: Vec<String>,
    features: Vec<String>,
    all_features: bool,
    no_default_features: bool,
}

/// Index URLs of crates.io itself or of a crates.io mirror (mirrors are
/// normally configured through source replacement in `config.toml`, which is
/// restored too, so a plain `cargo install` uses them again).
pub(super) fn is_crates_io(index: &str) -> bool {
    let u = index
        .trim_start_matches("sparse+")
        .trim_start_matches("registry+")
        .trim_end_matches('/');
    u.ends_with("crates.io-index") || u.ends_with("index.crates.io")
}

fn set_registry(c: &mut CrateInfo, index: &str) {
    c.kind = "registry".into();
    if !is_crates_io(index) {
        c.url = Some(index.to_string());
    }
}

/// `https://github.com/a/b?branch=main#0123abcd` (commit fragment dropped so
/// the restore follows the branch / tag again).
fn set_git(c: &mut CrateInfo, url: &str) {
    c.kind = "git".into();
    let base = url.split('#').next().unwrap_or(url);
    let (repo, query) = base.split_once('?').unwrap_or((base, ""));
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("branch", v)) => c.branch = Some(v.to_string()),
            Some(("tag", v)) => c.tag = Some(v.to_string()),
            Some(("rev", v)) => c.rev = Some(v.to_string()),
            _ => {}
        }
    }
    c.url = Some(repo.to_string());
}

/// Package id from `.crates2.json`: `name version (source)`.
pub(super) fn parse_package_id(id: &str) -> Option<CrateInfo> {
    let (name, rest) = id.trim().split_once(' ')?;
    let (version, source) = match rest.split_once(' ') {
        Some((v, s)) => (v, s.trim().trim_start_matches('(').trim_end_matches(')')),
        None => (rest, ""),
    };
    let mut c = CrateInfo {
        name: name.to_string(),
        version: version.to_string(),
        ..Default::default()
    };
    if source.is_empty() {
        c.kind = "registry".into();
    } else if let Some(index) = source.strip_prefix("registry+") {
        set_registry(&mut c, index);
    } else if source.starts_with("sparse+") {
        set_registry(&mut c, source);
    } else if let Some(url) = source.strip_prefix("git+") {
        set_git(&mut c, url);
    } else if let Some(path) = source.strip_prefix("path+") {
        c.kind = "path".into();
        c.url = Some(path.strip_prefix("file://").unwrap_or(path).to_string());
    } else {
        c.kind = "unknown".into();
        c.url = Some(source.to_string());
    }
    Some(c)
}

/// Parse `~/.cargo/.crates2.json`.
pub(super) fn parse_crates2(text: &str) -> Option<Vec<CrateInfo>> {
    let data: Crates2 = serde_json::from_str(text).ok()?;
    Some(
        data.installs
            .into_iter()
            .filter_map(|(id, e)| {
                let mut c = parse_package_id(&id)?;
                c.bins = e.bins;
                c.features = e.features;
                c.all_features = e.all_features;
                c.no_default_features = e.no_default_features;
                Some(c)
            })
            .collect(),
    )
}

/// Parse `cargo install --list`:
///
/// ```text
/// name v1.2.3:
///     bin
/// local v0.1.0 (/path/to/local):
/// alt v1.0.0 (registry `sparse+https://example.com/index/`):
/// gitdep v0.2.0 (https://github.com/a/b?branch=main#0123abcd):
/// ```
pub(super) fn parse_install_list(text: &str) -> Vec<CrateInfo> {
    let mut out: Vec<CrateInfo> = Vec::new();
    for line in text.lines() {
        if line.starts_with(char::is_whitespace) {
            if let Some(last) = out.last_mut()
                && !line.trim().is_empty()
            {
                last.bins.push(line.trim().to_string());
            }
            continue;
        }
        let Some(head) = line.trim_end().strip_suffix(':') else {
            continue;
        };
        let Some((name, rest)) = head.split_once(' ') else {
            continue;
        };
        let (version, source) = match rest.split_once(' ') {
            Some((v, s)) => (v, s.trim().trim_start_matches('(').trim_end_matches(')')),
            None => (rest, ""),
        };
        let mut c = CrateInfo {
            name: name.to_string(),
            version: version.trim_start_matches('v').to_string(),
            ..Default::default()
        };
        if source.is_empty() {
            c.kind = "registry".into();
        } else if let Some(index) = source.strip_prefix("registry `") {
            set_registry(&mut c, index.trim_end_matches('`'));
        } else if source.starts_with('/') {
            c.kind = "path".into();
            c.url = Some(source.to_string());
        } else if source.contains("://") {
            set_git(&mut c, source.strip_prefix("git+").unwrap_or(source));
        } else {
            c.kind = "unknown".into();
            c.url = Some(source.to_string());
        }
        out.push(c);
    }
    out
}

/// Installed crates: `.crates2.json`, falling back to `cargo install --list`.
fn installed_crates(env: &Env, timeout: std::time::Duration) -> Option<Vec<CrateInfo>> {
    if let Ok(text) = fs::read_to_string(env.expand(CRATES2))
        && let Some(list) = parse_crates2(&text)
    {
        return Some(list);
    }
    if !env.has("cargo") {
        return None;
    }
    env.query_stdout(
        Cmd::new("cargo")
            .args(["install", "--list"])
            .timeout(Some(timeout)),
    )
    .map(|s| parse_install_list(&s))
}

fn feature_args(mut cmd: Cmd, c: &CrateInfo) -> Cmd {
    if c.all_features {
        cmd = cmd.arg("--all-features");
    } else if !c.features.is_empty() {
        cmd = cmd.args(["--features".to_string(), c.features.join(",")]);
    }
    if c.no_default_features {
        cmd = cmd.arg("--no-default-features");
    }
    cmd
}

/// The install command for a crate; `None` when it can't be automated.
pub(super) fn install_cmd(c: &CrateInfo, binstall: bool) -> Option<Cmd> {
    match c.kind.as_str() {
        "registry" => {
            let plain = c.url.is_none()
                && c.features.is_empty()
                && !c.all_features
                && !c.no_default_features;
            if binstall && plain {
                return Some(Cmd::new("cargo").args(["binstall", "-y", c.name.as_str()]));
            }
            let mut cmd = Cmd::new("cargo").args(["install", "--locked"]);
            if let Some(index) = &c.url {
                cmd = cmd.args(["--index", index.as_str()]);
            }
            Some(feature_args(cmd, c).arg(&c.name))
        }
        "git" => {
            let url = c.url.as_ref()?;
            let mut cmd = Cmd::new("cargo").args(["install", "--locked", "--git", url.as_str()]);
            if let Some(b) = &c.branch {
                cmd = cmd.args(["--branch", b.as_str()]);
            } else if let Some(t) = &c.tag {
                cmd = cmd.args(["--tag", t.as_str()]);
            } else if let Some(r) = &c.rev {
                cmd = cmd.args(["--rev", r.as_str()]);
            }
            Some(feature_args(cmd, c).arg(&c.name))
        }
        _ => None,
    }
}

/// Manual instruction for crates that can't be installed automatically.
fn manual_hint(c: &CrateInfo, path: impl Fn(&str) -> String) -> Option<String> {
    let url = c.url.as_deref().unwrap_or("");
    if redacted(url) {
        return Some(format!(
            "{} source URL contained redacted credentials; install manually: cargo install {}",
            c.name, c.name
        ));
    }
    match c.kind.as_str() {
        "path" => Some(format!(
            "{} was installed from a local path; once the source is ready, run: cargo install --path {}",
            c.name,
            path(url)
        )),
        "registry" | "git" => None,
        _ => Some(format!(
            "Unrecognized source for {} ({url}); install manually",
            c.name
        )),
    }
}

impl Item for Cargo {
    fn id(&self) -> &str {
        "devtools.cargo"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "Cargo Global Tools"
    }

    fn description(&self) -> &str {
        "Tools installed via `cargo install` and ~/.cargo/config.toml"
    }

    fn detect(&self, env: &Env) -> Detection {
        if let Some(list) = installed_crates(env, DETECT_TIMEOUT)
            && !list.is_empty()
        {
            let n = list.len();
            return Detection::found(format!("{n} {}", if n == 1 { "tool" } else { "tools" }));
        }
        if CONFIG_FILES.iter().any(|f| env.expand(f).is_file()) {
            return Detection::found("~/.cargo/config.toml");
        }
        Detection::missing()
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        for f in CONFIG_FILES {
            cx.backup_file(f)?;
        }
        let crates = installed_crates(cx.env, QUERY_TIMEOUT).unwrap_or_default();
        let mut parts = Vec::new();
        if !crates.is_empty() {
            let names: Vec<&str> = crates.iter().map(|c| c.name.as_str()).collect();
            let n = crates.len();
            let mut s = format!(
                "{n} {} ({})",
                if n == 1 { "tool" } else { "tools" },
                preview(&names, 4)
            );
            let local = crates.iter().filter(|c| c.kind == "path").count();
            if local > 0 {
                s.push_str(&format!(", {local} from local path"));
            }
            parts.push(s);
            cx.write_json(ARTIFACT, &CargoState { crates })?;
        }
        if !cx.record.files.is_empty() {
            parts.push("config.toml".to_string());
        }
        if !parts.is_empty() {
            cx.summary(parts.join(", "));
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        // Registry mirrors / source replacement first.
        cx.restore_files()?;
        let state: CargoState = cx.read_json(ARTIFACT)?.unwrap_or_default();
        if state.crates.is_empty() {
            return Ok(());
        }
        let installed: BTreeSet<String> = installed_crates(cx.env, QUERY_TIMEOUT)
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.name)
            .collect();
        let mut missing = Vec::new();
        for c in &state.crates {
            if installed.contains(&c.name) {
                cx.skipped(format!("{} already installed", c.name));
            } else {
                missing.push(c);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        // cargo-binstall first so that the remaining crates can use it.
        missing.sort_by_key(|c| c.name != "cargo-binstall");

        if !cx.env.has("cargo") {
            if cx.can_mutate() {
                let lines: Vec<String> = missing
                    .iter()
                    .filter_map(|c| install_cmd(c, false))
                    .map(|cmd| cmd.display())
                    .collect();
                if !lines.is_empty() {
                    cx.manual(format!(
                        "cargo not found: restore Rust toolchains (`devtools.rustup`) first, then run: {}",
                        lines.join(" && ")
                    ));
                }
                for c in &missing {
                    if let Some(hint) = manual_hint(c, |p| rehome(cx, p)) {
                        cx.manual(hint);
                    }
                }
                return Ok(());
            }
            cx.note("cargo is not installed yet; the following `cargo install` commands require a Rust toolchain first");
        }

        for c in missing {
            if let Some(hint) = manual_hint(c, |p| rehome(cx, p)) {
                cx.manual(hint);
                continue;
            }
            let binstall = c.name != "cargo-binstall" && cx.env.has("cargo-binstall");
            match install_cmd(c, binstall) {
                Some(cmd) => {
                    cx.exec(cmd.timeout(None))?;
                }
                None => cx.manual(format!(
                    "{} cannot be installed automatically; run `cargo install` manually",
                    c.name
                )),
            }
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

    // Format observed in `.crates2.json` (cargo 1.9x), with fake crate names.
    const CRATES2_FIXTURE: &str = r#"{"installs":{
"fake-tool 0.8.3 (registry+https://github.com/rust-lang/crates.io-index)":{"version_req":null,"bins":["fake-tool"],"features":[],"all_features":false,"no_default_features":false,"profile":"release","target":"aarch64-apple-darwin","rustc":"rustc 1.95.0 (59807616e 2026-04-14)"},
"mirror-tool 22.1.1 (sparse+https://mirrors.example.cn/crates.io-index/)":{"version_req":"=22.1.1","bins":["mirror-tool","mirror-tool-config"],"features":[],"all_features":false,"no_default_features":false,"profile":"release","target":"aarch64-apple-darwin","rustc":"rustc 1.97.1"},
"alt-tool 1.0.0 (sparse+https://registry.example.com/index/)":{"version_req":null,"bins":["alt-tool"],"features":["fast","tls"],"all_features":false,"no_default_features":true,"profile":"release","target":"aarch64-apple-darwin","rustc":"rustc 1.97.1"},
"git-tool 0.2.0 (git+https://github.com/example/git-tool?branch=dev#0123456789abcdef)":{"version_req":null,"bins":["git-tool"],"features":[],"all_features":true,"no_default_features":false,"profile":"release","target":"aarch64-apple-darwin","rustc":"rustc 1.97.1"},
"local-app 0.1.0 (path+file:///Users/someone/Develop/local-app)":{"version_req":null,"bins":["local-app"],"features":[],"all_features":false,"no_default_features":false,"profile":"release","target":"aarch64-apple-darwin","rustc":"rustc 1.100.1"}
}}"#;

    // Format observed for `cargo install --list`, with fake crate names.
    const LIST_FIXTURE: &str = "\
local-app v0.1.0 (/Users/someone/Develop/local-app):
    local-app
fake-tool v0.8.3:
    fake-tool
mirror-tool v22.1.1 (registry `sparse+https://mirrors.example.cn/crates.io-index/`):
    mirror-tool
    mirror-tool-config
git-tool v0.2.0 (https://github.com/example/git-tool?tag=v0.2.0#0123456789abcdef):
    git-tool
";

    #[test]
    fn parses_crates2() {
        let list = parse_crates2(CRATES2_FIXTURE).unwrap();
        let by: BTreeMap<&str, &CrateInfo> = list.iter().map(|c| (c.name.as_str(), c)).collect();
        assert_eq!(list.len(), 5);
        let fake = by["fake-tool"];
        assert_eq!(
            (
                fake.kind.as_str(),
                fake.url.as_deref(),
                fake.version.as_str()
            ),
            ("registry", None, "0.8.3")
        );
        let mirror = by["mirror-tool"];
        assert_eq!(
            (mirror.kind.as_str(), mirror.url.as_deref()),
            ("registry", None)
        );
        assert_eq!(mirror.bins, vec!["mirror-tool", "mirror-tool-config"]);
        let alt = by["alt-tool"];
        assert_eq!(
            alt.url.as_deref(),
            Some("sparse+https://registry.example.com/index/")
        );
        assert_eq!(alt.features, vec!["fast", "tls"]);
        assert!(alt.no_default_features);
        let git = by["git-tool"];
        assert_eq!(git.kind, "git");
        assert_eq!(
            git.url.as_deref(),
            Some("https://github.com/example/git-tool")
        );
        assert_eq!(git.branch.as_deref(), Some("dev"));
        assert!(git.all_features);
        let local = by["local-app"];
        assert_eq!(
            (local.kind.as_str(), local.url.as_deref()),
            ("path", Some("/Users/someone/Develop/local-app"))
        );
        assert!(parse_crates2("not json").is_none());
    }

    #[test]
    fn parses_install_list() {
        let list = parse_install_list(LIST_FIXTURE);
        assert_eq!(list.len(), 4);
        assert_eq!(list[0].kind, "path");
        assert_eq!(list[1].name, "fake-tool");
        assert_eq!(list[1].version, "0.8.3");
        assert_eq!(list[1].kind, "registry");
        assert_eq!(list[2].url, None, "crates.io mirror");
        assert_eq!(list[2].bins.len(), 2);
        assert_eq!(list[3].kind, "git");
        assert_eq!(list[3].tag.as_deref(), Some("v0.2.0"));
        assert!(parse_install_list("").is_empty());
    }

    #[test]
    fn renders_install_commands() {
        let list = parse_crates2(CRATES2_FIXTURE).unwrap();
        let by: BTreeMap<&str, &CrateInfo> = list.iter().map(|c| (c.name.as_str(), c)).collect();
        let r = |n: &str, b: bool| install_cmd(by[n], b).map(|c| c.display());
        assert_eq!(
            r("fake-tool", false).unwrap(),
            "cargo install --locked fake-tool"
        );
        assert_eq!(r("fake-tool", true).unwrap(), "cargo binstall -y fake-tool");
        assert_eq!(
            r("alt-tool", true).unwrap(),
            "cargo install --locked --index sparse+https://registry.example.com/index/ --features fast,tls --no-default-features alt-tool"
        );
        assert_eq!(
            r("git-tool", false).unwrap(),
            "cargo install --locked --git https://github.com/example/git-tool --branch dev --all-features git-tool"
        );
        assert_eq!(r("local-app", false), None);
        assert!(
            manual_hint(by["local-app"], str::to_string)
                .unwrap()
                .contains("cargo install --path /Users/someone/Develop/local-app")
        );
    }

    fn snapshot_with(state: &CargoState) -> (tempfile::TempDir, crate::manifest::ItemRecord) {
        let snap = tempfile::tempdir().unwrap();
        fs::write(
            snap.path().join(ARTIFACT),
            serde_json::to_string(state).unwrap(),
        )
        .unwrap();
        let mut record =
            crate::manifest::ItemRecord::new("devtools.cargo", Group::Devtools, "Cargo");
        record.artifacts.push(ARTIFACT.into());
        (snap, record)
    }

    #[test]
    fn backup_reads_crates2_and_config() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(".cargo")).unwrap();
        fs::write(home.path().join(".cargo/.crates2.json"), CRATES2_FIXTURE).unwrap();
        fs::write(
            home.path().join(".cargo/config.toml"),
            "[net]\ngit-fetch-with-cli = true\n",
        )
        .unwrap();
        fs::write(
            home.path().join(".cargo/credentials.toml"),
            "[registry]\ntoken = \"abc\"\n",
        )
        .unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner.clone());
        assert_eq!(Cargo.detect(&env).summary, "5 tools");
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Cargo, &env, snap.path()).unwrap();
        assert_eq!(record.files.len(), 1);
        assert_eq!(record.files[0].rel, ".cargo/config.toml");
        assert!(record.summary.contains("5 tools"), "{}", record.summary);
        assert!(record.summary.contains("1 from local path"));
        assert!(
            runner.calls().is_empty(),
            "crates2.json is preferred: {:?}",
            runner.calls()
        );
        let state: CargoState =
            serde_json::from_str(&fs::read_to_string(snap.path().join(ARTIFACT)).unwrap()).unwrap();
        assert_eq!(state.crates.len(), 5);
    }

    #[test]
    fn backup_falls_back_to_install_list() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("cargo")
                .respond("cargo install --list", Output::ok(LIST_FIXTURE)),
        );
        let env = testing::env(home.path(), runner);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Cargo, &env, snap.path()).unwrap();
        assert!(record.summary.starts_with("4 tools"), "{}", record.summary);
    }

    #[test]
    fn restore_installs_only_missing() {
        let state = CargoState {
            crates: parse_crates2(CRATES2_FIXTURE).unwrap(),
        };
        let (snap, record) = snapshot_with(&state);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new().with_program("cargo").respond(
            "cargo install --list",
            Output::ok("fake-tool v0.8.3:\n    fake-tool\n"),
        ));
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Cargo, &env, snap.path(), &record, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec![
                "cargo install --locked --index sparse+https://registry.example.com/index/ --features fast,tls --no-default-features alt-tool",
                "cargo install --locked --git https://github.com/example/git-tool --branch dev --all-features git-tool",
                "cargo install --locked mirror-tool",
            ]
        );
        assert_eq!(report.skipped, vec!["fake-tool already installed"]);
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains("--path"));
    }

    #[test]
    fn restore_without_cargo_is_manual() {
        let state = CargoState {
            crates: parse_crates2(CRATES2_FIXTURE).unwrap(),
        };
        let (snap, record) = snapshot_with(&state);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Cargo, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.manual.len(), 2, "{:?}", report.manual);
        assert!(report.manual[0].contains("cargo install --locked fake-tool"));

        // Sandbox: planned only, nothing runs.
        let env = testing::env(home.path(), runner.clone());
        let report = testing::restore(&Cargo, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.planned.len(), 4, "{:?}", report.planned);
    }

    #[test]
    fn local_path_hint_uses_new_home() {
        let state = CargoState {
            crates: parse_crates2(CRATES2_FIXTURE).unwrap(),
        };
        let (snap, record) = snapshot_with(&state);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new().with_program("cargo"));
        let env = testing::env(home.path(), runner);
        let mut rollback = crate::engine::rollback::Rollback::disabled();
        let mut cx = RestoreCx::new(
            &env,
            snap.path().to_path_buf(),
            &record,
            "/Users/someone".to_string(),
            true,
            true,
            &mut rollback,
        );
        Cargo.restore(&mut cx).unwrap();
        let expected = format!(
            "cargo install --path {}/Develop/local-app",
            home.path().display()
        );
        assert!(
            cx.report.manual.iter().any(|m| m.ends_with(&expected)),
            "{:?}",
            cx.report.manual
        );
    }
}
