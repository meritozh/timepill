//! `devtools.uv`: tools installed with `uv tool install`, uv-managed Python
//! versions and `~/.config/uv/uv.toml`.
//!
//! Tool requirements are read from the tool receipts
//! (`<tool dir>/<name>/uv-receipt.toml`), which record the exact requirement
//! (`--with`, extras, git sources, `--python`); `uv tool list` is the fallback.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{DETECT_TIMEOUT, QUERY_TIMEOUT, is_false, preview, redacted, rehome};
use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

const ARTIFACT: &str = "uv.json";
const CONFIG: &str = "~/.config/uv/uv.toml";
const DEFAULT_TOOL_DIR: &str = "~/.local/share/uv/tools";

pub struct Uv;

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct UvState {
    #[serde(default)]
    pub tools: Vec<UvTool>,
    /// `uv python install` requests (`3.13`, `3.13t`, `pypy@3.10`).
    #[serde(default)]
    pub pythons: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct UvTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Requirement passed to `uv tool install` (`black[d]>=24`, `x @ git+…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
    /// `--with` requirements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub with: Vec<String>,
    /// `--python` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python: Option<String>,
    /// Local directory / wheel the tool (or one of its `--with`) came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub editable: bool,
}

fn normalize(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

enum Req {
    Spec(String),
    Local(String, bool),
}

/// `git = "https://github.com/a/b?tag=v1#<commit>"` → `git+https://github.com/a/b@v1`.
pub(super) fn git_requirement_url(git: &str) -> String {
    let s = git.strip_prefix("git+").unwrap_or(git);
    let base = s.split('#').next().unwrap_or(s);
    let (repo, query) = base.split_once('?').unwrap_or((base, ""));
    let mut reference = None;
    let mut subdir = None;
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("rev" | "tag" | "branch", v)) => reference = Some(v),
            Some(("subdirectory", v)) => subdir = Some(v),
            _ => {}
        }
    }
    let mut out = format!("git+{repo}");
    if let Some(r) = reference {
        out.push('@');
        out.push_str(r);
    }
    if let Some(d) = subdir {
        out.push_str("#subdirectory=");
        out.push_str(d);
    }
    out
}

/// One requirement table of a receipt → PEP 508 string (or a local path).
fn requirement(r: &toml::Value) -> Option<Req> {
    let s = |k: &str| r.get(k).and_then(|v| v.as_str());
    let name = s("name")?;
    let extras: Vec<&str> = r
        .get("extras")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let base = if extras.is_empty() {
        name.to_string()
    } else {
        format!("{name}[{}]", extras.join(","))
    };
    if let Some(git) = s("git") {
        return Some(Req::Spec(format!("{base} @ {}", git_requirement_url(git))));
    }
    if let Some(url) = s("url") {
        return Some(Req::Spec(format!("{base} @ {url}")));
    }
    if let Some(path) = s("directory").or_else(|| s("path")) {
        let editable = r.get("editable").and_then(|v| v.as_bool()).unwrap_or(false);
        return Some(Req::Local(path.to_string(), editable));
    }
    let specifier = s("specifier").unwrap_or("").trim();
    Some(Req::Spec(format!("{base}{specifier}")))
}

/// Parse a `uv-receipt.toml`:
///
/// ```toml
/// [tool]
/// requirements = [{ name = "black", extras = ["d"], specifier = ">=24" }, { name = "click" }]
/// python = "3.12"
/// entrypoints = [{ name = "black", install-path = "…", from = "black" }]
/// ```
pub(super) fn parse_receipt(dir_name: &str, text: &str) -> Option<UvTool> {
    let v: toml::Value = toml::from_str(text).ok()?;
    let tool = v.get("tool")?;
    let reqs = tool.get("requirements")?.as_array()?;
    let wanted = normalize(dir_name);
    let main_idx = reqs
        .iter()
        .position(|r| r.get("name").and_then(|n| n.as_str()).map(normalize) == Some(wanted.clone()))
        .unwrap_or(0);
    let main = reqs.get(main_idx)?;
    let mut t = UvTool {
        name: main.get("name")?.as_str()?.to_string(),
        python: tool
            .get("python")
            .and_then(|p| p.as_str())
            .map(str::to_string),
        ..Default::default()
    };
    match requirement(main)? {
        Req::Spec(s) => t.spec = Some(s),
        Req::Local(p, e) => {
            t.local = Some(p);
            t.editable = e;
        }
    }
    for (i, r) in reqs.iter().enumerate() {
        if i == main_idx {
            continue;
        }
        match requirement(r) {
            Some(Req::Spec(s)) => t.with.push(s),
            Some(Req::Local(p, _)) => {
                t.with.push(p.clone());
                t.local.get_or_insert(p);
            }
            None => {}
        }
    }
    Some(t)
}

static BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[(required|extras|with): ([^\]]*)\]").expect("bracket regex"));

/// Parse `uv tool list [--show-version-specifiers --show-extras --show-with --show-python]`:
///
/// ```text
/// black v24.1.0 [required: >=24] [extras: d] [with: click] [CPython 3.12.1]
/// - black
/// - blackd
/// ```
pub(super) fn parse_tool_list(text: &str) -> Vec<UvTool> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim_end();
        if l.is_empty()
            || l.starts_with(['-', ' ', '\t'])
            || l.starts_with("warning")
            || l.starts_with("No tools")
        {
            continue;
        }
        let mut words = l.split_whitespace();
        let Some(name) = words.next() else { continue };
        let version = words
            .next()
            .and_then(|v| v.strip_prefix('v'))
            .unwrap_or("")
            .to_string();
        let mut required = "";
        let mut extras = "";
        let mut with = Vec::new();
        for caps in BRACKET_RE.captures_iter(l) {
            let value = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            match &caps[1] {
                "required" => required = value,
                "extras" => extras = value,
                _ => with.extend(
                    value
                        .split(", ")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                ),
            }
        }
        let extras = extras.replace(' ', "");
        let base = if extras.is_empty() {
            name.to_string()
        } else {
            format!("{name}[{extras}]")
        };
        let spec = if required.is_empty() {
            base
        } else if required.contains("://") || required.starts_with("git+") {
            format!("{base} @ {required}")
        } else {
            format!("{base}{}", required.replace(' ', ""))
        };
        out.push(UvTool {
            name: name.to_string(),
            version,
            spec: Some(spec),
            with,
            ..Default::default()
        });
    }
    out
}

/// `uv python list --only-installed --output-format json` → install requests.
pub(super) fn parse_python_list(text: &str) -> Option<Vec<String>> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    let mut out = BTreeSet::new();
    for e in v.as_array()? {
        let s = |k: &str| e.get(k).and_then(Value::as_str);
        let (major, minor) = match e.get("version_parts") {
            Some(p) => (
                p.get("major").and_then(Value::as_u64),
                p.get("minor").and_then(Value::as_u64),
            ),
            None => {
                let mut it = s("version").unwrap_or("").split('.');
                (
                    it.next().and_then(|x| x.parse().ok()),
                    it.next().and_then(|x| {
                        let digits: String = x.chars().take_while(char::is_ascii_digit).collect();
                        digits.parse().ok()
                    }),
                )
            }
        };
        let (Some(major), Some(minor)) = (major, minor) else {
            continue;
        };
        let implementation = s("implementation")
            .unwrap_or("cpython")
            .to_ascii_lowercase();
        let request = match (implementation.as_str(), s("variant").unwrap_or("default")) {
            ("cpython", "freethreaded") => format!("{major}.{minor}t"),
            ("cpython", _) => format!("{major}.{minor}"),
            (other, _) => format!("{other}@{major}.{minor}"),
        };
        out.insert(request);
    }
    Some(out.into_iter().rev().collect())
}

fn query_pythons(env: &Env, timeout: std::time::Duration) -> Option<Vec<String>> {
    let base = ["python", "list", "--only-installed"];
    // `--managed-python` (uv ≥ 0.7), then the older `--python-preference` form.
    for extra in [
        &["--managed-python"][..],
        &["--python-preference", "only-managed"][..],
    ] {
        let cmd = Cmd::new("uv")
            .args(base)
            .args(extra.iter().copied())
            .args(["--output-format", "json"])
            .timeout(Some(timeout));
        if let Some(list) = env.query_stdout(cmd).and_then(|s| parse_python_list(&s)) {
            return Some(list);
        }
    }
    None
}

fn tool_dir(env: &Env, timeout: std::time::Duration) -> PathBuf {
    env.query_stdout(Cmd::new("uv").args(["tool", "dir"]).timeout(Some(timeout)))
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with('/'))
        .map(PathBuf::from)
        .unwrap_or_else(|| env.expand(DEFAULT_TOOL_DIR))
}

/// Installed tools: receipts (preferred), filled up from `uv tool list`.
fn query_tools(env: &Env, timeout: std::time::Duration) -> Option<Vec<UvTool>> {
    let listed = env
        .query_stdout(
            Cmd::new("uv")
                .args([
                    "tool",
                    "list",
                    "--show-version-specifiers",
                    "--show-extras",
                    "--show-with",
                ])
                .timeout(Some(timeout)),
        )
        .or_else(|| env.query_stdout(Cmd::new("uv").args(["tool", "list"]).timeout(Some(timeout))))
        .map(|s| parse_tool_list(&s))?;
    // Receipts by normalized tool name.
    let mut receipts: BTreeMap<String, UvTool> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(tool_dir(env, timeout)) {
        for e in rd.flatten() {
            let dir_name = e.file_name().to_string_lossy().to_string();
            if let Some(r) = fs::read_to_string(e.path().join("uv-receipt.toml"))
                .ok()
                .and_then(|text| parse_receipt(&dir_name, &text))
            {
                receipts.insert(normalize(&dir_name), r);
            }
        }
    }
    let mut tools = Vec::new();
    for l in listed {
        match receipts.remove(&normalize(&l.name)) {
            Some(mut r) => {
                r.version = l.version;
                tools.push(r);
            }
            None => tools.push(l),
        }
    }
    Some(tools)
}

/// `uv tool install` command; `None` for local installs.
pub(super) fn install_cmd(t: &UvTool) -> Option<Cmd> {
    if t.local.is_some() {
        return None;
    }
    let spec = t.spec.as_deref()?;
    let mut cmd = Cmd::new("uv").args(["tool", "install", spec]);
    for w in &t.with {
        cmd = cmd.args(["--with", w.as_str()]);
    }
    if let Some(p) = &t.python {
        cmd = cmd.args(["--python", p.as_str()]);
    }
    Some(cmd)
}

impl Item for Uv {
    fn id(&self) -> &str {
        "devtools.uv"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "uv Tools"
    }

    fn description(&self) -> &str {
        "Tools installed via `uv tool install`, uv-managed Python versions, and uv.toml"
    }

    fn detect(&self, env: &Env) -> Detection {
        let dir = env.expand(DEFAULT_TOOL_DIR);
        let tools = fs::read_dir(&dir)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.path().join("uv-receipt.toml").is_file())
                    .count()
            })
            .unwrap_or(0);
        if tools > 0 {
            return Detection::found(format!(
                "{tools} {}",
                if tools == 1 { "tool" } else { "tools" }
            ));
        }
        if env.expand(CONFIG).is_file() {
            return Detection::found("~/.config/uv/uv.toml");
        }
        if env.has("uv") {
            let pythons = query_pythons(env, DETECT_TIMEOUT).unwrap_or_default();
            if !pythons.is_empty() {
                let n = pythons.len();
                return Detection::found(format!(
                    "{n} Python {}",
                    if n == 1 { "version" } else { "versions" }
                ));
            }
            return Detection::missing_because("uv installed, no tools");
        }
        Detection::missing()
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        cx.backup_file(CONFIG)?;
        let mut state = UvState::default();
        if cx.env.has("uv") {
            match query_tools(cx.env, QUERY_TIMEOUT) {
                Some(t) => state.tools = t,
                None => cx.warn("`uv tool list` failed; uv tools not recorded"),
            }
            state.pythons = query_pythons(cx.env, QUERY_TIMEOUT).unwrap_or_default();
        }
        let mut parts = Vec::new();
        if !state.tools.is_empty() {
            let names: Vec<&str> = state.tools.iter().map(|t| t.name.as_str()).collect();
            let n = names.len();
            parts.push(format!(
                "{n} {} ({})",
                if n == 1 { "tool" } else { "tools" },
                preview(&names, 4)
            ));
        }
        if !state.pythons.is_empty() {
            parts.push(format!("Python {}", state.pythons.join(", ")));
        }
        if !state.tools.is_empty() || !state.pythons.is_empty() {
            cx.write_json(ARTIFACT, &state)?;
        }
        if !cx.record.files.is_empty() {
            parts.push("uv.toml".to_string());
        }
        if !parts.is_empty() {
            cx.summary(parts.join(", "));
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        cx.restore_files()?;
        let state: UvState = cx.read_json(ARTIFACT)?.unwrap_or_default();
        if state.tools.is_empty() && state.pythons.is_empty() {
            return Ok(());
        }
        let available = cx.env.has("uv");
        if !available {
            if cx.can_mutate() {
                let mut lines: Vec<String> = state
                    .pythons
                    .iter()
                    .map(|p| {
                        Cmd::new("uv")
                            .args(["python", "install", p.as_str()])
                            .display()
                    })
                    .collect();
                lines.extend(
                    state
                        .tools
                        .iter()
                        .filter_map(install_cmd)
                        .map(|c| c.display()),
                );
                cx.manual(format!(
                    "uv not found: install uv first (`brew install uv` or `mise use -g uv`), then run: {}",
                    lines.join(" && ")
                ));
                return Ok(());
            }
            cx.note("uv is not installed yet; the following installs require uv first");
        }

        let have_pythons: BTreeSet<String> = if available {
            query_pythons(cx.env, QUERY_TIMEOUT)
                .unwrap_or_default()
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        for p in &state.pythons {
            if have_pythons.contains(p) {
                cx.skipped(format!("Python {p} already installed"));
            } else {
                cx.exec(
                    Cmd::new("uv")
                        .args(["python", "install", p.as_str()])
                        .timeout(None),
                )?;
            }
        }

        let have_tools: BTreeSet<String> = if available {
            query_tools(cx.env, QUERY_TIMEOUT)
                .unwrap_or_default()
                .into_iter()
                .map(|t| normalize(&t.name))
                .collect()
        } else {
            BTreeSet::new()
        };
        for t in &state.tools {
            if have_tools.contains(&normalize(&t.name)) {
                cx.skipped(format!("{} already installed", t.name));
                continue;
            }
            if let Some(path) = &t.local {
                let flag = if t.editable { "--editable " } else { "" };
                let path = rehome(cx, path);
                cx.manual(format!(
                    "{} was installed from a local path; once the source is ready, run: uv tool install {flag}{path}",
                    t.name
                ));
                continue;
            }
            let any_redacted =
                t.spec.as_deref().is_some_and(redacted) || t.with.iter().any(|w| redacted(w));
            if any_redacted {
                cx.manual(format!(
                    "{} source URL contained redacted credentials; install manually",
                    t.name
                ));
                continue;
            }
            match install_cmd(t) {
                Some(cmd) => {
                    cx.exec(cmd.timeout(None))?;
                }
                None => cx.manual(format!(
                    "{} cannot be installed automatically; run `uv tool install` manually",
                    t.name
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

    // Format observed with uv 0.13 (`--show-version-specifiers --show-extras
    // --show-with --show-python`), fake tool names.
    const LIST_FIXTURE: &str = "\
fake-tool v5.0.0 [CPython 3.9.6]
- fake-tool
fmt-tool v24.1.0 [required: >=24] [extras: d, jupyter] [with: click, rich>=13] [CPython 3.12.1]
- fmt-tool
- fmt-toold
";

    // Format observed with uv 0.13 (`uv python list --only-installed --managed-python --output-format json`).
    const PYTHONS_FIXTURE: &str = r#"[
{"key": "cpython-3.13.15-macos-aarch64-none", "version": "3.13.15", "version_parts": {"major": 3, "minor": 13, "patch": 15}, "path": "/x/bin/python3.13", "symlink": null, "url": null, "os": "macos", "variant": "default", "implementation": "cpython", "arch": "aarch64", "libc": "none"},
{"key": "cpython-3.13.15+freethreaded-macos-aarch64-none", "version": "3.13.15", "version_parts": {"major": 3, "minor": 13, "patch": 15}, "path": "/x", "symlink": null, "url": null, "os": "macos", "variant": "freethreaded", "implementation": "cpython", "arch": "aarch64", "libc": "none"},
{"key": "cpython-3.11.14-macos-aarch64-none", "version": "3.11.14", "version_parts": {"major": 3, "minor": 11, "patch": 14}, "path": "/x", "symlink": null, "url": null, "os": "macos", "variant": "default", "implementation": "cpython", "arch": "aarch64", "libc": "none"},
{"key": "pypy-3.10.16-macos-aarch64-none", "version": "3.10.16", "path": "/x", "variant": "default", "implementation": "pypy", "arch": "aarch64"}
]"#;

    #[test]
    fn parses_tool_list() {
        let tools = parse_tool_list(LIST_FIXTURE);
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name, "fake-tool");
        assert_eq!(tools[0].version, "5.0.0");
        assert_eq!(tools[0].spec.as_deref(), Some("fake-tool"));
        assert_eq!(tools[1].spec.as_deref(), Some("fmt-tool[d,jupyter]>=24"));
        assert_eq!(tools[1].with, vec!["click", "rich>=13"]);
        assert!(parse_tool_list("No tools installed\n").is_empty());
    }

    #[test]
    fn parses_receipts() {
        let simple = "[tool]\nrequirements = [{ name = \"fake-tool\" }]\nentrypoints = [{ name = \"fake-tool\", install-path = \"/x/bin/fake-tool\", from = \"fake-tool\" }]\n";
        let t = parse_receipt("fake-tool", simple).unwrap();
        assert_eq!(t.spec.as_deref(), Some("fake-tool"));
        assert!(t.with.is_empty() && t.python.is_none());

        let rich = r#"
[tool]
requirements = [
    { name = "click" },
    { name = "fmt-tool", extras = ["d"], specifier = ">=24" },
    { name = "plugin", git = "https://github.com/example/plugin?tag=v1.2#0123abcd" },
]
python = "3.12"
"#;
        let t = parse_receipt("fmt_tool", rich).unwrap();
        assert_eq!(t.name, "fmt-tool");
        assert_eq!(t.spec.as_deref(), Some("fmt-tool[d]>=24"));
        assert_eq!(
            t.with,
            vec![
                "click",
                "plugin @ git+https://github.com/example/plugin@v1.2"
            ]
        );
        assert_eq!(t.python.as_deref(), Some("3.12"));
        assert_eq!(
            install_cmd(&t).unwrap().display(),
            "uv tool install 'fmt-tool[d]>=24' --with click --with 'plugin @ git+https://github.com/example/plugin@v1.2' --python 3.12"
        );

        let local = "[tool]\nrequirements = [{ name = \"mine\", directory = \"/Users/someone/src/mine\", editable = true }]\n";
        let t = parse_receipt("mine", local).unwrap();
        assert_eq!(t.local.as_deref(), Some("/Users/someone/src/mine"));
        assert!(t.editable);
        assert!(install_cmd(&t).is_none());
        assert!(parse_receipt("x", "garbage").is_none());
    }

    #[test]
    fn git_urls() {
        assert_eq!(
            git_requirement_url("https://github.com/a/b"),
            "git+https://github.com/a/b"
        );
        assert_eq!(
            git_requirement_url("git+https://github.com/a/b?branch=main&subdirectory=pkg#abc"),
            "git+https://github.com/a/b@main#subdirectory=pkg"
        );
    }

    #[test]
    fn parses_pythons() {
        assert_eq!(
            parse_python_list(PYTHONS_FIXTURE).unwrap(),
            vec!["pypy@3.10", "3.13t", "3.13", "3.11"]
        );
        assert_eq!(parse_python_list("[]").unwrap(), Vec::<String>::new());
        assert!(parse_python_list("error").is_none());
    }

    #[test]
    fn backup_prefers_receipts() {
        let home = tempfile::tempdir().unwrap();
        let tool_dir = home.path().join(".local/share/uv/tools/fmt-tool");
        fs::create_dir_all(&tool_dir).unwrap();
        fs::write(
            tool_dir.join("uv-receipt.toml"),
            "[tool]\nrequirements = [{ name = \"fmt-tool\", specifier = \">=24\" }, { name = \"click\" }]\npython = \"3.12\"\n",
        )
        .unwrap();
        fs::create_dir_all(home.path().join(".config/uv")).unwrap();
        fs::write(
            home.path().join(".config/uv/uv.toml"),
            "python-preference = \"managed\"\n",
        )
        .unwrap();
        fs::write(home.path().join(".config/uv/uv-receipt.json"), "{}").unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("uv")
                .respond("uv tool list", Output::ok(LIST_FIXTURE))
                .respond("uv tool dir", Output::fail(2, "unsupported"))
                .respond(
                    "uv python list --only-installed --managed-python",
                    Output::ok(PYTHONS_FIXTURE),
                ),
        );
        let env = testing::env(home.path(), runner);
        assert_eq!(Uv.detect(&env).summary, "1 tool");
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Uv, &env, snap.path()).unwrap();
        assert_eq!(record.files.len(), 1);
        assert_eq!(
            record.summary,
            "2 tools (fake-tool, fmt-tool), Python pypy@3.10, 3.13t, 3.13, 3.11, uv.toml"
        );
        let state: UvState =
            serde_json::from_str(&fs::read_to_string(snap.path().join(ARTIFACT)).unwrap()).unwrap();
        let fmt = &state.tools[1];
        assert_eq!(
            fmt.spec.as_deref(),
            Some("fmt-tool>=24"),
            "receipt wins over the listing"
        );
        assert_eq!(fmt.with, vec!["click"]);
        assert_eq!(fmt.python.as_deref(), Some("3.12"));
        assert_eq!(fmt.version, "24.1.0");
    }

    fn snapshot(state: &UvState) -> (tempfile::TempDir, crate::manifest::ItemRecord) {
        let snap = tempfile::tempdir().unwrap();
        fs::write(
            snap.path().join(ARTIFACT),
            serde_json::to_string(state).unwrap(),
        )
        .unwrap();
        let mut record = crate::manifest::ItemRecord::new("devtools.uv", Group::Devtools, "uv");
        record.artifacts.push(ARTIFACT.into());
        (snap, record)
    }

    fn state() -> UvState {
        UvState {
            tools: vec![
                UvTool {
                    name: "fake-tool".into(),
                    spec: Some("fake-tool".into()),
                    ..Default::default()
                },
                UvTool {
                    name: "fmt-tool".into(),
                    spec: Some("fmt-tool>=24".into()),
                    with: vec!["click".into()],
                    python: Some("3.12".into()),
                    ..Default::default()
                },
                UvTool {
                    name: "mine".into(),
                    local: Some("/src/mine".into()),
                    editable: true,
                    ..Default::default()
                },
            ],
            pythons: vec!["3.13".into(), "3.11".into()],
        }
    }

    #[test]
    fn restore_installs_only_missing() {
        let (snap, record) = snapshot(&state());
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("uv")
                .respond("uv tool list", Output::ok("fake-tool v5.0.0\n- fake-tool\n"))
                .respond(
                    "uv python list --only-installed --managed-python",
                    Output::ok(r#"[{"version": "3.13.1", "implementation": "cpython", "variant": "default"}]"#),
                ),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Uv, &env, snap.path(), &record, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec![
                "uv python install 3.11",
                "uv tool install 'fmt-tool>=24' --with click --python 3.12",
            ]
        );
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains("uv tool install --editable /src/mine"));
        assert_eq!(report.skipped.len(), 2);
    }

    #[test]
    fn restore_without_uv() {
        let (snap, record) = snapshot(&state());
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Uv, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains(
            "uv python install 3.13 && uv python install 3.11 && uv tool install fake-tool"
        ));

        let env = testing::env(home.path(), runner.clone());
        let report = testing::restore(&Uv, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.planned.len(), 4, "{:?}", report.planned);
    }
}
