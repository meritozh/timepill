//! `devtools.rustup`: Rust toolchains, the default toolchain and the extra
//! components / targets of every toolchain.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::{DETECT_TIMEOUT, QUERY_TIMEOUT, first_line, rehome};
use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

const ARTIFACT: &str = "rustup.json";
/// Official installer; `--no-modify-path` because the shell configuration is
/// restored separately (group `shell`).
const INSTALLER: &str =
    "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path";
/// Homebrew's `rustup` formula is keg-only, i.e. not on the PATH.
const KEG_PATHS: &[&str] = &[
    "/opt/homebrew/opt/rustup/bin/rustup",
    "/usr/local/opt/rustup/bin/rustup",
];
/// Components contained in every profile (never worth recording).
const BASE_COMPONENTS: &[&str] = &["rustc", "cargo", "rust-std"];

pub struct Rustup;

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct RustupState {
    /// Host triple of the machine the backup was taken on.
    #[serde(default)]
    pub host: String,
    /// Default toolchain (full name as listed by rustup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub toolchains: Vec<Toolchain>,
    /// `~/.cargo/bin/cargo` was replaced by a custom build (not a rustup proxy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_cargo: Option<CustomCargo>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Toolchain {
    /// Full name, e.g. `stable-aarch64-apple-darwin`.
    pub name: String,
    /// Portable name for `rustup toolchain install` (`stable`, `1.80.0`,
    /// `nightly-2025-01-01`); `None` for custom / linked toolchains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<String>,
    /// Link target of a custom toolchain (informational).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Extra components (host suffix stripped). `None` = could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<Vec<String>>,
    /// Extra targets (host target excluded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct CustomCargo {
    /// `cargo --version` output of the custom build.
    pub version: String,
    /// Project / install page mentioned in the version string, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl CustomCargo {
    /// Short label, e.g. `huacnlee/cargo 0.103.0-3` from
    /// `cargo 1.90.0 (abc 2025-01-01) (huacnlee/cargo 0.103.0-3, https://…)`.
    fn label(&self) -> String {
        let v = self.version.trim();
        // Official builds carry one `(hash date)` group; forks append another.
        if v.matches('(').count() >= 2
            && let Some(start) = v.rfind('(')
        {
            let inner = v[start + 1..].trim_end_matches(')');
            let first = inner.split(',').next().unwrap_or("").trim();
            if !first.is_empty()
                && !first.starts_with("http")
                && first.contains(char::is_alphabetic)
            {
                return first.to_string();
            }
        }
        v.to_string()
    }
}

/// Host triple of the running machine (timepill is macOS only).
pub(super) fn host_triple() -> String {
    format!("{}-apple-darwin", std::env::consts::ARCH)
}

static TOOLCHAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?P<ch>(?:stable|beta|nightly|\d+\.\d+(?:\.\d+)?(?:-beta(?:\.\d+)?)?)(?:-\d{4}-\d{2}-\d{2})?)(?:-(?P<host>[a-z0-9_]+-[a-z0-9_]+-[a-z0-9_]+(?:-[a-z0-9_]+)?))?$",
    )
    .expect("toolchain regex")
});

/// Split an official toolchain name into channel and host triple.
/// `None` for names that are not official channels (custom / linked builds).
pub(super) fn parse_toolchain(name: &str) -> Option<(String, Option<String>)> {
    let caps = TOOLCHAIN_RE.captures(name)?;
    Some((
        caps["ch"].to_string(),
        caps.name("host").map(|m| m.as_str().to_string()),
    ))
}

/// Host independent key of a toolchain on a machine whose host is `host`.
fn toolchain_key(name: &str, host: &str) -> String {
    match parse_toolchain(name) {
        Some((ch, None)) => ch,
        Some((ch, Some(h))) if h == host => ch,
        Some((ch, Some(h))) => format!("{ch}-{h}"),
        None => name.to_string(),
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
}

/// `rustup toolchain list` → toolchain names.
/// Lines look like `stable-aarch64-apple-darwin (active, default)`.
pub(super) fn parse_toolchain_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("no installed toolchains"))
        .filter_map(|l| l.split_whitespace().next())
        .filter(|t| valid_name(t) && !t.ends_with(':'))
        .map(str::to_string)
        .collect()
}

/// `rustup default` → `stable-aarch64-apple-darwin (default)`.
pub(super) fn parse_default(text: &str) -> Option<String> {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    if line.starts_with("no default") || line.starts_with("error") {
        return None;
    }
    line.split_whitespace()
        .next()
        .filter(|t| valid_name(t))
        .map(str::to_string)
}

/// `rustup component list --installed` → extra components with the host
/// suffix stripped (`clippy`, `rust-src`, …). `rust-std-*` is covered by targets.
pub(super) fn parse_components(text: &str, host: &str) -> Vec<String> {
    let suffix = format!("-{host}");
    let mut out = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        let Some(token) = line.split_whitespace().next() else {
            continue;
        };
        if !valid_name(token) {
            continue;
        }
        let name = token.strip_suffix(&suffix).unwrap_or(token);
        if BASE_COMPONENTS.contains(&name) || name.starts_with("rust-std-") {
            continue;
        }
        out.insert(name.to_string());
    }
    out.into_iter().collect()
}

/// `rustup target list --installed` → targets except the host.
pub(super) fn parse_targets(text: &str, host: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        let Some(token) = line.split_whitespace().next() else {
            continue;
        };
        if valid_name(token) && token != host && token.contains('-') {
            out.insert(token.to_string());
        }
    }
    out.into_iter().collect()
}

/// `rustup` program to run: on the PATH, or a keg-only Homebrew install.
fn find_rustup(env: &Env) -> Option<String> {
    if env.has("rustup") {
        return Some("rustup".to_string());
    }
    KEG_PATHS
        .iter()
        .find(|p| env.which(p).is_some())
        .map(|p| p.to_string())
}

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"https?://[^\s,()]+").expect("url regex"));

/// Detect a `~/.cargo/bin/cargo` that is not a rustup proxy (e.g. a fork that
/// replaced the proxy). rustup installs its proxies as hard links, symlinks or
/// copies of the `rustup` binary.
pub(super) fn detect_custom_cargo(env: &Env) -> Option<CustomCargo> {
    let bin = env.expand("~/.cargo/bin");
    let cargo = bin.join("cargo");
    let rustup = bin.join("rustup");
    let cargo_meta = fs::symlink_metadata(&cargo).ok()?;
    let rustup_meta = fs::metadata(&rustup).ok()?;
    if cargo_meta.file_type().is_symlink() {
        let target = fs::canonicalize(&cargo).ok()?;
        if fs::canonicalize(&rustup).ok().as_ref() == Some(&target) {
            return None;
        }
    } else {
        let same_inode =
            cargo_meta.ino() == rustup_meta.ino() && cargo_meta.dev() == rustup_meta.dev();
        if same_inode || cargo_meta.len() == rustup_meta.len() {
            return None;
        }
    }
    let version = env
        .query_stdout(
            Cmd::new(cargo.to_string_lossy())
                .arg("--version")
                .timeout(Some(DETECT_TIMEOUT)),
        )
        .map(|s| first_line(&s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown version".to_string());
    let url = URL_RE
        .find(&version)
        .map(|m| m.as_str().trim_end_matches(['.', ')']).to_string());
    Some(CustomCargo { version, url })
}

impl Item for Rustup {
    fn id(&self) -> &str {
        "devtools.rustup"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "Rust Toolchains (rustup)"
    }

    fn description(&self) -> &str {
        "rustup toolchains, default toolchain, components, and compilation targets"
    }

    fn detect(&self, env: &Env) -> Detection {
        let dir = env.expand("~/.rustup/toolchains");
        let count = fs::read_dir(&dir)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        let name = e.file_name().to_string_lossy().to_string();
                        !name.starts_with('.') && e.path().is_dir()
                    })
                    .count()
            })
            .unwrap_or(0);
        if count > 0 {
            Detection::found(format!(
                "{count} {}",
                if count == 1 { "toolchain" } else { "toolchains" }
            ))
        } else if find_rustup(env).is_some() {
            Detection::missing_because("rustup installed, no toolchains")
        } else {
            Detection::missing()
        }
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        let Some(rustup) = find_rustup(cx.env) else {
            return Ok(());
        };
        let host = host_triple();
        let list = match cx.query(
            Cmd::new(&rustup)
                .args(["toolchain", "list"])
                .timeout(Some(QUERY_TIMEOUT)),
        ) {
            Ok(o) => o,
            Err(e) => {
                cx.warn(format!("Failed to run rustup: {e:#}"));
                return Ok(());
            }
        };
        if !list.success() {
            cx.warn(format!(
                "`rustup toolchain list` failed: {}",
                first_line(&list.stderr)
            ));
            return Ok(());
        }
        let names = parse_toolchain_list(&list.stdout);
        let default = cx
            .env
            .query_stdout(
                Cmd::new(&rustup)
                    .arg("default")
                    .timeout(Some(QUERY_TIMEOUT)),
            )
            .and_then(|s| parse_default(&s));
        let toolchain_dir = cx.env.expand("~/.rustup/toolchains");

        let mut toolchains = Vec::new();
        for name in names {
            let entry = toolchain_dir.join(&name);
            let link = fs::symlink_metadata(&entry)
                .ok()
                .filter(|m| m.file_type().is_symlink())
                .and_then(|_| fs::read_link(&entry).ok())
                .map(|p| p.to_string_lossy().to_string());
            let parsed = parse_toolchain(&name).filter(|_| link.is_none());
            let Some((channel, tc_host)) = parsed else {
                toolchains.push(Toolchain {
                    name,
                    path: link,
                    ..Default::default()
                });
                continue;
            };
            let tc_host = tc_host.unwrap_or_else(|| host.clone());
            let install = if tc_host == host {
                channel
            } else {
                format!("{channel}-{tc_host}")
            };
            let components = cx
                .query(
                    Cmd::new(&rustup)
                        .args([
                            "component",
                            "list",
                            "--installed",
                            "--toolchain",
                            name.as_str(),
                        ])
                        .timeout(Some(QUERY_TIMEOUT)),
                )
                .ok()
                .filter(|o| o.success())
                .map(|o| parse_components(&o.stdout, &tc_host));
            let targets = cx
                .query(
                    Cmd::new(&rustup)
                        .args([
                            "target",
                            "list",
                            "--installed",
                            "--toolchain",
                            name.as_str(),
                        ])
                        .timeout(Some(QUERY_TIMEOUT)),
                )
                .ok()
                .filter(|o| o.success())
                .map(|o| parse_targets(&o.stdout, &tc_host));
            if components.is_none() || targets.is_none() {
                cx.warn(format!(
                    "Failed to read components/targets for toolchain {name} (may be incomplete); will restore with default profile"
                ));
            }
            toolchains.push(Toolchain {
                name,
                install: Some(install),
                path: None,
                components,
                targets: targets.unwrap_or_default(),
            });
        }
        let custom_cargo = detect_custom_cargo(cx.env);
        if toolchains.is_empty() && custom_cargo.is_none() {
            return Ok(());
        }

        let nt = toolchains.len();
        let mut parts = vec![format!(
            "{nt} {}",
            if nt == 1 { "toolchain" } else { "toolchains" }
        )];
        if let Some(d) = &default {
            parts[0].push_str(&format!(" (default: {})", toolchain_key(d, &host)));
        }
        let components: usize = toolchains
            .iter()
            .filter_map(|t| t.components.as_ref())
            .map(Vec::len)
            .sum();
        if components > 0 {
            parts.push(format!(
                "{components} {}",
                if components == 1 {
                    "component"
                } else {
                    "components"
                }
            ));
        }
        let targets: BTreeSet<&String> = toolchains.iter().flat_map(|t| &t.targets).collect();
        if !targets.is_empty() {
            let n = targets.len();
            parts.push(format!("{n} {}", if n == 1 { "target" } else { "targets" }));
        }
        let custom = toolchains.iter().filter(|t| t.install.is_none()).count();
        if custom > 0 {
            parts.push(format!("{custom} custom"));
        }
        if let Some(cc) = &custom_cargo {
            parts.push(format!("custom cargo ({})", cc.label()));
            cx.note(format!(
                "~/.cargo/bin/cargo is a custom build ({}) rather than a rustup proxy and must be reinstalled manually on restore",
                cc.version
            ));
        }
        cx.summary(parts.join(", "));
        let state = RustupState {
            host,
            default,
            toolchains,
            custom_cargo,
        };
        cx.write_json(ARTIFACT, &state)
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        let Some(state) = cx.read_json::<RustupState>(ARTIFACT)? else {
            return Ok(());
        };
        if !state.toolchains.is_empty() {
            restore_toolchains(cx, &state)?;
        }
        if let Some(cc) = &state.custom_cargo {
            restore_custom_cargo(cx, cc);
        }
        Ok(())
    }
}

fn restore_toolchains(cx: &mut RestoreCx, state: &RustupState) -> Result<()> {
    let backup_host = if state.host.is_empty() {
        host_triple()
    } else {
        state.host.clone()
    };
    let host = host_triple();

    let mut fresh = false;
    let rustup = match find_rustup(cx.env) {
        Some(r) => r,
        // Dry-run: the homebrew item plans `brew install rustup`.
        None if cx.tool_simulated("rustup") => {
            fresh = true;
            cx.plan_tool("cargo");
            "rustup".to_string()
        }
        None => {
            if !cx.confirm(
                "rustup is not installed. Install it via the official script (sh.rustup.rs)?",
                true,
            ) {
                let retry = cx.retry_command(&["devtools.rustup"]);
                cx.manual(format!("Install rustup (https://rustup.rs), then run: {retry}"));
                return Ok(());
            }
            if !cx.exec(Cmd::new("/bin/sh").args(["-c", INSTALLER]).timeout(None))? {
                let retry = cx.retry_command(&["devtools.rustup"]);
                cx.manual(format!(
                    "rustup installation failed: install manually from https://rustup.rs, then run: {retry}"
                ));
                return Ok(());
            }
            fresh = true;
            cx.plan_tool("rustup");
            cx.plan_tool("cargo");
            match find_rustup(cx.env) {
                Some(r) => r,
                None if !cx.can_mutate() => "rustup".to_string(),
                None => {
                    let retry = cx.retry_command(&["devtools.rustup"]);
                    cx.manual(format!(
                        "rustup was installed but the binary was not found: open a new terminal and run: {retry}"
                    ));
                    return Ok(());
                }
            }
        }
    };
    // In a dry run where rustup is not installed yet there is nothing to query.
    let can_query = !(fresh && !cx.can_mutate());

    let installed: Vec<String> = if can_query {
        match cx.query(
            Cmd::new(&rustup)
                .args(["toolchain", "list"])
                .timeout(Some(QUERY_TIMEOUT)),
        ) {
            Ok(o) if o.success() => parse_toolchain_list(&o.stdout),
            Ok(o) => {
                cx.warn(format!(
                    "`rustup toolchain list` failed: {}",
                    first_line(&o.stderr)
                ));
                Vec::new()
            }
            Err(e) => {
                cx.warn(format!("Failed to run rustup: {e:#}"));
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let installed_keys: BTreeSet<String> =
        installed.iter().map(|n| toolchain_key(n, &host)).collect();

    for tc in &state.toolchains {
        let Some(spec) = &tc.install else {
            if installed.contains(&tc.name) {
                cx.skipped(format!("Custom toolchain {} already exists", tc.name));
            } else {
                let from = tc
                    .path
                    .as_deref()
                    .map(|p| format!(" (previously linked to {})", rehome(cx, p)))
                    .unwrap_or_default();
                cx.manual(format!(
                    "Custom toolchain {}{from} cannot be installed automatically: build it and run `rustup toolchain link {} <toolchain-dir>`",
                    tc.name, tc.name
                ));
            }
            continue;
        };
        let key = toolchain_key(spec, &host);
        if installed_keys.contains(&key) {
            sync_components(cx, &rustup, spec, tc, &host)?;
        } else {
            cx.exec(install_cmd(&rustup, spec, tc, &host).timeout(None))?;
        }
    }

    if let Some(default) = &state.default {
        let custom = state
            .toolchains
            .iter()
            .any(|t| &t.name == default && t.install.is_none())
            || parse_toolchain(default).is_none();
        let current = if can_query {
            cx.env
                .query_stdout(
                    Cmd::new(&rustup)
                        .arg("default")
                        .timeout(Some(QUERY_TIMEOUT)),
                )
                .and_then(|s| parse_default(&s))
        } else {
            None
        };
        if custom {
            if current.as_deref() == Some(default.as_str()) {
                cx.skipped(format!("Default toolchain is already {default}"));
            } else {
                cx.manual(format!(
                    "Default toolchain is a custom toolchain; after linking it, run: rustup default {default}"
                ));
            }
        } else {
            let want = toolchain_key(default, &backup_host);
            let want_key = toolchain_key(&want, &host);
            if current.as_deref().map(|c| toolchain_key(c, &host)) == Some(want_key) {
                cx.skipped(format!("Default toolchain is already {want}"));
            } else {
                cx.exec(Cmd::new(&rustup).args(["default", want.as_str()]))?;
            }
        }
    }
    Ok(())
}

/// `rustup toolchain install` for a missing toolchain, replicating its
/// components and targets in one go.
fn install_cmd(rustup: &str, spec: &str, tc: &Toolchain, host: &str) -> Cmd {
    let mut cmd = Cmd::new(rustup).args(["toolchain", "install", spec, "--no-self-update"]);
    if let Some(components) = &tc.components {
        cmd = cmd.args(["--profile", "minimal"]);
        if !components.is_empty() {
            cmd = cmd.args(["--component".to_string(), components.join(",")]);
        }
    }
    let targets: Vec<&str> = tc
        .targets
        .iter()
        .map(String::as_str)
        .filter(|t| *t != host)
        .collect();
    if !targets.is_empty() {
        cmd = cmd.args(["--target".to_string(), targets.join(",")]);
    }
    cmd
}

/// Add components / targets missing from an installed toolchain.
fn sync_components(
    cx: &mut RestoreCx,
    rustup: &str,
    spec: &str,
    tc: &Toolchain,
    host: &str,
) -> Result<()> {
    let mut complete = true;
    if let Some(want) = tc.components.as_ref().filter(|c| !c.is_empty()) {
        let out = cx.query(
            Cmd::new(rustup)
                .args(["component", "list", "--installed", "--toolchain", spec])
                .timeout(Some(QUERY_TIMEOUT)),
        );
        match out {
            Ok(o) if o.success() => {
                let have = parse_components(&o.stdout, host);
                let missing: Vec<&String> = want.iter().filter(|c| !have.contains(c)).collect();
                if !missing.is_empty() {
                    complete = false;
                    let cmd = Cmd::new(rustup)
                        .args(["component", "add", "--toolchain", spec])
                        .args(missing.iter().map(|s| s.as_str()));
                    cx.exec(cmd.timeout(None))?;
                }
            }
            _ => {
                complete = false;
                cx.warn(format!(
                    "Failed to list components for toolchain {spec}; skipped component restore"
                ));
            }
        }
    }
    let want_targets: Vec<&String> = tc.targets.iter().filter(|t| t.as_str() != host).collect();
    if !want_targets.is_empty() {
        let out = cx.query(
            Cmd::new(rustup)
                .args(["target", "list", "--installed", "--toolchain", spec])
                .timeout(Some(QUERY_TIMEOUT)),
        );
        match out {
            Ok(o) if o.success() => {
                let have = parse_targets(&o.stdout, host);
                let missing: Vec<&&String> =
                    want_targets.iter().filter(|t| !have.contains(t)).collect();
                if !missing.is_empty() {
                    complete = false;
                    let cmd = Cmd::new(rustup)
                        .args(["target", "add", "--toolchain", spec])
                        .args(missing.iter().map(|s| s.as_str()));
                    cx.exec(cmd.timeout(None))?;
                }
            }
            _ => {
                complete = false;
                cx.warn(format!(
                    "Failed to list targets for toolchain {spec}; skipped target restore"
                ));
            }
        }
    }
    if complete {
        cx.skipped(format!("Toolchain {spec} already installed"));
    }
    Ok(())
}

fn restore_custom_cargo(cx: &mut RestoreCx, cc: &CustomCargo) {
    let cargo = cx.env.expand("~/.cargo/bin/cargo");
    let current = cx
        .env
        .query_stdout(
            Cmd::new(cargo.to_string_lossy())
                .arg("--version")
                .timeout(Some(DETECT_TIMEOUT)),
        )
        .map(|s| first_line(&s));
    if current.as_deref() == Some(cc.version.as_str()) {
        cx.skipped(format!("Custom cargo ({}) is already in place", cc.label()));
        return;
    }
    let how = match &cc.url {
        Some(u) => format!("reinstall via {u}"),
        None => "reinstall it manually".to_string(),
    };
    cx.manual(format!(
        "~/.cargo/bin/cargo on the source Mac was a custom build ({}); rustup does not install it — {how}",
        cc.label()
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::runner::Output;
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    fn h() -> String {
        host_triple()
    }

    #[test]
    fn toolchain_names() {
        let host = h();
        assert_eq!(
            parse_toolchain(&format!("stable-{host}")),
            Some(("stable".into(), Some(host.clone())))
        );
        assert_eq!(
            parse_toolchain("1.94.0-x86_64-apple-darwin"),
            Some(("1.94.0".into(), Some("x86_64-apple-darwin".into())))
        );
        assert_eq!(
            parse_toolchain("nightly-2025-01-02-aarch64-apple-darwin"),
            Some((
                "nightly-2025-01-02".into(),
                Some("aarch64-apple-darwin".into())
            ))
        );
        assert_eq!(parse_toolchain("beta"), Some(("beta".into(), None)));
        assert_eq!(parse_toolchain("1.80"), Some(("1.80".into(), None)));
        assert_eq!(parse_toolchain("my-fork"), None);
        assert_eq!(parse_toolchain("stage1"), None);
        assert_eq!(toolchain_key(&format!("stable-{host}"), &host), "stable");
        assert_eq!(toolchain_key("stable", &host), "stable");
        assert_eq!(
            toolchain_key("stable-x86_64-unknown-linux-gnu", &host),
            "stable-x86_64-unknown-linux-gnu"
        );
    }

    #[test]
    fn parses_real_rustup_output() {
        let host = h();
        // Format observed with rustup 1.29.
        let list =
            format!("stable-{host} (active, default)\n1.94.0-{host}\n1.97.1-{host}\nmy-fork\n");
        assert_eq!(
            parse_toolchain_list(&list),
            vec![
                format!("stable-{host}"),
                format!("1.94.0-{host}"),
                format!("1.97.1-{host}"),
                "my-fork".into()
            ]
        );
        assert!(parse_toolchain_list("no installed toolchains\n").is_empty());
        assert_eq!(
            parse_default(&format!("stable-{host} (default)\n")),
            Some(format!("stable-{host}"))
        );
        assert_eq!(
            parse_default("error: no default toolchain is configured\n"),
            None
        );

        let components = format!(
            "cargo-{host}\nclippy-{host}\nrust-analyzer-{host}\nrust-docs-{host}\nrust-src\nrust-std-{host}\nrust-std-aarch64-apple-ios\nrustc-{host}\nrustfmt-{host}\n"
        );
        assert_eq!(
            parse_components(&components, &host),
            vec![
                "clippy",
                "rust-analyzer",
                "rust-docs",
                "rust-src",
                "rustfmt"
            ]
        );
        let targets = format!("{host}\naarch64-apple-ios\nwasm32-unknown-unknown\n");
        assert_eq!(
            parse_targets(&targets, &host),
            vec!["aarch64-apple-ios", "wasm32-unknown-unknown"]
        );
    }

    #[test]
    fn custom_cargo_label() {
        let cc = CustomCargo {
            version:
                "cargo 1.90.0 (abc 2025-01-01) (someone/cargo 0.1.0-2, https://example.com/cargo/)"
                    .into(),
            url: Some("https://example.com/cargo/".into()),
        };
        assert_eq!(cc.label(), "someone/cargo 0.1.0-2");
        let plain = CustomCargo {
            version: "cargo 1.90.0 (abc 2025-01-01)".into(),
            url: None,
        };
        assert_eq!(plain.label(), "cargo 1.90.0 (abc 2025-01-01)");
    }

    #[test]
    fn detects_replaced_cargo_proxy() {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".cargo/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("rustup"), b"rustup-binary").unwrap();
        // A symlinked proxy is not custom.
        std::os::unix::fs::symlink("rustup", bin.join("cargo")).unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner);
        assert_eq!(detect_custom_cargo(&env), None);

        // A different binary is.
        fs::remove_file(bin.join("cargo")).unwrap();
        fs::write(bin.join("cargo"), b"a much bigger custom cargo build").unwrap();
        let cargo = bin.join("cargo").to_string_lossy().to_string();
        let runner = Arc::new(MockRunner::new().respond(
            &format!("{cargo} --version"),
            Output::ok(
                "cargo 1.90.0 (abc 2025-01-01) (someone/cargo 0.1.0, https://example.com/cargo/)\n",
            ),
        ));
        let env = testing::env(home.path(), runner);
        let cc = detect_custom_cargo(&env).unwrap();
        assert_eq!(cc.url.as_deref(), Some("https://example.com/cargo/"));
        assert!(cc.version.contains("someone/cargo"));
    }

    fn mock_backup_runner() -> MockRunner {
        let host = h();
        MockRunner::new()
            .with_program("rustup")
            .respond(
                "rustup toolchain list",
                Output::ok(format!(
                    "stable-{host} (active, default)\n1.80.0-{host}\nmy-fork\n"
                )),
            )
            .respond(
                "rustup default",
                Output::ok(format!("stable-{host} (default)\n")),
            )
            .respond(
                &format!("rustup component list --installed --toolchain stable-{host}"),
                Output::ok(format!(
                    "cargo-{host}\nclippy-{host}\nrust-src\nrust-std-{host}\nrustc-{host}\n"
                )),
            )
            .respond(
                &format!("rustup target list --installed --toolchain stable-{host}"),
                Output::ok(format!("{host}\naarch64-apple-ios\n")),
            )
            .respond(
                &format!("rustup component list --installed --toolchain 1.80.0-{host}"),
                Output::fail(1, "error: missing manifest in toolchain"),
            )
            .respond(
                &format!("rustup target list --installed --toolchain 1.80.0-{host}"),
                Output::fail(1, "error: missing manifest in toolchain"),
            )
    }

    #[test]
    fn backup_records_toolchains() {
        let host = h();
        let home = tempfile::tempdir().unwrap();
        let tc_dir = home.path().join(".rustup/toolchains");
        fs::create_dir_all(tc_dir.join(format!("stable-{host}"))).unwrap();
        fs::create_dir_all(tc_dir.join(format!("1.80.0-{host}"))).unwrap();
        std::os::unix::fs::symlink("/opt/rust-build/stage1", tc_dir.join("my-fork")).unwrap();
        let runner = Arc::new(mock_backup_runner());
        let env = testing::env(home.path(), runner);
        assert!(Rustup.detect(&env).present);

        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Rustup, &env, snap.path()).unwrap();
        assert_eq!(record.artifacts, vec![ARTIFACT]);
        assert!(
            record.summary.starts_with("3 toolchains (default: stable)"),
            "{}",
            record.summary
        );
        assert_eq!(record.warnings.len(), 1, "{:?}", record.warnings);

        let state: RustupState =
            serde_json::from_str(&fs::read_to_string(snap.path().join(ARTIFACT)).unwrap()).unwrap();
        assert_eq!(state.default, Some(format!("stable-{host}")));
        assert_eq!(state.toolchains.len(), 3);
        let stable = &state.toolchains[0];
        assert_eq!(stable.install.as_deref(), Some("stable"));
        assert_eq!(
            stable.components,
            Some(vec!["clippy".to_string(), "rust-src".to_string()])
        );
        assert_eq!(stable.targets, vec!["aarch64-apple-ios"]);
        let broken = &state.toolchains[1];
        assert_eq!(broken.install.as_deref(), Some("1.80.0"));
        assert_eq!(broken.components, None);
        let custom = &state.toolchains[2];
        assert_eq!(custom.install, None);
        assert_eq!(custom.path.as_deref(), Some("/opt/rust-build/stage1"));
    }

    fn state() -> RustupState {
        let host = h();
        RustupState {
            host: host.clone(),
            default: Some(format!("nightly-{host}")),
            toolchains: vec![
                Toolchain {
                    name: format!("stable-{host}"),
                    install: Some("stable".into()),
                    path: None,
                    components: Some(vec!["clippy".into(), "rust-src".into()]),
                    targets: vec!["aarch64-apple-ios".into(), "wasm32-unknown-unknown".into()],
                },
                Toolchain {
                    name: format!("nightly-{host}"),
                    install: Some("nightly".into()),
                    path: None,
                    components: Some(vec!["miri".into()]),
                    targets: vec![],
                },
                Toolchain {
                    name: format!("1.80.0-{host}"),
                    install: Some("1.80.0".into()),
                    path: None,
                    components: None,
                    targets: vec![],
                },
                Toolchain {
                    name: "my-fork".into(),
                    install: None,
                    path: Some("/opt/rust-build/stage1".into()),
                    components: None,
                    targets: vec![],
                },
            ],
            custom_cargo: None,
        }
    }

    fn write_state(dir: &std::path::Path, state: &RustupState) -> crate::manifest::ItemRecord {
        fs::write(dir.join(ARTIFACT), serde_json::to_string(state).unwrap()).unwrap();
        let mut record =
            crate::manifest::ItemRecord::new("devtools.rustup", Group::Devtools, "Rust");
        record.artifacts.push(ARTIFACT.into());
        record
    }

    #[test]
    fn restore_installs_only_missing_parts() {
        let host = h();
        let home = tempfile::tempdir().unwrap();
        let snap = tempfile::tempdir().unwrap();
        let record = write_state(snap.path(), &state());
        let runner = Arc::new(
            MockRunner::new()
                .with_program("rustup")
                .respond(
                    "rustup toolchain list",
                    Output::ok(format!("stable-{host} (active, default)\n")),
                )
                .respond(
                    "rustup default",
                    Output::ok(format!("stable-{host} (default)\n")),
                )
                .respond(
                    "rustup component list --installed --toolchain stable",
                    Output::ok(format!("cargo-{host}\nclippy-{host}\nrustc-{host}\n")),
                )
                .respond(
                    "rustup target list --installed --toolchain stable",
                    Output::ok(format!("{host}\naarch64-apple-ios\n")),
                ),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Rustup, &env, snap.path(), &record, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec![
                "rustup component add --toolchain stable rust-src".to_string(),
                "rustup target add --toolchain stable wasm32-unknown-unknown".to_string(),
                "rustup toolchain install nightly --no-self-update --profile minimal --component miri".to_string(),
                "rustup toolchain install 1.80.0 --no-self-update".to_string(),
                "rustup default nightly".to_string(),
            ]
        );
        assert_eq!(report.manual.len(), 1, "{:?}", report.manual);
        assert!(report.manual[0].contains("rustup toolchain link my-fork"));
        assert!(report.failed.is_empty());
    }

    #[test]
    fn restore_is_idempotent() {
        let host = h();
        let home = tempfile::tempdir().unwrap();
        let snap = tempfile::tempdir().unwrap();
        let mut st = state();
        st.toolchains.truncate(1);
        st.default = Some(format!("stable-{host}"));
        let record = write_state(snap.path(), &st);
        let runner = Arc::new(
            MockRunner::new()
                .with_program("rustup")
                .respond(
                    "rustup toolchain list",
                    Output::ok(format!("stable-{host} (active, default)\n")),
                )
                .respond(
                    "rustup default",
                    Output::ok(format!("stable-{host} (default)\n")),
                )
                .respond(
                    "rustup component list --installed --toolchain stable",
                    Output::ok(format!("clippy-{host}\nrust-src\n")),
                )
                .respond(
                    "rustup target list --installed --toolchain stable",
                    Output::ok(format!(
                        "{host}\naarch64-apple-ios\nwasm32-unknown-unknown\n"
                    )),
                ),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Rustup, &env, snap.path(), &record, false).unwrap();
        assert!(
            runner.interactive_calls().is_empty(),
            "{:?}",
            runner.interactive_calls()
        );
        assert!(report.planned.is_empty() && report.done.is_empty() && report.manual.is_empty());
        assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);
    }

    #[test]
    fn missing_rustup_is_installed_first_in_plan() {
        let home = tempfile::tempdir().unwrap();
        let snap = tempfile::tempdir().unwrap();
        let record = write_state(snap.path(), &state());
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner.clone());
        let report = testing::restore(&Rustup, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert!(
            runner.calls().is_empty(),
            "nothing to query: {:?}",
            runner.calls()
        );
        assert!(
            report.planned[0].contains("sh.rustup.rs"),
            "{:?}",
            report.planned
        );
        assert!(
            report
                .planned
                .iter()
                .any(|p| p.contains("rustup toolchain install stable"))
        );
        assert!(
            report
                .planned
                .iter()
                .any(|p| p.ends_with("rustup default nightly"))
        );
    }

    #[test]
    fn keg_only_rustup_is_used() {
        let home = tempfile::tempdir().unwrap();
        let runner =
            Arc::new(MockRunner::new().with_program("/opt/homebrew/opt/rustup/bin/rustup"));
        let env = testing::env(home.path(), runner);
        assert_eq!(
            find_rustup(&env).as_deref(),
            Some("/opt/homebrew/opt/rustup/bin/rustup")
        );
    }

    #[test]
    fn custom_cargo_needs_manual_step() {
        let home = tempfile::tempdir().unwrap();
        let snap = tempfile::tempdir().unwrap();
        let st = RustupState {
            host: h(),
            custom_cargo: Some(CustomCargo {
                version: "cargo 1.90.0 (abc) (someone/cargo 0.1.0, https://example.com/cargo/)"
                    .into(),
                url: Some("https://example.com/cargo/".into()),
            }),
            ..Default::default()
        };
        let record = write_state(snap.path(), &st);
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Rustup, &env, snap.path(), &record, false).unwrap();
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains("https://example.com/cargo/"));
        assert!(runner.interactive_calls().is_empty());
    }
}
