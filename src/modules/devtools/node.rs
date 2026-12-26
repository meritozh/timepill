//! `devtools.npm`, `devtools.pnpm`, `devtools.bun`: globally installed
//! JavaScript packages.
//!
//! Only package names (plus the spec for git / tarball installs) are stored.
//! Packages installed from local paths (`npm link`, `file:`) are skipped.
//! For npm the snapshot also records whether the packages lived in a
//! mise-managed Node.js, so the restore uses the same npm.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{DETECT_TIMEOUT, QUERY_TIMEOUT, first_line, is_false, preview, redacted};
use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

const ARTIFACT: &str = "packages.json";

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct PackageList {
    #[serde(default)]
    pub packages: Vec<NodePkg>,
    /// npm only: the global packages lived in a mise-managed Node.js
    /// (`npm prefix -g` below mise's installs directory).
    #[serde(default, skip_serializing_if = "is_false")]
    pub mise: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct NodePkg {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Install spec for packages not coming from the registry (git, tarball URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
}

impl NodePkg {
    fn new(name: &str, version: &str, spec: Option<String>) -> Self {
        NodePkg {
            name: name.to_string(),
            version: version.to_string(),
            spec,
        }
    }

    fn install_spec(&self) -> &str {
        self.spec.as_deref().unwrap_or(&self.name)
    }
}

/// A JavaScript package manager.
struct Manager {
    program: &'static str,
    /// Arguments of the global install command.
    add: &'static [&'static str],
    /// The manager itself and its helpers (not user packages).
    builtin: &'static [&'static str],
    /// How to get the manager when it is missing.
    install_hint: &'static str,
}

const NPM: Manager = Manager {
    program: "npm",
    add: &["install", "-g"],
    builtin: &["npm", "corepack"],
    install_hint: "install Node.js first (e.g. `mise use -g node@lts` or `brew install node`)",
};

const PNPM: Manager = Manager {
    program: "pnpm",
    add: &["add", "-g"],
    builtin: &["pnpm", "@pnpm/exe"],
    install_hint: "install pnpm first (e.g. `mise use -g pnpm` or `brew install pnpm`)",
};

const BUN: Manager = Manager {
    program: "bun",
    add: &["add", "-g"],
    builtin: &["bun"],
    install_hint: "install Bun first (e.g. `brew install oven-sh/bun/bun`)",
};

/// The package manager executable a restore runs.
#[derive(Debug, Clone)]
struct Program {
    /// Name looked up on PATH, or an absolute path.
    path: String,
    /// Directory put in front of PATH: the Node.js the program belongs to,
    /// so `#!/usr/bin/env node` (npm itself, install scripts) runs with it.
    prepend: Option<PathBuf>,
}

impl Program {
    fn plain(name: &str) -> Self {
        Program {
            path: name.to_string(),
            prepend: None,
        }
    }

    fn cmd(&self) -> Cmd {
        let cmd = Cmd::new(self.path.as_str());
        match &self.prepend {
            Some(dir) => cmd.path_prepend(dir),
            None => cmd,
        }
    }

    fn available(&self, env: &Env) -> bool {
        env.has(&self.path)
    }
}

impl Manager {
    fn command_line(&self, specs: &[&str]) -> String {
        let mut cmd = Cmd::new(self.program).args(self.add.iter().copied());
        cmd = cmd.args(specs.iter().copied());
        cmd.display()
    }
}

/// Specs that point at the local file system (linked / path installs).
fn is_local_spec(s: &str) -> bool {
    [
        "file:",
        "link:",
        "workspace:",
        "portal:",
        "/",
        "./",
        "../",
        "~/",
    ]
    .iter()
    .any(|p| s.starts_with(p))
}

/// Install spec for a package resolved from somewhere other than the registry.
fn remote_spec(resolved: &str) -> Option<String> {
    let r = resolved.trim();
    let git = ["git+", "git:", "git@", "github:", "gitlab:", "bitbucket:"]
        .iter()
        .any(|p| r.starts_with(p));
    if git {
        // Drop the pinned commit so the restore follows the default branch.
        return Some(r.split('#').next().unwrap_or(r).to_string());
    }
    // Registry tarballs look like `https://registry.example/pkg/-/pkg-1.0.0.tgz`.
    if (r.starts_with("https://") || r.starts_with("http://")) && !r.contains("/-/") {
        return Some(r.to_string());
    }
    None
}

/// Whether a dependency spec in a `package.json` is a registry version / tag.
fn is_registry_spec(spec: &str) -> bool {
    let s = spec.trim();
    s.is_empty()
        || s.starts_with("npm:")
        || s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || "^~<>=*".contains(c))
        || !s.contains([':', '/', '#'])
}

/// Parse `npm ls -g --depth=0 --json`:
/// `{ "name": "lib", "dependencies": { "<pkg>": { "version", "resolved"?, "overridden" } } }`.
pub(super) fn parse_npm_ls(text: &str) -> Option<Vec<NodePkg>> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    let obj = listing_object(&v)?;
    let mut out = Vec::new();
    let Some(deps) = obj.get("dependencies").and_then(Value::as_object) else {
        return Some(out);
    };
    for (name, info) in deps {
        if NPM.builtin.contains(&name.as_str()) {
            continue;
        }
        let flag = |k: &str| info.get(k).and_then(Value::as_bool).unwrap_or(false);
        if flag("missing") || flag("link") {
            continue;
        }
        let version = info.get("version").and_then(Value::as_str).unwrap_or("");
        let resolved = info.get("resolved").and_then(Value::as_str).unwrap_or("");
        if is_local_spec(resolved) || is_local_spec(version) {
            continue;
        }
        out.push(NodePkg::new(name, version, remote_spec(resolved)));
    }
    Some(out)
}

/// Parse `pnpm ls -g --json`: an array of projects
/// `[{ "path": ".../global/5", "dependencies": { "<pkg>": { "version", "from", "resolved" } } }]`.
/// Returns the packages and the global directories.
pub(super) fn parse_pnpm_ls(text: &str) -> Option<(Vec<NodePkg>, Vec<PathBuf>)> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    let projects = pnpm_projects(&v)?;
    let mut pkgs = Vec::new();
    let mut dirs = Vec::new();
    for p in projects {
        if let Some(path) = p.get("path").and_then(Value::as_str) {
            dirs.push(PathBuf::from(path));
        }
        for key in ["dependencies", "optionalDependencies"] {
            let Some(deps) = p.get(key).and_then(Value::as_object) else {
                continue;
            };
            for (name, info) in deps {
                if PNPM.builtin.contains(&name.as_str()) {
                    continue;
                }
                let version = info.get("version").and_then(Value::as_str).unwrap_or("");
                let resolved = info.get("resolved").and_then(Value::as_str).unwrap_or("");
                if is_local_spec(version) || is_local_spec(resolved) {
                    continue;
                }
                pkgs.push(NodePkg::new(name, version, remote_spec(resolved)));
            }
        }
    }
    Some((pkgs, dirs))
}

/// The projects of `pnpm ls -g --json` (an array, or a single object).
fn pnpm_projects(v: &Value) -> Option<Vec<&Value>> {
    match v {
        Value::Array(a) => Some(a.iter().collect()),
        Value::Object(_) => listing_object(v).map(|_| vec![v]),
        _ => None,
    }
}

/// The object of a `ls -g --json` listing. A failed listing prints only an
/// error object (`{"error": {"code": …}}`), which must not read as "no
/// packages"; problems like invalid peers come with the dependencies.
fn listing_object(v: &Value) -> Option<&serde_json::Map<String, Value>> {
    let obj = v.as_object()?;
    // `ENOENT` for the global prefix (e.g. a custom `prefix=` from a freshly
    // restored ~/.npmrc that doesn't exist yet) just means "no packages":
    // `npm install -g` creates it. Other errors are real listing failures.
    let enoent = obj
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        == Some("ENOENT");
    (!obj.contains_key("error") || obj.contains_key("dependencies") || enoent).then_some(obj)
}

/// Every dependency of a global `package.json` with its spec.
fn package_json_specs(text: &str) -> Option<Vec<(String, String)>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let mut out = Vec::new();
    if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        for (name, spec) in deps {
            out.push((name.clone(), spec.as_str().unwrap_or("").to_string()));
        }
    }
    Some(out)
}

/// Dependencies of a global `package.json` (pnpm isolated installs, bun),
/// skipping the manager itself and local paths.
fn package_json_deps(text: &str, builtin: &[&str]) -> Option<Vec<(String, String)>> {
    let mut deps = package_json_specs(text)?;
    deps.retain(|(name, spec)| !builtin.contains(&name.as_str()) && !is_local_spec(spec));
    Some(deps)
}

/// Package directories of a pnpm ≥ 11 global directory (hash aliases, which
/// are symlinks, are skipped), with their `package.json` text.
fn pnpm_isolated_dirs(dir: &Path) -> Vec<(PathBuf, String)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    entries
        .into_iter()
        .filter(|e| {
            e.file_type()
                .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
        })
        .filter_map(|e| {
            let text = fs::read_to_string(e.path().join("package.json")).ok()?;
            Some((e.path(), text))
        })
        .collect()
}

/// pnpm ≥ 11 installs every global package into its own directory
/// (`<global>/v11/<id>/package.json`). Only directories whose package is
/// actually present in `node_modules` count; hash aliases (symlinks) are skipped.
pub(super) fn scan_pnpm_isolated(dir: &Path) -> Vec<NodePkg> {
    let mut out = Vec::new();
    for (path, text) in pnpm_isolated_dirs(dir) {
        for (name, spec) in package_json_deps(&text, PNPM.builtin).unwrap_or_default() {
            let module = path.join("node_modules").join(&name);
            if !module.exists() {
                continue;
            }
            let version = fs::read_to_string(module.join("package.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|v| v.get("version").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default();
            let spec = (!is_registry_spec(&spec)).then(|| remote_spec(&spec).unwrap_or(spec));
            out.push(NodePkg::new(&name, &version, spec));
        }
    }
    out
}

/// Parse `~/.bun/install/global/package.json`.
pub(super) fn parse_bun_global(text: &str) -> Option<Vec<NodePkg>> {
    let deps = package_json_deps(text, BUN.builtin)?;
    Some(
        deps.into_iter()
            .map(|(name, spec)| {
                if is_registry_spec(&spec) {
                    NodePkg::new(&name, spec.trim_start_matches(['^', '~']), None)
                } else {
                    NodePkg::new(&name, "", Some(spec))
                }
            })
            .collect(),
    )
}

fn dedup(pkgs: Vec<NodePkg>) -> Vec<NodePkg> {
    let mut map: BTreeMap<String, NodePkg> = BTreeMap::new();
    for p in pkgs {
        map.entry(p.name.clone()).or_insert(p);
    }
    map.into_values().collect()
}

// ---------------------------------------------------------------------------
// Restore-time "already installed" checks
// ---------------------------------------------------------------------------
//
// Unlike the backup parsers these count every package a listing reports,
// including linked, local and builtin ones: `npm install -g <name>` over an
// `npm link`ed package would replace the developer's link with the registry
// build.

/// Names of the top-level dependencies under `keys`.
fn dependency_names(v: &Value, keys: &[&str]) -> BTreeSet<String> {
    keys.iter()
        .filter_map(|k| v.get(*k).and_then(Value::as_object))
        .flat_map(|deps| deps.keys().cloned())
        .collect()
}

/// Every package `npm ls -g --depth=0 --json` reports.
fn npm_installed_names(text: &str) -> Option<BTreeSet<String>> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    listing_object(&v)?;
    Some(dependency_names(&v, &["dependencies"]))
}

/// Every package `pnpm ls -g --json` reports, plus the packages present in
/// pnpm ≥ 11 isolated global directories.
fn pnpm_installed_names(text: &str) -> Option<BTreeSet<String>> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    let mut names = BTreeSet::new();
    for p in pnpm_projects(&v)? {
        names.extend(dependency_names(
            p,
            &["dependencies", "optionalDependencies"],
        ));
        let Some(dir) = p.get("path").and_then(Value::as_str) else {
            continue;
        };
        for (path, text) in pnpm_isolated_dirs(Path::new(dir)) {
            for (name, _) in package_json_specs(&text).unwrap_or_default() {
                if path.join("node_modules").join(&name).exists() {
                    names.insert(name);
                }
            }
        }
    }
    Some(names)
}

// ---------------------------------------------------------------------------
// Listings
// ---------------------------------------------------------------------------

/// Output of `npm ls -g --depth=0 --json` (`None`: npm could not be run).
/// `npm ls` exits non-zero on problems (e.g. invalid peers) but still prints JSON.
fn npm_ls(env: &Env, npm: &Program, timeout: Duration) -> Option<String> {
    env.query(
        npm.cmd()
            .args(["ls", "-g", "--depth=0", "--json"])
            .timeout(Some(timeout)),
    )
    .ok()
    .map(|o| o.stdout)
}

fn npm_globals(env: &Env, timeout: Duration) -> Option<Vec<NodePkg>> {
    if !env.has("npm") {
        return None;
    }
    parse_npm_ls(&npm_ls(env, &Program::plain(NPM.program), timeout)?)
}

/// Output of `pnpm ls -g --depth=0 --json` (`None`: pnpm could not be run).
fn pnpm_ls(env: &Env, timeout: Duration) -> Option<String> {
    env.query(
        Cmd::new(PNPM.program)
            .args(["ls", "-g", "--depth=0", "--json"])
            .timeout(Some(timeout)),
    )
    .ok()
    .map(|o| o.stdout)
}

fn pnpm_globals(env: &Env, timeout: Duration) -> Option<Vec<NodePkg>> {
    if !env.has("pnpm") {
        return None;
    }
    let (mut pkgs, dirs) = parse_pnpm_ls(&pnpm_ls(env, timeout)?)?;
    for d in dirs {
        pkgs.extend(scan_pnpm_isolated(&d));
    }
    Some(dedup(pkgs))
}

fn bun_global_file(env: &Env) -> PathBuf {
    env.expand("~/.bun/install/global/package.json")
}

fn bun_globals(env: &Env) -> Option<Vec<NodePkg>> {
    let text = fs::read_to_string(bun_global_file(env)).ok()?;
    parse_bun_global(&text)
}

/// Every package in bun's global `package.json`. A missing file means no
/// global packages yet (fresh Mac); `None` only when it can't be read.
fn bun_installed(env: &Env) -> Option<BTreeSet<String>> {
    match fs::read_to_string(bun_global_file(env)) {
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).ok()?;
            Some(dependency_names(&v, &["dependencies"]))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(BTreeSet::new()),
        Err(_) => None,
    }
}

/// Whether npm's global prefix (`npm prefix -g`) is a mise-managed Node.js.
fn is_mise_prefix(prefix: &str, env: &Env) -> bool {
    let prefix = Path::new(prefix.trim());
    let mut roots = vec![env.expand("~/.local/share/mise/installs")];
    if let Some(dir) = std::env::var_os("MISE_DATA_DIR").filter(|d| !d.is_empty()) {
        roots.push(PathBuf::from(dir).join("installs"));
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        roots.push(PathBuf::from(dir).join("mise/installs"));
    }
    prefix.is_absolute() && roots.iter().any(|r| prefix.starts_with(r))
}

/// The npm global packages are installed in a mise-managed Node.js.
fn npm_uses_mise(env: &Env) -> bool {
    env.query_stdout(
        Cmd::new(NPM.program)
            .args(["prefix", "-g"])
            .timeout(Some(QUERY_TIMEOUT)),
    )
    .is_some_and(|prefix| is_mise_prefix(&prefix, env))
}

/// Absolute path of mise's npm (`mise which npm` from the home directory;
/// read-only, mise installs nothing for it).
fn mise_npm(env: &Env) -> Option<String> {
    if !env.has("mise") {
        return None;
    }
    let out = env.query_stdout(
        Cmd::new("mise")
            .args(["which", "npm"])
            .cwd(&env.home)
            .timeout(Some(QUERY_TIMEOUT)),
    )?;
    let path = out.lines().map(str::trim).find(|l| !l.is_empty())?;
    (Path::new(path).is_absolute() && env.has(path)).then(|| path.to_string())
}

/// The npm to restore with, resolved when it is needed (mise may have
/// installed Node.js earlier in the same restore). When the backup's global
/// packages lived in a mise-managed Node.js, use mise's npm even if another
/// one (e.g. Homebrew's `node`) comes first on PATH, so the packages land
/// where the user's mise-activated shell (and the next backup) looks for them.
fn npm_program(cx: &mut RestoreCx, mise: bool) -> Program {
    let plain = Program::plain(NPM.program);
    if !mise {
        return plain;
    }
    if let Some(path) = mise_npm(cx.env) {
        let prepend = Path::new(&path).parent().map(Path::to_path_buf);
        return Program { path, prepend };
    }
    if cx.can_mutate() {
        cx.warn("npm global packages were backed up from a mise-managed Node.js, but mise's npm was not found (`mise which npm` failed); falling back to npm on PATH");
    } else {
        cx.note("npm global packages were backed up from a mise-managed Node.js; restore will use mise's npm (requires Node.js installed via mise)");
    }
    plain
}

fn names(pkgs: &[NodePkg]) -> Vec<&str> {
    pkgs.iter().map(|p| p.name.as_str()).collect()
}

fn detection(pkgs: Option<Vec<NodePkg>>, mgr: &Manager, available: bool) -> Detection {
    match pkgs {
        Some(p) if !p.is_empty() => {
            let n = p.len();
            Detection::found(format!(
                "{n} global {} ({})",
                if n == 1 { "package" } else { "packages" },
                preview(&names(&p), 3)
            ))
        }
        _ if available => {
            Detection::missing_because(format!("{} installed, no global packages", mgr.program))
        }
        _ => Detection::missing(),
    }
}

fn write_packages(cx: &mut BackupCx, pkgs: Vec<NodePkg>, mise: bool) -> Result<Option<String>> {
    if pkgs.is_empty() {
        return Ok(None);
    }
    let n = pkgs.len();
    let summary = format!(
        "{n} global {} ({})",
        if n == 1 { "package" } else { "packages" },
        preview(&names(&pkgs), 4)
    );
    cx.write_json(
        ARTIFACT,
        &PackageList {
            packages: pkgs,
            mise,
        },
    )?;
    Ok(Some(summary))
}

/// The installed packages could not be listed: installing anyway would
/// reinstall (and upgrade) every recorded package, so leave it to the user.
fn listing_failed(cx: &mut RestoreCx, mgr: &Manager, listing: &str, wanted: &[NodePkg]) {
    let mut specs = Vec::new();
    for p in wanted {
        if redacted(p.install_spec()) {
            cx.manual(format!(
                "{} source URL contained redacted credentials; install manually",
                p.name
            ));
        } else {
            specs.push(p.install_spec());
        }
    }
    if !specs.is_empty() {
        cx.manual(format!(
            "Failed to list installed global packages ({listing} failed); skipped install. Check and run: {}",
            mgr.command_line(&specs)
        ));
    }
}

/// Install the recorded packages missing from `installed` with `program`.
/// Returns the specs whose installation failed.
fn install_missing(
    cx: &mut RestoreCx,
    mgr: &Manager,
    program: &Program,
    wanted: &[NodePkg],
    installed: &BTreeSet<String>,
    available: bool,
) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    for p in wanted {
        if installed.contains(&p.name) {
            cx.skipped(format!("{} already installed", p.name));
        } else if redacted(p.install_spec()) {
            cx.manual(format!(
                "{} source URL contained redacted credentials; install manually",
                p.name
            ));
        } else {
            missing.push(p);
        }
    }
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    if !available {
        if cx.can_mutate() {
            let specs: Vec<&str> = missing.iter().map(|p| p.install_spec()).collect();
            cx.manual(format!(
                "{} not found: {}, then run: {}",
                mgr.program,
                mgr.install_hint,
                mgr.command_line(&specs)
            ));
            return Ok(Vec::new());
        }
        cx.note(format!(
            "{} is not installed yet; the following installs require it first",
            mgr.program
        ));
    }
    let mut failed = Vec::new();
    for p in missing {
        let cmd = program
            .cmd()
            .args(mgr.add.iter().copied())
            .arg(p.install_spec())
            .timeout(None);
        if !cx.exec(cmd)? {
            failed.push(p.install_spec().to_string());
        }
    }
    Ok(failed)
}

/// The meaningful line of a pnpm error (`× The configured global bin … is not in PATH`).
fn pnpm_error(text: &str) -> String {
    text.lines()
        .map(|l| l.trim().trim_start_matches('×').trim())
        .find(|l| l.contains("not in PATH"))
        .map(str::to_string)
        .unwrap_or_else(|| first_line(text))
}

fn read_list(cx: &RestoreCx) -> Result<PackageList> {
    Ok(cx.read_json::<PackageList>(ARTIFACT)?.unwrap_or_default())
}

fn read_packages(cx: &RestoreCx) -> Result<Vec<NodePkg>> {
    Ok(read_list(cx)?.packages)
}

// ---------------------------------------------------------------------------
// npm
// ---------------------------------------------------------------------------

pub struct Npm;

impl Item for Npm {
    fn id(&self) -> &str {
        "devtools.npm"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "npm Global Packages"
    }

    fn description(&self) -> &str {
        "Packages installed with `npm install -g` and ~/.npmrc (including auth tokens)"
    }

    fn detect(&self, env: &Env) -> Detection {
        let d = detection(npm_globals(env, DETECT_TIMEOUT), &NPM, env.has("npm"));
        if !d.present && env.expand("~/.npmrc").is_file() {
            return Detection::found("~/.npmrc");
        }
        d
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        cx.backup_file("~/.npmrc")?;
        let pkgs = match npm_globals(cx.env, QUERY_TIMEOUT) {
            Some(p) => p,
            None if cx.env.has("npm") => {
                cx.warn("`npm ls -g` failed; global packages not recorded");
                Vec::new()
            }
            None => Vec::new(),
        };
        let mise = !pkgs.is_empty() && npm_uses_mise(cx.env);
        let mut parts: Vec<String> = write_packages(cx, pkgs, mise)?.into_iter().collect();
        if !cx.record.files.is_empty() {
            parts.push(".npmrc".to_string());
        }
        if !parts.is_empty() {
            cx.summary(parts.join(", "));
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        cx.restore_files()?;
        let list = read_list(cx)?;
        if list.packages.is_empty() {
            return Ok(());
        }
        let npm = npm_program(cx, list.mise);
        let available = npm.available(cx.env);
        let installed = if available {
            match npm_ls(cx.env, &npm, QUERY_TIMEOUT).and_then(|s| npm_installed_names(&s)) {
                Some(names) => names,
                None => {
                    listing_failed(cx, &NPM, "npm ls -g", &list.packages);
                    return Ok(());
                }
            }
        } else {
            BTreeSet::new()
        };
        install_missing(cx, &NPM, &npm, &list.packages, &installed, available)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// pnpm
// ---------------------------------------------------------------------------

pub struct Pnpm;

impl Item for Pnpm {
    fn id(&self) -> &str {
        "devtools.pnpm"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "pnpm Global Packages"
    }

    fn description(&self) -> &str {
        "Packages installed with `pnpm add -g`"
    }

    fn detect(&self, env: &Env) -> Detection {
        detection(pnpm_globals(env, DETECT_TIMEOUT), &PNPM, env.has("pnpm"))
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        let pkgs = match pnpm_globals(cx.env, QUERY_TIMEOUT) {
            Some(p) => p,
            None if cx.env.has("pnpm") => {
                cx.warn("`pnpm ls -g` failed; global packages not recorded");
                Vec::new()
            }
            None => Vec::new(),
        };
        if let Some(summary) = write_packages(cx, pkgs, false)? {
            cx.summary(summary);
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        let wanted = read_packages(cx)?;
        if wanted.is_empty() {
            return Ok(());
        }
        let available = cx.env.has("pnpm");
        let installed = if available {
            match pnpm_ls(cx.env, QUERY_TIMEOUT).and_then(|s| pnpm_installed_names(&s)) {
                Some(names) => names,
                None => {
                    listing_failed(cx, &PNPM, "pnpm ls -g", &wanted);
                    return Ok(());
                }
            }
        } else {
            BTreeSet::new()
        };
        let pending: Vec<NodePkg> = wanted
            .iter()
            .filter(|p| !installed.contains(&p.name))
            .cloned()
            .collect();
        // pnpm refuses global installs while its global bin directory is not on
        // the PATH (`pnpm setup` fixes that); check before trying each package.
        if available && !pending.is_empty() {
            let out = cx.query(
                Cmd::new("pnpm")
                    .args(["bin", "-g"])
                    .timeout(Some(QUERY_TIMEOUT)),
            );
            if let Ok(o) = out
                && !o.success()
            {
                let text = format!("{}{}", o.stdout, o.stderr);
                if text.contains("not in PATH")
                    || text.contains("PNPM_HOME")
                    || text.contains("pnpm setup")
                {
                    for p in wanted.iter().filter(|p| installed.contains(&p.name)) {
                        cx.skipped(format!("{} already installed", p.name));
                    }
                    let specs: Vec<&str> = pending.iter().map(|p| p.install_spec()).collect();
                    cx.manual(format!(
                        "pnpm global bin directory is not in PATH ({}): run `pnpm setup`, open a new terminal, then run: {}",
                        pnpm_error(&text),
                        PNPM.command_line(&specs)
                    ));
                    return Ok(());
                }
            }
        }
        let failed = install_missing(
            cx,
            &PNPM,
            &Program::plain(PNPM.program),
            &wanted,
            &installed,
            available,
        )?;
        if !failed.is_empty() {
            let specs: Vec<&str> = failed.iter().map(String::as_str).collect();
            cx.manual(format!(
                "pnpm global install failed: if it reported a PNPM_HOME or global bin directory error, run `pnpm setup`, open a new terminal, then run: {}",
                PNPM.command_line(&specs)
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// bun
// ---------------------------------------------------------------------------

pub struct Bun;

impl Item for Bun {
    fn id(&self) -> &str {
        "devtools.bun"
    }

    fn group(&self) -> Group {
        Group::Devtools
    }

    fn name(&self) -> &str {
        "Bun Global Packages"
    }

    fn description(&self) -> &str {
        "Packages installed with `bun add -g`"
    }

    fn detect(&self, env: &Env) -> Detection {
        detection(bun_globals(env), &BUN, env.has("bun"))
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        let pkgs = bun_globals(cx.env).unwrap_or_default();
        if let Some(summary) = write_packages(cx, pkgs, false)? {
            cx.summary(summary);
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        let wanted = read_packages(cx)?;
        if wanted.is_empty() {
            return Ok(());
        }
        let available = cx.env.has("bun");
        let installed = match bun_installed(cx.env) {
            Some(names) => names,
            None if available => {
                listing_failed(cx, &BUN, "reading ~/.bun/install/global/package.json", &wanted);
                return Ok(());
            }
            None => BTreeSet::new(),
        };
        install_missing(
            cx,
            &BUN,
            &Program::plain(BUN.program),
            &wanted,
            &installed,
            available,
        )?;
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

    // A not-yet-created custom prefix is an empty listing, not a failure.
    #[test]
    fn npm_enoent_prefix_is_an_empty_listing() {
        let out = r#"{"error":{"code":"ENOENT","summary":"ENOENT: no such file or directory, lstat '/Users/x/.npm-global'"}}"#;
        assert_eq!(npm_installed_names(out), Some(BTreeSet::new()));
        assert_eq!(parse_npm_ls(out).map(|p| p.len()), Some(0));
        let eacces = r#"{"error":{"code":"EACCES","summary":"permission denied"}}"#;
        assert_eq!(npm_installed_names(eacces), None);
    }


    // Format observed with npm 11 (`npm ls -g --depth=0 --json`), fake packages.
    const NPM_FIXTURE: &str = r#"{
  "name": "lib",
  "dependencies": {
    "npm": {"version": "11.21.3", "overridden": false},
    "corepack": {"version": "0.30.0", "overridden": false},
    "fake-cli": {"version": "1.2.3", "overridden": false},
    "@scope/fake-tool": {"version": "0.4.0", "resolved": "https://registry.npmjs.org/@scope/fake-tool/-/fake-tool-0.4.0.tgz", "overridden": false},
    "linked-pkg": {"version": "0.1.0", "resolved": "file:../../../../Develop/linked-pkg", "overridden": false},
    "git-pkg": {"version": "2.0.0", "resolved": "git+ssh://git@github.com/example/git-pkg.git#0123abcd", "overridden": false}
  }
}"#;

    // Format observed with pnpm 12 (`pnpm ls -g --json`).
    fn pnpm_fixture(dir: &Path) -> String {
        format!(
            r#"[
  {{
    "path": "{}",
    "private": true,
    "dependencies": {{
      "classic-pkg": {{"from": "classic-pkg", "version": "3.1.0", "resolved": "https://registry.npmjs.org/classic-pkg/-/classic-pkg-3.1.0.tgz", "path": "/x"}},
      "linked": {{"from": "linked", "version": "link:../../Develop/linked", "path": "/y"}}
    }}
  }}
]"#,
            dir.display()
        )
    }

    #[test]
    fn parses_npm_ls() {
        let pkgs = parse_npm_ls(NPM_FIXTURE).unwrap();
        assert_eq!(
            names(&pkgs),
            vec!["@scope/fake-tool", "fake-cli", "git-pkg"]
        );
        assert_eq!(pkgs[0].spec, None);
        assert_eq!(
            pkgs[2].spec.as_deref(),
            Some("git+ssh://git@github.com/example/git-pkg.git")
        );
        assert_eq!(parse_npm_ls(r#"{"name": "lib"}"#).unwrap(), vec![]);
        assert!(parse_npm_ls("").is_none());
        // A failed listing is not an empty one; problems with a tree are fine.
        let error = r#"{"error": {"code": "EACCES", "summary": "permission denied"}}"#;
        assert!(parse_npm_ls(error).is_none());
        assert!(npm_installed_names(error).is_none());
        assert!(pnpm_installed_names(error).is_none());
        let problems = r#"{"problems": ["invalid: x"], "error": {"code": "ELSPROBLEMS"}, "dependencies": {"x": {}}}"#;
        assert_eq!(npm_installed_names(problems).unwrap().len(), 1);
    }

    fn isolated_global_dir() -> tempfile::TempDir {
        // pnpm ≥ 11 layout: <global>/v11/<id>/{package.json,node_modules/<pkg>}.
        let global = tempfile::tempdir().unwrap();
        let g = global.path();
        let add = |id: &str, deps: &str, installed: &[(&str, &str)]| {
            let d = g.join(id);
            fs::create_dir_all(&d).unwrap();
            fs::write(
                d.join("package.json"),
                format!(r#"{{"dependencies": {{{deps}}}}}"#),
            )
            .unwrap();
            for (name, version) in installed {
                let m = d.join("node_modules").join(name);
                fs::create_dir_all(&m).unwrap();
                fs::write(
                    m.join("package.json"),
                    format!(r#"{{"name": "{name}", "version": "{version}"}}"#),
                )
                .unwrap();
            }
        };
        add(
            "17ab1-aaa",
            r#""@pnpm/exe": "^11.0.0""#,
            &[("@pnpm/exe", "11.0.0")],
        );
        add("17b1b-bbb", r#""@pnpm/exe": "file:/tmp/pnpm-exe""#, &[]);
        add(
            "18cc2-ccc",
            r#""fake-server": "^5.1.3""#,
            &[("fake-server", "5.1.3")],
        );
        add("18cc3-ddd", r#""stale-pkg": "^1.0.0""#, &[]);
        add(
            "18cc4-eee",
            r#""gh-pkg": "github:example/gh-pkg""#,
            &[("gh-pkg", "0.0.1")],
        );
        std::os::unix::fs::symlink(g.join("18cc2-ccc"), g.join("0123456789abcdef")).unwrap();
        fs::write(g.join("pnpm-workspace.yaml"), "allowBuilds:\n").unwrap();
        global
    }

    #[test]
    fn parses_pnpm_ls_and_isolated_dirs() {
        let global = isolated_global_dir();
        let (pkgs, dirs) = parse_pnpm_ls(&pnpm_fixture(global.path())).unwrap();
        assert_eq!(names(&pkgs), vec!["classic-pkg"]);
        assert_eq!(dirs, vec![global.path().to_path_buf()]);
        let scanned = scan_pnpm_isolated(global.path());
        assert_eq!(names(&scanned), vec!["fake-server", "gh-pkg"]);
        assert_eq!(scanned[0].version, "5.1.3");
        assert_eq!(scanned[0].spec, None);
        assert_eq!(scanned[1].spec.as_deref(), Some("github:example/gh-pkg"));
        // Empty global dir as observed with pnpm 12.
        let (pkgs, _) =
            parse_pnpm_ls(r#"[{"path": "/Users/someone/Library/pnpm/global/v11", "private": true, "dependencies": {}}]"#)
                .unwrap();
        assert!(pkgs.is_empty());
    }

    #[test]
    fn parses_bun_global_package_json() {
        let text = r#"{"dependencies": {"fake-cli": "^1.6.0", "tagged": "latest", "gh": "github:example/gh", "local": "file:../local", "bun": "1.0.0"}}"#;
        let pkgs = parse_bun_global(text).unwrap();
        assert_eq!(names(&pkgs), vec!["fake-cli", "gh", "tagged"]);
        assert_eq!(pkgs[0].version, "1.6.0");
        assert_eq!(pkgs[1].spec.as_deref(), Some("github:example/gh"));
        assert_eq!(pkgs[2].spec, None);
    }

    fn snapshot(
        pkgs: &[NodePkg],
        files: &[(&str, &str)],
    ) -> (tempfile::TempDir, crate::manifest::ItemRecord) {
        let snap = tempfile::tempdir().unwrap();
        let list = PackageList {
            packages: pkgs.to_vec(),
            mise: false,
        };
        fs::write(
            snap.path().join(ARTIFACT),
            serde_json::to_string(&list).unwrap(),
        )
        .unwrap();
        let mut record = crate::manifest::ItemRecord::new("devtools.npm", Group::Devtools, "npm");
        record.artifacts.push(ARTIFACT.into());
        for (rel, content) in files {
            let stored = format!("home/{rel}");
            fs::create_dir_all(snap.path().join(&stored).parent().unwrap()).unwrap();
            fs::write(snap.path().join(&stored), content).unwrap();
            record.files.push(crate::manifest::FileEntry {
                rel: rel.to_string(),
                stored,
                size: content.len() as u64,
                mode: 0o600,
                redactions: vec![],
                was_symlink: false,
            });
        }
        (snap, record)
    }

    #[test]
    fn npm_backup_records_packages_and_npmrc() {
        let home = tempfile::tempdir().unwrap();
        fs::write(
            home.path().join(".npmrc"),
            concat!("registry=https://registry.example.com/\n//registry.example.com/:_authToken=np", "m_abcdefghijklmnopqrstuvwxyz0123456789\n"),
        )
        .unwrap();
        let runner = Arc::new(MockRunner::new().with_program("npm").respond(
            "npm ls -g --depth=0 --json",
            Output {
                code: 1,
                stdout: NPM_FIXTURE.into(),
                stderr: String::new(),
            },
        ));
        let env = testing::env(home.path(), runner);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Npm, &env, snap.path()).unwrap();
        assert_eq!(
            record.summary,
            "3 global packages (@scope/fake-tool, fake-cli, git-pkg), .npmrc"
        );
        let stored = fs::read_to_string(snap.path().join("home/.npmrc")).unwrap();
        assert!(!stored.contains("npm_abcdef"));
        assert_eq!(record.redaction_count(), 1);
    }

    #[test]
    fn npm_restore_installs_only_missing() {
        let pkgs = parse_npm_ls(NPM_FIXTURE).unwrap();
        let (snap, record) = snapshot(
            &pkgs,
            &[(".npmrc", "registry=https://registry.example.com/\n")],
        );
        let home = tempfile::tempdir().unwrap();
        let installed = r#"{"name": "lib", "dependencies": {"npm": {"version": "11.0.0"}, "fake-cli": {"version": "1.0.0"}}}"#;
        let runner = Arc::new(
            MockRunner::new()
                .with_program("npm")
                .respond("npm ls -g --depth=0 --json", Output::ok(installed)),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec![
                "npm install -g @scope/fake-tool",
                "npm install -g git+ssh://git@github.com/example/git-pkg.git",
            ]
        );
        assert_eq!(
            report
                .skipped
                .iter()
                .filter(|s| s.ends_with("already installed"))
                .count(),
            1
        );
        assert!(home.path().join(".npmrc").exists());
    }

    #[test]
    fn npm_missing_is_manual_live_and_planned_in_sandbox() {
        let pkgs = parse_npm_ls(NPM_FIXTURE).unwrap();
        let (snap, record) = snapshot(&pkgs, &[]);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(report.manual.len(), 1);
        assert!(
            report.manual[0].contains("npm install -g @scope/fake-tool fake-cli"),
            "{}",
            report.manual[0]
        );
        assert!(runner.interactive_calls().is_empty());

        let env = testing::env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(report.planned.len(), 3);
        assert!(runner.interactive_calls().is_empty());
    }

    #[test]
    fn pnpm_without_global_bin_dir_is_manual() {
        let pkgs = vec![NodePkg::new("fake-server", "5.1.3", None)];
        let (snap, record) = snapshot(&pkgs, &[]);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("pnpm")
                .respond(
                    "pnpm ls -g",
                    Output::ok(r#"[{"path": "/nonexistent/global/v11", "private": true, "dependencies": {}}]"#),
                )
                .respond(
                    "pnpm bin -g",
                    Output::fail(
                        1,
                        "Error: ERR_PNPM_GLOBAL_BIN_DIR_NOT_IN_PATH\n\n  × The configured global bin directory \"/Users/someone/Library/pnpm/bin\" is not in PATH\n  help: Run \"pnpm setup\" to update your shell configuration.\n",
                    ),
                ),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Pnpm, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains("pnpm setup"));
        assert!(report.manual[0].contains("(The configured global bin directory \"/Users/someone/Library/pnpm/bin\" is not in PATH)"), "{}", report.manual[0]);
        assert!(
            report.manual[0].ends_with("pnpm add -g fake-server"),
            "{}",
            report.manual[0]
        );
    }

    #[test]
    fn pnpm_restore_installs_missing() {
        let global = isolated_global_dir();
        let pkgs = vec![
            NodePkg::new("fake-server", "5.1.3", None),
            NodePkg::new("new-pkg", "1.0.0", None),
        ];
        let (snap, record) = snapshot(&pkgs, &[]);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("pnpm")
                .respond("pnpm ls -g", Output::ok(pnpm_fixture(global.path())))
                .respond(
                    "pnpm bin -g",
                    Output::ok("/Users/someone/Library/pnpm/bin\n"),
                ),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Pnpm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(runner.interactive_calls(), vec!["pnpm add -g new-pkg"]);
        assert!(report.manual.is_empty());
    }

    #[test]
    fn bun_backup_and_sandbox_restore() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".bun/install/global/package.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(
            &file,
            r#"{"dependencies": {"fake-cli": "^1.6.0", "gh": "github:example/gh"}}"#,
        )
        .unwrap();
        let runner = Arc::new(MockRunner::new().with_program("bun"));
        let env = testing::env(home.path(), runner.clone());
        assert!(Bun.detect(&env).present);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Bun, &env, snap.path()).unwrap();
        assert_eq!(record.summary, "2 global packages (fake-cli, gh)");

        // Restore into an empty sandbox home: planned, nothing executed.
        let target = tempfile::tempdir().unwrap();
        let env = testing::env(target.path(), runner.clone());
        let report = testing::restore(&Bun, &env, snap.path(), &record, false).unwrap();
        assert_eq!(
            report.planned,
            vec![
                "Run bun add -g fake-cli",
                "Run bun add -g github:example/gh"
            ]
        );
        assert!(runner.interactive_calls().is_empty());

        // Live restore on the same home: everything is installed already.
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Bun, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.skipped.len(), 2);
    }

    /// npm of a mise-managed Node.js (fake path).
    const MISE_NPM: &str = "/fake/mise/installs/node/26.15.0/bin/npm";

    fn read_list_file(dir: &Path) -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(dir.join(ARTIFACT)).unwrap()).unwrap()
    }

    #[test]
    fn npm_backup_records_whether_node_is_mise_managed() {
        let home = tempfile::tempdir().unwrap();
        let prefix = home.path().join(".local/share/mise/installs/node/26.15.0");
        let runner = |prefix: String| {
            Arc::new(
                MockRunner::new()
                    .with_program("npm")
                    .respond("npm ls -g --depth=0 --json", Output::ok(NPM_FIXTURE))
                    .respond("npm prefix -g", Output::ok(format!("{prefix}\n"))),
            )
        };
        let env = testing::env(home.path(), runner(prefix.display().to_string()));
        let snap = tempfile::tempdir().unwrap();
        testing::backup(&Npm, &env, snap.path()).unwrap();
        let list = read_list_file(snap.path());
        assert_eq!(list["mise"], serde_json::Value::Bool(true));
        // The path itself is not stored.
        assert!(
            !fs::read_to_string(snap.path().join(ARTIFACT))
                .unwrap()
                .contains("installs")
        );

        // Homebrew's node: no flag, same format as before.
        let env = testing::env(home.path(), runner("/opt/homebrew".into()));
        let snap = tempfile::tempdir().unwrap();
        testing::backup(&Npm, &env, snap.path()).unwrap();
        assert!(read_list_file(snap.path()).get("mise").is_none());
    }

    fn mise_snapshot() -> (tempfile::TempDir, crate::manifest::ItemRecord) {
        let pkgs = parse_npm_ls(NPM_FIXTURE).unwrap();
        let (snap, record) = snapshot(&pkgs, &[]);
        let list = PackageList {
            packages: pkgs,
            mise: true,
        };
        fs::write(
            snap.path().join(ARTIFACT),
            serde_json::to_string(&list).unwrap(),
        )
        .unwrap();
        (snap, record)
    }

    /// Regression: on a fresh Mac Homebrew's `npm` comes first on the runner's
    /// PATH; packages that lived in mise's Node.js must go back there.
    #[test]
    fn npm_restore_uses_the_npm_of_the_backup() {
        let (snap, record) = mise_snapshot();
        let home = tempfile::tempdir().unwrap();
        let mise_installed =
            r#"{"name": "lib", "dependencies": {"fake-cli": {"version": "1.0.0"}}}"#;
        let brew_installed = r#"{"name": "lib", "dependencies": {"@scope/fake-tool": {"version": "0.4.0"}, "git-pkg": {"version": "2.0.0"}}}"#;
        let runner = Arc::new(
            MockRunner::new()
                .with_program("npm")
                .with_program("mise")
                .with_program(MISE_NPM)
                .respond("mise which npm", Output::ok(format!("{MISE_NPM}\n")))
                .respond(&format!("{MISE_NPM} ls -g"), Output::ok(mise_installed))
                .respond("npm ls -g", Output::ok(brew_installed)),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec![
                format!("{MISE_NPM} install -g @scope/fake-tool"),
                format!("{MISE_NPM} install -g git+ssh://git@github.com/example/git-pkg.git"),
            ]
        );
        // `#!/usr/bin/env node` must find mise's node, not Homebrew's.
        for cmd in runner.interactive_commands() {
            assert_eq!(
                cmd.path_prepend,
                vec![PathBuf::from("/fake/mise/installs/node/26.15.0/bin")]
            );
        }
        assert!(!runner.calls().iter().any(|c| c.starts_with("npm ")));
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.skipped, vec!["fake-cli already installed"]);
    }

    #[test]
    fn npm_restore_falls_back_to_path_npm_with_a_warning() {
        let (snap, record) = mise_snapshot();
        let home = tempfile::tempdir().unwrap();
        let installed = r#"{"name": "lib", "dependencies": {"@scope/fake-tool": {}, "fake-cli": {}, "git-pkg": {}}}"#;
        let runner = Arc::new(
            MockRunner::new()
                .with_program("npm")
                .with_program("mise")
                .respond(
                    "mise which npm",
                    Output::fail(1, "mise ERROR npm is not a mise bin"),
                )
                .respond("npm ls -g", Output::ok(installed)),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("mise"), "{:?}", report.warnings);
        assert_eq!(report.skipped.len(), 3);
    }

    /// Regression: a linked / local global counts as installed; `npm install
    /// -g` over it would replace the developer's link with the registry build.
    #[test]
    fn linked_globals_are_not_reinstalled() {
        let pkgs = vec![
            NodePkg::new("linked-pkg", "0.1.0", None),
            NodePkg::new("fake-cli", "1.2.3", None),
        ];
        let (snap, record) = snapshot(&pkgs, &[]);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("npm")
                .respond("npm ls -g --depth=0 --json", Output::ok(NPM_FIXTURE)),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert!(
            runner.interactive_calls().is_empty(),
            "{:?}",
            runner.interactive_calls()
        );
        assert_eq!(report.skipped.len(), 2);

        // pnpm: `link:` dependencies and isolated dirs with a local spec.
        let global = isolated_global_dir();
        let local = global.path().join("19dd5-fff");
        fs::create_dir_all(local.join("node_modules/local-tool")).unwrap();
        fs::write(
            local.join("package.json"),
            r#"{"dependencies": {"local-tool": "file:../../src/local-tool"}}"#,
        )
        .unwrap();
        let pkgs = vec![
            NodePkg::new("linked", "1.0.0", None),
            NodePkg::new("local-tool", "1.0.0", None),
            NodePkg::new("fake-server", "5.1.3", None),
            NodePkg::new("stale-pkg", "1.0.0", None),
        ];
        let (snap, record) = snapshot(&pkgs, &[]);
        let runner = Arc::new(
            MockRunner::new()
                .with_program("pnpm")
                .respond("pnpm ls -g", Output::ok(pnpm_fixture(global.path())))
                .respond(
                    "pnpm bin -g",
                    Output::ok("/Users/someone/Library/pnpm/bin\n"),
                ),
        );
        let env = testing::live_env(home.path(), runner.clone());
        testing::restore(&Pnpm, &env, snap.path(), &record, false).unwrap();
        // Only the package whose directory has no installed module is missing.
        assert_eq!(runner.interactive_calls(), vec!["pnpm add -g stale-pkg"]);
    }

    /// Regression: when the installed globals can't be listed nothing is
    /// (re)installed; the user gets the command instead.
    #[test]
    fn listing_failure_installs_nothing() {
        let pkgs = parse_npm_ls(NPM_FIXTURE).unwrap();
        let (snap, record) = snapshot(&pkgs, &[]);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("npm")
                .with_program("pnpm")
                .with_program("bun")
                .respond(
                    "npm ls -g",
                    Output {
                        code: 1,
                        stdout: r#"{"error": {"code": "EACCES", "summary": "permission denied"}}"#
                            .into(),
                        stderr: String::new(),
                    },
                )
                .respond("pnpm ls -g", Output::ok("not json")),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Npm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(report.manual.len(), 1, "{:?}", report.manual);
        assert!(
            report.manual[0].contains("npm ls -g failed"),
            "{}",
            report.manual[0]
        );
        assert!(
            report.manual[0].ends_with(
                "npm install -g @scope/fake-tool fake-cli git+ssh://git@github.com/example/git-pkg.git"
            ),
            "{}",
            report.manual[0]
        );

        let report = testing::restore(&Pnpm, &env, snap.path(), &record, false).unwrap();
        assert_eq!(report.manual.len(), 1, "{:?}", report.manual);
        assert!(report.manual[0].contains("pnpm ls -g failed"));

        // bun: an unreadable global package.json is a failure, a missing one is not.
        let file = home.path().join(".bun/install/global/package.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "{ broken").unwrap();
        let report = testing::restore(&Bun, &env, snap.path(), &record, false).unwrap();
        assert_eq!(report.manual.len(), 1, "{:?}", report.manual);
        assert!(report.manual[0].starts_with("Failed to list installed global packages"));
        assert!(
            runner.interactive_calls().is_empty(),
            "{:?}",
            runner.interactive_calls()
        );
        fs::remove_file(&file).unwrap();
        testing::restore(&Bun, &env, snap.path(), &record, false).unwrap();
        assert_eq!(runner.interactive_calls().len(), 3);
    }
}
