//! Homebrew taps and the formulae that were installed on request.
//!
//! * **Backup**: `brew bundle dump --tap --formula --no-restart` yields a
//!   Brewfile with every tap (including its custom remote and trust options)
//!   and exactly the formulae that were installed on request — dependencies
//!   are left out so a restore reproduces a minimal, current set. Casks, Mac
//!   App Store apps and VS Code extensions belong to other groups and are
//!   never written here. Structured data (versions, pins, tap remotes,
//!   running services) goes into `homebrew.json`.
//! * **Restore**: installs Homebrew when missing, compares the Brewfile with
//!   what is installed and installs only the difference with explicit
//!   commands: `brew tap <name> [<remote>]`, `brew trust` for the recorded
//!   trust options, `brew install --formula` (with the recorded `args:` /
//!   `link:` options), `brew link` and `brew pin`. `brew bundle install` is
//!   never used: brew.env settings override the process environment, and
//!   `HOMEBREW_BUNDLE_FORCE_INSTALL_CLEANUP` there would make bundle
//!   uninstall every cask and formula missing from a filtered Brewfile.
//!   Services are never started automatically.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Result, bail};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};

use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};
use crate::privacy::REDACTED;
use crate::runner::Cmd;
use crate::ui;

const ITEM_ID: &str = "homebrew.formulae";
const BREWFILE: &str = "Brewfile";
const STATE_FILE: &str = "homebrew.json";

/// Official Homebrew installer, run through `/bin/bash -c`. `Cmd` arguments
/// are not passed through a shell, so the download happens inside the script;
/// a failed download aborts instead of running an empty script.
const INSTALLER_SCRIPT: &str = "installer=\"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\" && /bin/bash -c \"$installer\"";
/// The same installer as users know it from brew.sh (for manual steps).
const MANUAL_INSTALL: &str = "/bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"";

/// Official taps that are built into current Homebrew (API mode) or were
/// retired; they never have to be tapped on a new Mac.
const BUILTIN_TAPS: &[&str] = &[
    "homebrew/core",
    "homebrew/cask",
    "homebrew/bundle",
    "homebrew/services",
    "homebrew/command-not-found",
    "homebrew/cask-versions",
    "homebrew/cask-fonts",
    "homebrew/cask-drivers",
];

/// `restart_service:` / `start_service:` options of `brew` statements. They are
/// stripped so a restore never starts services automatically.
static SERVICE_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r",\s*(?:(?:re)?start_service:|:(?:re)?start_service\s*=>)\s*(?::\w+|true|false)")
        .expect("valid regex")
});
static PIN_OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\bpin:|:pin\s*=>)\s*true\b").expect("valid regex"));
/// `args: ["HEAD", …]` of a `brew` statement.
static ARGS_OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\bargs:|:args\s*=>)\s*\[([^\]]*)\]").expect("valid regex"));
/// `link: true | false | :overwrite` of a `brew` statement.
static LINK_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\blink:|:link\s*=>)\s*(true|false|:overwrite)\b").expect("valid regex")
});
/// `trusted: true` or `trusted: { casks: [...], ... }` (Homebrew ≥ 7 trust store).
static TRUSTED_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\btrusted:|:trusted\s*=>)\s*(true\b|\{[^}]*\})").expect("valid regex")
});
/// One `formulae: [...]` / `casks: "x"` member of a `trusted:` hash.
static TRUSTED_ITEMS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\b(formulae|formula|casks|cask|commands|command):|:(formulae|formula|casks|cask|commands|command)\s*=>)\s*(\[[^\]]*\]|"[^"]*"|'[^']*')"#,
    )
    .expect("valid regex")
});
static UNAVAILABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"No available formula with the name "([^"]+)""#).expect("valid regex")
});

pub fn items() -> Vec<Box<dyn Item>> {
    vec![Box::new(Formulae)]
}

struct Formulae;

impl Item for Formulae {
    fn id(&self) -> &str {
        ITEM_ID
    }

    fn group(&self) -> Group {
        Group::Homebrew
    }

    fn name(&self) -> &str {
        "Homebrew CLI Formulae"
    }

    fn description(&self) -> &str {
        "Taps and explicitly installed formulae (excluding dependencies; casks are in Applications)"
    }

    fn detect(&self, env: &Env) -> Detection {
        if !env.has("brew") {
            return Detection::missing_because("Homebrew not installed");
        }
        let quick = |args: &[&str]| {
            env.query_stdout(brew(args.iter().copied()).timeout(Some(Duration::from_secs(10))))
        };
        let formulae = quick(&["list", "--installed-on-request", "--formula", "-1"])
            .or_else(|| quick(&["list", "--formula", "-1"]))
            .map(|s| non_empty_lines(&s).count());
        let taps = quick(&["tap"])
            .map(|s| non_empty_lines(&s).filter(|t| !is_builtin_tap(t)).count())
            .unwrap_or(0);
        match formulae {
            Some(n) => Detection::found(format!(
                "{n} {}, {taps} {}",
                if n == 1 { "formula" } else { "formulae" },
                if taps == 1 { "tap" } else { "taps" },
            )),
            None => Detection::found("Homebrew installed"),
        }
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        backup(cx)
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        restore(cx)
    }
}

fn brew<I, S>(args: I) -> Cmd
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Cmd::new("brew").args(args)
}

fn non_empty_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty())
}

fn is_builtin_tap(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    BUILTIN_TAPS.contains(&lower.as_str())
}

/// "a, b, c, … (12 total)" style preview of a long list.
fn preview(names: &[String], max: usize) -> String {
    let mut s = names
        .iter()
        .take(max)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > max {
        s.push_str(&format!(", … ({} total)", names.len()));
    }
    s
}

// ---------------------------------------------------------------------------
// Brewfile parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Tap,
    Brew,
}

/// A `tap` or `brew` statement of a Brewfile.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    kind: Kind,
    /// Name as written: `user/repo` for taps, `name` or `user/repo/name`
    /// for formulae.
    name: String,
    /// Clone URL of a tap (second positional argument).
    remote: Option<String>,
    /// `pin: true`
    pin: bool,
    /// `args:` of a formula, without the leading `--`.
    args: Vec<String>,
    /// `link:` of a formula.
    link: Option<Link>,
    /// `trusted:` option.
    trusted: Trusted,
    /// The whole statement (multi-line statements are kept intact), with
    /// service options removed.
    line: String,
}

/// `link:` option of a `brew` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    /// `link: true` (a keg-only formula that was linked).
    Yes,
    /// `link: false` (a formula that was unlinked).
    No,
    /// `link: :overwrite`
    Overwrite,
}

/// `trusted:` option of a `tap` / `brew` statement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Trusted {
    /// `trusted: true`: the whole tap (or the formula itself).
    all: bool,
    /// Short names of trusted items of a tap (`trusted: { casks: [...] }`).
    formulae: Vec<String>,
    casks: Vec<String>,
    commands: Vec<String>,
}

/// A value that can safely be passed as a command-line argument of its own.
fn plain_word(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && !s.contains(char::is_whitespace)
}

/// Every Ruby string literal in `s`.
fn string_literals(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(['"', '\'']) {
        let Some((text, after)) = quoted(&rest[i..]) else {
            break;
        };
        out.push(text);
        rest = after;
    }
    out
}

fn parse_trusted(options: &str) -> Trusted {
    let Some(c) = TRUSTED_OPTION.captures(options) else {
        return Trusted::default();
    };
    let mut trusted = Trusted::default();
    if &c[1] == "true" {
        trusted.all = true;
        return trusted;
    }
    for item in TRUSTED_ITEMS.captures_iter(&c[1]) {
        let key = item
            .get(1)
            .or_else(|| item.get(2))
            .map_or("", |m| m.as_str());
        let list = match key {
            "formula" | "formulae" => &mut trusted.formulae,
            "cask" | "casks" => &mut trusted.casks,
            _ => &mut trusted.commands,
        };
        list.extend(
            string_literals(&item[3])
                .iter()
                .map(|n| short_name(n.trim()).to_string())
                .filter(|n| plain_word(n)),
        );
    }
    trusted
}

impl Entry {
    /// Lower-case comparison key (`homebrew/core/x` → `x`).
    fn key(&self) -> String {
        match self.kind {
            Kind::Tap => self.name.trim().to_lowercase(),
            Kind::Brew => formula_key(&self.name),
        }
    }

    /// The statement still contains a value the privacy filter scrubbed.
    fn redacted(&self) -> bool {
        self.line.contains(REDACTED)
    }
}

fn formula_key(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    match lower.strip_prefix("homebrew/core/") {
        Some(short) => short.to_string(),
        None => lower,
    }
}

fn short_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// `user/repo` of a fully qualified formula name `user/repo/name`.
fn tap_of(full_name: &str) -> Option<&str> {
    let (tap, _) = full_name.rsplit_once('/')?;
    tap.contains('/').then_some(tap)
}

/// A logical Brewfile statement with the comment lines directly above it.
struct Statement {
    comments: Vec<String>,
    text: String,
}

/// The part of a Ruby line before a `#` comment (quotes respected).
fn code_part(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(_) if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' => return &line[..i],
            None => {}
        }
    }
    line
}

fn bracket_delta(code: &str) -> i32 {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0;
    for c in code.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(_) if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' | '{' | '(' => depth += 1,
                ']' | '}' | ')' => depth -= 1,
                _ => {}
            },
        }
    }
    depth
}

/// Split a Brewfile into logical statements: statements spanning several
/// lines (open brackets, trailing comma or backslash) are joined.
fn statements(text: &str) -> Vec<Statement> {
    let mut out = Vec::new();
    let mut comments: Vec<String> = Vec::new();
    let mut current: Option<(String, i32)> = None;
    for raw in text.lines() {
        let code = code_part(raw);
        let delta = bracket_delta(code);
        let continued = matches!(code.trim_end().chars().last(), Some(',') | Some('\\'));
        if let Some((mut buf, depth)) = current.take() {
            buf.push('\n');
            buf.push_str(raw);
            let depth = depth + delta;
            if depth > 0 || continued {
                current = Some((buf, depth));
            } else {
                out.push(Statement {
                    comments: std::mem::take(&mut comments),
                    text: buf,
                });
            }
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            comments.clear();
        } else if trimmed.starts_with('#') {
            comments.push(raw.trim_end().to_string());
        } else if delta > 0 || continued {
            current = Some((raw.to_string(), delta));
        } else {
            out.push(Statement {
                comments: std::mem::take(&mut comments),
                text: raw.to_string(),
            });
        }
    }
    if let Some((text, _)) = current {
        out.push(Statement { comments, text });
    }
    out
}

/// Read a Ruby string literal at the start of `s`: `(content, rest)`.
fn quoted(s: &str) -> Option<(String, &str)> {
    let q = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let body = &s[1..];
    let mut out = String::new();
    let mut escaped = false;
    for (i, c) in body.char_indices() {
        if escaped {
            out.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == q {
            return Some((out, &body[i + 1..]));
        } else {
            out.push(c);
        }
    }
    None
}

fn parse_entry(text: &str) -> Option<Entry> {
    let t = text.trim();
    let (kind, rest) = match t.strip_prefix("tap") {
        Some(r) => (Kind::Tap, r),
        None => (Kind::Brew, t.strip_prefix("brew")?),
    };
    if !rest.starts_with(|c: char| c.is_whitespace() || c == '(') {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('(').unwrap_or(rest).trim_start();
    let (name, after) = quoted(rest)?;
    let name = name.trim();
    if !plain_word(name) {
        return None;
    }
    // Options without comments (multi-line statements keep them per line).
    let options = after.lines().map(code_part).collect::<Vec<_>>().join("\n");
    let remote = match kind {
        Kind::Tap => after
            .trim_start()
            .strip_prefix(',')
            .and_then(|a| quoted(a.trim_start()))
            .map(|(url, _)| url.trim().to_string())
            .filter(|url| !url.is_empty()),
        Kind::Brew => None,
    };
    let brew = kind == Kind::Brew;
    let args = ARGS_OPTION
        .captures(&options)
        .filter(|_| brew)
        .map(|c| {
            string_literals(&c[1])
                .iter()
                .map(|a| a.trim().trim_start_matches('-').to_string())
                .filter(|a| plain_word(a))
                .collect()
        })
        .unwrap_or_default();
    let link = LINK_OPTION
        .captures(&options)
        .filter(|_| brew)
        .map(|c| match &c[1] {
            "true" => Link::Yes,
            "false" => Link::No,
            _ => Link::Overwrite,
        });
    Some(Entry {
        kind,
        name: name.to_string(),
        remote,
        pin: brew && PIN_OPTION.is_match(&options),
        args,
        link,
        trusted: parse_trusted(&options),
        line: SERVICE_OPTION.replace_all(t, "").into_owned(),
    })
}

/// Keep only `tap` / `brew` statements (and their description comments).
/// Returns the cleaned text and the parsed entries (de-duplicated).
fn select_entries(text: &str) -> (String, Vec<Entry>) {
    let mut body = String::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen = HashSet::new();
    for st in statements(text) {
        let Some(entry) = parse_entry(&st.text) else {
            continue;
        };
        if !seen.insert((entry.kind, entry.key())) {
            continue;
        }
        for c in &st.comments {
            body.push_str(c);
            body.push('\n');
        }
        body.push_str(&entry.line);
        body.push('\n');
        entries.push(entry);
    }
    (body, entries)
}

fn parse_brewfile(text: &str) -> Vec<Entry> {
    select_entries(text).1
}

const BREWFILE_HEADER: &str = "\
# timepill: Homebrew taps and explicitly installed formulae (excluding dependencies and casks)
# Restore: timepill restore --items homebrew.formulae (do not run `brew bundle --cleanup` on this file; it excludes casks)
";

// ---------------------------------------------------------------------------
// brew JSON output
// ---------------------------------------------------------------------------

/// Treat `null` like a missing field.
fn null_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// `brew info --json=v2`.
#[derive(Debug, Default, Deserialize)]
struct InfoRoot {
    #[serde(default, deserialize_with = "null_default")]
    formulae: Vec<InfoFormula>,
}

#[derive(Debug, Default, Deserialize)]
struct InfoFormula {
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    full_name: String,
    #[serde(default, deserialize_with = "null_default")]
    tap: String,
    #[serde(default, deserialize_with = "null_default")]
    oldnames: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    aliases: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    installed: Vec<InfoInstalled>,
    #[serde(default, deserialize_with = "null_default")]
    linked_keg: String,
    #[serde(default, deserialize_with = "null_default")]
    pinned: bool,
}

#[derive(Debug, Default, Deserialize)]
struct InfoInstalled {
    #[serde(default, deserialize_with = "null_default")]
    version: String,
    #[serde(default)]
    installed_on_request: Option<bool>,
}

impl InfoFormula {
    fn full(&self) -> &str {
        if self.full_name.is_empty() {
            &self.name
        } else {
            &self.full_name
        }
    }

    /// Version of the linked keg, else the newest installed one.
    fn version(&self) -> String {
        self.installed
            .iter()
            .find(|i| !self.linked_keg.is_empty() && i.version == self.linked_keg)
            .or_else(|| self.installed.last())
            .map(|i| i.version.clone())
            .unwrap_or_default()
    }

    /// Same rule as `brew bundle dump`: unknown counts as "on request".
    fn on_request(&self) -> bool {
        self.installed
            .iter()
            .any(|i| i.installed_on_request != Some(false))
    }
}

fn parse_info(json: &str) -> Option<Vec<InfoFormula>> {
    serde_json::from_str::<InfoRoot>(json)
        .ok()
        .map(|r| r.formulae)
}

/// Map every name a formula answers to (name, full name, old names,
/// aliases) to its full name — only for formulae that are installed.
fn installed_aliases(json: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for f in parse_info(json).unwrap_or_default() {
        if f.installed.is_empty() {
            continue;
        }
        let target = f.full().to_lowercase();
        let tap_prefix = (!f.tap.is_empty() && f.tap != "homebrew/core")
            .then(|| format!("{}/", f.tap.to_lowercase()));
        for alias in [&f.name, &f.full_name]
            .into_iter()
            .chain(&f.oldnames)
            .chain(&f.aliases)
        {
            if alias.is_empty() {
                continue;
            }
            let key = formula_key(alias);
            if let Some(prefix) = &tap_prefix
                && !key.contains('/')
            {
                map.insert(format!("{prefix}{key}"), target.clone());
            }
            map.insert(key, target.clone());
        }
    }
    map
}

/// `brew tap-info --json --installed`.
#[derive(Debug, Default, Deserialize)]
struct TapInfo {
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    remote: String,
    #[serde(default, deserialize_with = "null_default")]
    custom_remote: bool,
    #[serde(default, deserialize_with = "null_default")]
    private: bool,
    #[serde(default, deserialize_with = "null_default")]
    official: bool,
}

fn parse_tap_info(json: &str) -> Option<Vec<TapInfo>> {
    serde_json::from_str(json).ok()
}

/// `brew services list --json`.
#[derive(Debug, Default, Deserialize)]
struct ServiceInfo {
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    status: String,
    #[serde(default)]
    running: Option<bool>,
    #[serde(default)]
    loaded: Option<bool>,
    #[serde(default, deserialize_with = "null_default")]
    user: String,
}

impl ServiceInfo {
    fn active(&self) -> bool {
        matches!(self.status.as_str(), "started" | "scheduled" | "error")
            || self.running == Some(true)
            || self.loaded == Some(true)
    }
}

/// Services that are running / loaded (only names and whether they run as root).
fn parse_services(json: &str) -> Option<Vec<ServiceState>> {
    let list: Vec<ServiceInfo> = serde_json::from_str(json).ok()?;
    Some(
        list.into_iter()
            .filter(ServiceInfo::active)
            .map(|s| ServiceState {
                root: s.user == "root",
                name: s.name,
                status: s.status,
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// Snapshot data (homebrew.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    brew_version: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    taps: Vec<TapState>,
    #[serde(default)]
    formulae: Vec<FormulaState>,
    /// Services that were running at backup time (never started automatically).
    #[serde(default)]
    services: Vec<ServiceState>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct TapState {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    custom_remote: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    private: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct FormulaState {
    name: String,
    full_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tap: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    version: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pinned: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ServiceState {
    name: String,
    #[serde(default)]
    status: String,
    /// Started with `sudo brew services start`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    root: bool,
}

/// Which `brew` sub-commands are built in. On old Homebrew versions `bundle`
/// and `services` were external commands, and running them would tap
/// `homebrew/bundle` / `homebrew/services` — a mutation we must not do while
/// only reading the system.
#[derive(Debug, Default, Clone, Copy)]
struct Builtins {
    bundle: bool,
    services: bool,
    /// `brew trust` (Homebrew ≥ 7 trust store for third-party taps).
    trust: bool,
}

impl Builtins {
    fn probe(env: &Env) -> Builtins {
        let Some(repo) =
            env.query_stdout(brew(["--repository"]).timeout(Some(Duration::from_secs(10))))
        else {
            return Builtins::default();
        };
        let library = PathBuf::from(repo.trim()).join("Library");
        let available = |cmd: &str| {
            library.join(format!("Homebrew/cmd/{cmd}.rb")).is_file()
                || library
                    .join(format!("Taps/homebrew/homebrew-{cmd}"))
                    .is_dir()
        };
        Builtins {
            bundle: available("bundle"),
            services: available("services"),
            trust: library.join("Homebrew/cmd/trust.rb").is_file(),
        }
    }
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

fn backup(cx: &mut BackupCx) -> Result<()> {
    let env = cx.env;
    if !env.has("brew") {
        return Ok(());
    }
    let builtins = Builtins::probe(env);
    let brew_version = env
        .query_stdout(brew(["--version"]))
        .and_then(|s| {
            s.lines()
                .next()
                .map(|l| l.trim().trim_start_matches("Homebrew").trim().to_string())
        })
        .unwrap_or_default();
    let prefix = env
        .query_stdout(brew(["--prefix"]))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let info = env
        .query_stdout(brew(["info", "--json=v2", "--installed"]))
        .and_then(|s| parse_info(&s));
    let tap_info = env
        .query_stdout(brew(["tap-info", "--json", "--installed"]))
        .and_then(|s| parse_tap_info(&s));

    let dump = if builtins.bundle {
        cx.query(brew([
            "bundle",
            "dump",
            "--file=-",
            "--tap",
            "--formula",
            "--no-restart",
        ]))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout)
    } else {
        None
    };
    let (body, entries) = match (dump, &info) {
        (Some(text), _) => select_entries(&text),
        (None, Some(info)) => {
            let taps: Vec<(String, Option<String>)> = match &tap_info {
                Some(t) => t
                    .iter()
                    .filter(|t| !t.official)
                    .map(|t| (t.name.clone(), t.custom_remote.then(|| t.remote.clone())))
                    .collect(),
                None => env
                    .query_stdout(brew(["tap"]))
                    .map(|s| {
                        non_empty_lines(&s)
                            .filter(|t| !is_builtin_tap(t))
                            .map(|t| (t.to_string(), None))
                            .collect()
                    })
                    .unwrap_or_default(),
            };
            cx.warn("`brew bundle dump` unavailable; generated Brewfile from `brew info` (without tap trust settings)");
            select_entries(&generate_brewfile(&taps, info))
        }
        (None, None) => bail!(
            "Failed to read Homebrew package list (both `brew bundle dump` and `brew info` failed)"
        ),
    };
    if entries.is_empty() {
        return Ok(());
    }

    let services = if builtins.services {
        env.query_stdout(brew(["services", "list", "--json"]))
            .and_then(|s| parse_services(&s))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let state = build_state(
        &entries,
        info.as_deref(),
        tap_info.as_deref(),
        brew_version,
        prefix,
        services,
    );

    cx.write_artifact(BREWFILE, &format!("{BREWFILE_HEADER}{body}"))?;
    cx.write_json(STATE_FILE, &state)?;
    let nf = state.formulae.len();
    let nt = state.taps.len();
    let mut summary = format!(
        "{nf} {}, {nt} {}",
        if nf == 1 { "formula" } else { "formulae" },
        if nt == 1 { "tap" } else { "taps" },
    );
    let pinned = state.formulae.iter().filter(|f| f.pinned).count();
    if pinned > 0 {
        summary.push_str(&format!(", {pinned} pinned"));
    }
    if !state.services.is_empty() {
        let ns = state.services.len();
        summary.push_str(&format!(
            ", {ns} running {}",
            if ns == 1 { "service" } else { "services" }
        ));
    }
    cx.summary(summary);
    Ok(())
}

/// Fallback Brewfile when `brew bundle dump` is unavailable.
fn generate_brewfile(taps: &[(String, Option<String>)], info: &[InfoFormula]) -> String {
    let mut out = String::new();
    for (name, remote) in taps {
        match remote.as_deref().filter(|r| !r.is_empty()) {
            Some(r) => out.push_str(&format!("tap \"{name}\", \"{r}\"\n")),
            None => out.push_str(&format!("tap \"{name}\"\n")),
        }
    }
    let mut formulae: Vec<&InfoFormula> = info.iter().filter(|f| f.on_request()).collect();
    formulae.sort_by_key(|f| (f.full().contains('/'), f.full().to_lowercase()));
    for f in formulae {
        let pin = if f.pinned { ", pin: true" } else { "" };
        out.push_str(&format!("brew \"{}\"{pin}\n", f.full()));
    }
    out
}

fn build_state(
    entries: &[Entry],
    info: Option<&[InfoFormula]>,
    tap_info: Option<&[TapInfo]>,
    brew_version: String,
    prefix: String,
    services: Vec<ServiceState>,
) -> State {
    let mut by_name: HashMap<String, &InfoFormula> = HashMap::new();
    for f in info.unwrap_or_default() {
        by_name.entry(formula_key(f.full())).or_insert(f);
        by_name.entry(formula_key(&f.name)).or_insert(f);
    }
    let taps_by_name: HashMap<String, &TapInfo> = tap_info
        .unwrap_or_default()
        .iter()
        .map(|t| (t.name.to_lowercase(), t))
        .collect();

    let taps = entries
        .iter()
        .filter(|e| e.kind == Kind::Tap)
        .map(|e| {
            let ti = taps_by_name.get(&e.key());
            TapState {
                name: e.name.clone(),
                remote: e
                    .remote
                    .clone()
                    .or_else(|| ti.map(|t| t.remote.clone()).filter(|r| !r.is_empty())),
                custom_remote: ti.is_some_and(|t| t.custom_remote),
                private: ti.is_some_and(|t| t.private),
            }
        })
        .collect();
    let formulae = entries
        .iter()
        .filter(|e| e.kind == Kind::Brew)
        .map(|e| {
            let f = by_name.get(&e.key());
            FormulaState {
                name: short_name(&e.name).to_string(),
                full_name: e.name.clone(),
                tap: f.map(|f| f.tap.clone()).unwrap_or_default(),
                version: f.map(|f| f.version()).unwrap_or_default(),
                pinned: e.pin || f.is_some_and(|f| f.pinned),
            }
        })
        .collect();
    State {
        brew_version,
        prefix,
        taps,
        formulae,
        services,
    }
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

/// What is installed on this Mac right now.
#[derive(Debug, Default)]
struct Installed {
    taps: HashSet<String>,
    /// Lower-case names from `brew list --formula --full-name`.
    formulae: HashSet<String>,
    /// `formulae` holds fully qualified names (false: short names, old brew).
    full_names: bool,
    /// Lower-case short names of pinned formulae.
    pinned: HashSet<String>,
}

/// Lower-case set of the non-empty lines of a listing.
fn lower_set(text: String) -> HashSet<String> {
    non_empty_lines(&text).map(str::to_lowercase).collect()
}

/// Taps added on this Mac (`None`: `brew tap` failed).
fn tapped(env: &Env) -> Option<HashSet<String>> {
    env.query_stdout(brew(["tap"])).map(lower_set)
}

impl Installed {
    /// `None` when Homebrew can't list its formulae (then nothing is known
    /// to be installed, and installing "everything" would be a guess).
    fn query(env: &Env, want_pins: bool) -> Option<Installed> {
        let set = lower_set;
        let taps = tapped(env).unwrap_or_default();
        let (formulae, full_names) =
            match env.query_stdout(brew(["list", "--formula", "--full-name", "-1"])) {
                Some(s) => (set(s), true),
                None => (set(env.query_stdout(brew(["list", "--formula", "-1"]))?), false),
            };
        let pinned = if want_pins {
            env.query_stdout(brew(["list", "--pinned", "--formula"]))
                .map(set)
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        Some(Installed {
            taps,
            formulae,
            full_names,
            pinned,
        })
    }

    fn has_formula(&self, key: &str) -> bool {
        if self.full_names {
            self.formulae.contains(key)
        } else {
            self.formulae.contains(short_name(key))
        }
    }

    fn is_pinned(&self, key: &str) -> bool {
        self.pinned.contains(short_name(key))
    }
}

/// Restore plan: the Brewfile compared with the installed state.
#[derive(Debug, Default)]
struct Plan {
    /// Taps whose trust options apply (present + missing, not redacted).
    taps_usable: Vec<Entry>,
    taps_present: Vec<String>,
    taps_missing: Vec<Entry>,
    /// Missing taps whose remote was scrubbed by the privacy filter.
    taps_blocked: Vec<Entry>,
    taps_builtin: Vec<String>,
    formulae_present: Vec<String>,
    formulae_missing: Vec<Entry>,
    /// Formulae that can't be installed automatically (blocked tap / redacted line).
    formulae_blocked: Vec<String>,
    /// Installed formulae that should be pinned but aren't.
    pin: Vec<String>,
}

impl Plan {
    fn compute(entries: &[Entry], current: &Installed) -> Plan {
        let mut plan = Plan::default();
        let mut blocked_taps = HashSet::new();
        for e in entries.iter().filter(|e| e.kind == Kind::Tap) {
            let key = e.key();
            if is_builtin_tap(&key) {
                plan.taps_builtin.push(e.name.clone());
            } else if current.taps.contains(&key) {
                plan.taps_present.push(e.name.clone());
                if !e.redacted() {
                    plan.taps_usable.push(e.clone());
                }
            } else if e.redacted() {
                blocked_taps.insert(key);
                plan.taps_blocked.push(e.clone());
            } else {
                plan.taps_usable.push(e.clone());
                plan.taps_missing.push(e.clone());
            }
        }
        for e in entries.iter().filter(|e| e.kind == Kind::Brew) {
            let key = e.key();
            if current.has_formula(&key) {
                plan.formulae_present.push(e.name.clone());
                if e.pin && !current.is_pinned(&key) {
                    plan.pin.push(e.name.clone());
                }
            } else if e.redacted() || tap_of(&key).is_some_and(|t| blocked_taps.contains(t)) {
                plan.formulae_blocked.push(e.name.clone());
            } else {
                plan.formulae_missing.push(e.clone());
            }
        }
        plan
    }

    /// Formulae that are installed under another name (rename / alias).
    fn mark_installed(&mut self, resolved: &[(String, String)], current: &Installed) {
        if resolved.is_empty() {
            return;
        }
        let names: HashMap<&str, &str> = resolved
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let mut still = Vec::new();
        for e in std::mem::take(&mut self.formulae_missing) {
            match names.get(e.key().as_str()) {
                Some(target) => {
                    self.formulae_present
                        .push(format!("{} (installed as {target})", e.name));
                    if e.pin && !current.is_pinned(target) {
                        self.pin.push((*target).to_string());
                    }
                }
                None => still.push(e),
            }
        }
        self.formulae_missing = still;
    }

    fn has_work(&self) -> bool {
        !self.taps_missing.is_empty() || !self.formulae_missing.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Install commands
// ---------------------------------------------------------------------------

/// A `brew` command that changes the system during a restore. Like `brew
/// bundle` it never asks for confirmation (the user already chose what to
/// restore) and it never cleans up. The `HOMEBREW_BUNDLE_*` overrides are
/// only defence in depth: brew.env wins over them, which is why a restore
/// never runs `brew bundle install` at all.
pub(crate) fn brew_change<I, S>(args: I) -> Cmd
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    brew(args)
        .env("HOMEBREW_NO_ASK", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        // Never upgrade a formula that is already installed (e.g. one
        // recorded under an old name that resolves to an installed one).
        .env("HOMEBREW_NO_INSTALL_UPGRADE", "1")
        .env("HOMEBREW_BUNDLE_INSTALL_CLEANUP", "")
        .env("HOMEBREW_BUNDLE_FORCE_INSTALL_CLEANUP", "")
        .timeout(None)
}

/// `brew tap <name> [<remote>]`.
fn tap_cmd(tap: &Entry) -> Cmd {
    brew_change(["tap", tap.name.as_str()]).args(tap.remote.iter().cloned())
}

/// Entries of Homebrew's trust store (`brew trust --json=v1`).
#[derive(Debug, Default, Deserialize)]
struct TrustStore {
    #[serde(default, deserialize_with = "null_default")]
    taps: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    formulae: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    casks: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    commands: Vec<String>,
}

impl TrustStore {
    /// Read-only; `None` when it can't be read (then every trust option is applied).
    fn query(env: &Env) -> Option<TrustStore> {
        let json =
            env.query_stdout(brew(["trust", "--json=v1"]).timeout(Some(Duration::from_secs(60))))?;
        serde_json::from_str(&json).ok()
    }

    /// Whether `name` is in the list `brew trust <flag>` writes to.
    fn contains(&self, flag: &str, name: &str) -> bool {
        let list = match flag {
            "--tap" => &self.taps,
            "--formula" => &self.formulae,
            "--cask" => &self.casks,
            _ => &self.commands,
        };
        list.iter().any(|e| e.eq_ignore_ascii_case(name))
    }
}

/// `brew trust` commands for the `trusted:` options of `taps` and of the
/// formulae about to be installed, leaving out what `store` already trusts.
/// The taps must be added first: the trust entry of a tap with a custom
/// remote is derived from its installed remote.
fn trust_cmds(taps: &[&Entry], formulae: &[&Entry], store: Option<&TrustStore>) -> Vec<Cmd> {
    let trusted = |flag: &str, name: &str| store.is_some_and(|s| s.contains(flag, name));
    let mut out = Vec::new();
    for tap in taps {
        let t = &tap.trusted;
        // A custom-remote tap is trusted by its URL, not by its name.
        if t.all && !(tap.remote.is_none() && trusted("--tap", &tap.name)) {
            out.push(brew_change(["trust", "--tap", tap.name.as_str()]));
        }
        for (flag, items) in [
            ("--formula", &t.formulae),
            ("--cask", &t.casks),
            ("--command", &t.commands),
        ] {
            let names: Vec<String> = items
                .iter()
                .map(|i| format!("{}/{i}", tap.name))
                .filter(|n| !trusted(flag, n))
                .collect();
            if !names.is_empty() {
                out.push(brew_change(["trust", flag]).args(names));
            }
        }
    }
    // Only fully qualified formulae (`user/repo/name`) can be trusted.
    let qualified: Vec<String> = formulae
        .iter()
        .filter(|e| e.trusted.all && tap_of(&e.key()).is_some())
        .map(|e| e.name.clone())
        .filter(|n| !trusted("--formula", n))
        .collect();
    if !qualified.is_empty() {
        out.push(brew_change(["trust", "--formula"]).args(qualified));
    }
    out
}

/// Options that keep a formula out of a shared `brew install` (as `brew
/// bundle` does): `args:` become `--<arg>`, `link: false` is `--skip-link`.
fn install_args(e: &Entry) -> Vec<String> {
    let mut args: Vec<String> = e.args.iter().map(|a| format!("--{a}")).collect();
    if e.link == Some(Link::No) {
        args.push("--skip-link".to_string());
    }
    args
}

/// `brew install --formula <names…>` for formulae without options.
fn install_batch_cmd(formulae: &[&Entry]) -> Cmd {
    brew_change(["install", "--formula"]).args(formulae.iter().map(|e| e.name.clone()))
}

/// `brew install --formula <name> [options]` for a single formula.
fn install_one_cmd(e: &Entry) -> Cmd {
    brew_change(["install", "--formula", e.name.as_str()]).args(install_args(e))
}

/// `brew link` for `link: true` (keg-only formulae are not linked by
/// `brew install`) and `link: :overwrite`.
fn link_cmd(e: &Entry) -> Option<Cmd> {
    let args: &[&str] = match e.link? {
        Link::Yes => &["link", "--force"],
        Link::Overwrite => &["link", "--force", "--overwrite"],
        Link::No => return None,
    };
    Some(brew_change(args.iter().copied()).arg(e.name.as_str()))
}

/// Resolve formulae that look missing by name but are installed under a new
/// name (renamed formulae, aliases). Only core names are checked: `brew info`
/// on formulae of untrusted / missing taps would fail anyway.
/// Returns `(resolved (asked, installed as), unavailable)`.
fn resolve_installed(env: &Env, names: &[String]) -> (Vec<(String, String)>, Vec<String>) {
    let mut ask: Vec<String> = names.iter().filter(|n| !n.contains('/')).cloned().collect();
    let mut unavailable = Vec::new();
    // `brew info` stops at the first unknown name: drop it and retry a few times.
    for _ in 0..8 {
        if ask.is_empty() {
            break;
        }
        let Ok(out) = env.query(brew(["info", "--json=v2", "--formula"]).args(ask.iter().cloned()))
        else {
            break;
        };
        if out.success() {
            let map = installed_aliases(&out.stdout);
            let resolved = ask
                .iter()
                .filter_map(|n| map.get(n).map(|to| (n.clone(), to.clone())))
                .collect();
            return (resolved, unavailable);
        }
        match UNAVAILABLE
            .captures(&out.stderr)
            .map(|c| formula_key(&c[1]))
        {
            Some(bad) if ask.contains(&bad) => {
                ask.retain(|n| n != &bad);
                unavailable.push(bad);
            }
            _ => break,
        }
    }
    (Vec::new(), unavailable)
}

fn installer_cmd() -> Cmd {
    Cmd::new("/bin/bash")
        .args(["-c", INSTALLER_SCRIPT])
        .timeout(None)
}

fn shellenv_note() -> String {
    let prefix = if std::env::consts::ARCH == "aarch64" {
        "/opt/homebrew"
    } else {
        "/usr/local"
    };
    format!(
        "Homebrew's shell environment (`brew shellenv`) is restored with the \"Shell Config\" group; if you didn't restore that group, add this to ~/.zprofile: eval \"$({prefix}/bin/brew shellenv)\""
    )
}

fn restore(cx: &mut RestoreCx) -> Result<()> {
    let Some(text) = cx.read_artifact(BREWFILE)? else {
        cx.failed("Missing Brewfile in snapshot; cannot restore Homebrew");
        return Ok(());
    };
    let entries = parse_brewfile(&text);
    let state: State = match cx.read_json(STATE_FILE) {
        Ok(s) => s.unwrap_or_default(),
        Err(e) => {
            cx.warn(format!("Could not parse {STATE_FILE}; ignored: {e:#}"));
            State::default()
        }
    };
    if entries.is_empty() {
        cx.skipped("No taps or formulae in Brewfile");
        return Ok(());
    }

    // 1. Homebrew itself.
    let mut has_brew = cx.env.has("brew");
    if !has_brew {
        if !cx.confirm("Homebrew is not installed. Install it now?", true) {
            cx.manual(format!(
                "Homebrew not installed; skipped taps and formulae. Install it first: {MANUAL_INSTALL}, then run {}",
                cx.retry_command(&[ITEM_ID])
            ));
            return Ok(());
        }
        let ok = cx.exec(installer_cmd())?;
        cx.plan_tool("brew");
        cx.note(shellenv_note());
        if cx.can_mutate() {
            if !ok || !cx.env.has("brew") {
                cx.manual(format!(
                    "Homebrew installation did not finish. Install manually: {MANUAL_INSTALL}, then run {}",
                    cx.retry_command(&[ITEM_ID])
                ));
                return Ok(());
            }
            has_brew = true;
        }
        // Dry-run / sandbox: keep planning as if a fresh Homebrew existed.
    }

    // 2. Compare with what is installed.
    let want_pins = entries.iter().any(|e| e.pin);
    let current = if has_brew {
        match Installed::query(cx.env, want_pins) {
            Some(i) => i,
            None => {
                cx.manual(format!(
                    "Failed to list installed formulae (`brew list` failed); skipped to avoid reinstalling or upgrading. Check Homebrew (`brew doctor`) and run {}",
                    cx.retry_command(&[ITEM_ID])
                ));
                return Ok(());
            }
        }
    } else {
        Installed::default()
    };
    let mut plan = Plan::compute(&entries, &current);
    let mut unavailable = Vec::new();
    if has_brew && !current.formulae.is_empty() && !plan.formulae_missing.is_empty() {
        let names: Vec<String> = plan.formulae_missing.iter().map(Entry::key).collect();
        let resolved;
        (resolved, unavailable) = resolve_installed(cx.env, &names);
        plan.mark_installed(&resolved, &current);
        for name in &unavailable {
            cx.warn(format!(
                "Formula {name} not found in Homebrew (may have been renamed or removed); installation may fail"
            ));
        }
    }
    report_plan(cx, &plan, &state);

    // 3. Install only what is missing.
    let mut pins = plan.pin.clone();
    if plan.has_work() {
        pins.extend(install_missing(cx, &plan, &unavailable)?);
    } else {
        cx.skipped("All taps and formulae are already installed");
    }

    // 4. Pins (installed formulae that lost their pin, newly installed ones).
    if !pins.is_empty() {
        cx.exec_quiet(brew_change(["pin"]).args(pins))?;
    }

    // 5. Services: only a hint, never started automatically.
    report_services(cx, &state, has_brew);
    Ok(())
}

fn report_plan(cx: &mut RestoreCx, plan: &Plan, state: &State) {
    if !plan.taps_builtin.is_empty() {
        cx.skipped(format!(
            "Built-in taps do not need to be added: {}",
            plan.taps_builtin.join(", ")
        ));
    }
    if !plan.taps_present.is_empty() {
        let n = plan.taps_present.len();
        cx.skipped(format!(
            "{n} {} already tapped: {}",
            if n == 1 { "tap" } else { "taps" },
            plan.taps_present.join(", ")
        ));
    }
    if !plan.formulae_present.is_empty() {
        let n = plan.formulae_present.len();
        cx.skipped(format!(
            "{n} {} already installed: {}",
            if n == 1 { "formula" } else { "formulae" },
            preview(&plan.formulae_present, 30)
        ));
    }
    for tap in &plan.taps_blocked {
        cx.manual(format!(
            "Tap {} had a remote URL with redacted credentials. Add it manually: brew tap {} <remote-url>",
            tap.name, tap.name
        ));
    }
    if !plan.formulae_blocked.is_empty() {
        cx.manual(format!(
            "Install these formulae after adding the tap(s) above: brew install {}",
            plan.formulae_blocked.join(" ")
        ));
    }
    for tap in &plan.taps_missing {
        if state
            .taps
            .iter()
            .any(|t| t.private && t.name.eq_ignore_ascii_case(&tap.name))
        {
            cx.note(format!(
                "Tap {} is a private repository; ensure Git access is configured first (e.g. `gh auth login` or SSH keys)",
                tap.name
            ));
        }
    }
}

/// Install what `plan` lists as missing with explicit commands — never with
/// `brew bundle install` on a filtered Brewfile: a cleanup setting in
/// brew.env (which overrides the process environment) would make bundle
/// uninstall every cask and formula that is not in that file. `brew tap`,
/// `brew trust`, `brew install`, `brew link` and `brew pin` have no cleanup
/// path. Returns the formulae to pin once installed.
fn install_missing(cx: &mut RestoreCx, plan: &Plan, unavailable: &[String]) -> Result<Vec<String>> {
    let taps: Vec<String> = plan.taps_missing.iter().map(|e| e.name.clone()).collect();
    let names: Vec<String> = plan
        .formulae_missing
        .iter()
        .map(|e| e.name.clone())
        .collect();
    let pinned: Vec<String> = plan
        .formulae_missing
        .iter()
        .filter(|e| e.pin)
        .map(|e| e.name.clone())
        .collect();
    let mut lines = Vec::new();
    if !taps.is_empty() {
        let n = taps.len();
        lines.push(format!(
            "Add {n} {}: {}",
            if n == 1 { "tap" } else { "taps" },
            taps.join(", ")
        ));
    }
    if !names.is_empty() {
        let n = names.len();
        lines.push(format!(
            "Install {n} {}: {}",
            if n == 1 { "formula" } else { "formulae" },
            preview(&names, 40)
        ));
    }
    if !pinned.is_empty() {
        lines.push(format!("Pin after install: {}", pinned.join(", ")));
    }
    let live = cx.can_mutate();
    for line in lines {
        if live {
            ui::info(&line)
        } else {
            cx.planned(line)
        }
    }
    // Later items (casks, mas, mise, rustup, uv, …) plan against these.
    for name in &names {
        let short = name.rsplit('/').next().unwrap_or(name);
        let base = short.split('@').next().unwrap_or(short);
        cx.plan_tool(short);
        cx.plan_tool(base);
        if base == "node" {
            cx.plan_tool("npm");
        }
    }

    // 1. Taps, with their recorded remote. A tap that could not be added
    //    keeps its trust entries and formulae out of the next steps:
    //    `brew install user/repo/x` would tap the default GitHub remote,
    //    which is a different repository for a tap with a custom remote.
    for tap in &plan.taps_missing {
        cx.try_exec(tap_cmd(tap))?;
    }
    let mut failed_taps: HashSet<String> = HashSet::new();
    if live
        && !plan.taps_missing.is_empty()
        && let Some(now) = tapped(cx.env)
    {
        failed_taps.extend(
            plan.taps_missing
                .iter()
                .map(Entry::key)
                .filter(|k| !now.contains(k)),
        );
    }
    let formulae: Vec<&Entry> = plan
        .formulae_missing
        .iter()
        .filter(|e| tap_of(&e.key()).is_none_or(|t| !failed_taps.contains(t)))
        .collect();

    // 2. Trust settings (Homebrew ≥ 7 refuses to load untrusted third-party
    //    taps). Planned as well when Homebrew is not installed yet: a fresh
    //    installation is a current one.
    let has_brew = cx.env.has("brew");
    if !has_brew || Builtins::probe(cx.env).trust {
        let usable: Vec<&Entry> = plan
            .taps_usable
            .iter()
            .filter(|t| !failed_taps.contains(&t.key()))
            .collect();
        let store = has_brew.then(|| TrustStore::query(cx.env)).flatten();
        for cmd in trust_cmds(&usable, &formulae, store.as_ref()) {
            cx.try_exec(cmd)?;
        }
    }

    // 3. Formulae: one `brew install` for the plain ones, one command for
    //    each formula with options or a name Homebrew does not know.
    let (batch, single): (Vec<&Entry>, Vec<&Entry>) = formulae
        .iter()
        .copied()
        .partition(|e| install_args(e).is_empty() && !unavailable.contains(&e.key()));
    if !batch.is_empty() {
        let ok = cx.try_exec(install_batch_cmd(&batch))?;
        // `brew install` resolves every name before installing anything, so
        // one bad name (or a failed build) must not cost the others: retry
        // what is still missing one by one.
        if live
            && !ok
            && batch.len() > 1
            && let Some(now) = Installed::query(cx.env, false)
        {
            for e in batch.iter().filter(|e| !now.has_formula(&e.key())) {
                cx.try_exec(install_one_cmd(e))?;
            }
        }
    }
    for e in &single {
        cx.try_exec(install_one_cmd(e))?;
    }

    if !live {
        for e in &formulae {
            if let Some(cmd) = link_cmd(e) {
                cx.try_exec(cmd)?;
            }
        }
        return Ok(formulae
            .iter()
            .filter(|e| e.pin)
            .map(|e| e.name.clone())
            .collect());
    }

    // 4. Verify: find out exactly which taps / formulae are still missing.
    let Some(after) = Installed::query(cx.env, false) else {
        cx.warn("Failed to verify installed formulae (`brew list` failed); check with `brew list`");
        return Ok(formulae.iter().filter(|e| e.pin).map(|e| e.name.clone()).collect());
    };
    let failed_taps: Vec<String> = taps
        .iter()
        .filter(|t| !after.taps.contains(&t.to_lowercase()))
        .cloned()
        .collect();
    let mut failed: Vec<String> = plan
        .formulae_missing
        .iter()
        .map(Entry::key)
        .filter(|k| !after.has_formula(k))
        .collect();
    if !failed.is_empty() && !after.formulae.is_empty() {
        let (resolved, _) = resolve_installed(cx.env, &failed);
        failed.retain(|n| !resolved.iter().any(|(asked, _)| asked == n));
    }
    let added: Vec<String> = taps
        .iter()
        .filter(|t| !failed_taps.contains(t))
        .cloned()
        .collect();
    let installed: Vec<&Entry> = plan
        .formulae_missing
        .iter()
        .filter(|e| !failed.contains(&e.key()))
        .collect();
    if !added.is_empty() {
        let n = added.len();
        cx.done(format!(
            "Added {n} {}: {}",
            if n == 1 { "tap" } else { "taps" },
            added.join(", ")
        ));
    }
    if !installed.is_empty() {
        let names: Vec<String> = installed.iter().map(|e| e.name.clone()).collect();
        let n = names.len();
        cx.done(format!(
            "Installed {n} {}: {}",
            if n == 1 { "formula" } else { "formulae" },
            preview(&names, 40)
        ));
    }
    if !failed_taps.is_empty() {
        cx.failed(format!("Failed to add taps: {}", failed_taps.join(", ")));
    }
    if !failed.is_empty() {
        let n = failed.len();
        cx.failed(format!(
            "Failed to install {n} {}: {} (retry later with `brew install {}`)",
            if n == 1 { "formula" } else { "formulae" },
            failed.join(", "),
            failed.join(" ")
        ));
    }

    // 5. Link options of the formulae that are now installed.
    for e in &installed {
        if let Some(cmd) = link_cmd(e) {
            cx.try_exec(cmd)?;
        }
    }
    Ok(installed
        .iter()
        .filter(|e| e.pin)
        .map(|e| e.name.clone())
        .collect())
}

fn report_services(cx: &mut RestoreCx, state: &State, has_brew: bool) {
    if state.services.is_empty() {
        return;
    }
    let running: HashSet<String> = if has_brew && Builtins::probe(cx.env).services {
        cx.env
            .query_stdout(brew(["services", "list", "--json"]))
            .and_then(|s| parse_services(&s))
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.name.to_lowercase())
            .collect()
    } else {
        HashSet::new()
    };
    let todo: Vec<String> = state
        .services
        .iter()
        .filter(|s| !running.contains(&s.name.to_lowercase()))
        .map(|s| {
            let sudo = if s.root { "sudo " } else { "" };
            format!("{sudo}brew services start {}", s.name)
        })
        .collect();
    if todo.is_empty() {
        cx.skipped("All background services are already running");
        return;
    }
    let n = todo.len();
    cx.manual(format!(
        "{n} Homebrew background {} running on the source Mac (timepill never starts services automatically). Start if needed: {}",
        if n == 1 { "service was" } else { "services were" },
        todo.join("; ")
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::manifest::ItemRecord;
    use crate::runner::Output;
    use crate::runner::mock::MockRunner;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    // Fixtures mirror the formats observed with Homebrew 7.0 (names are made up).
    const DUMP: &str = r#"tap "acme/tools", "https://github.com/Acme/homebrew-tools.git", trusted: { casks: ["widget"] }
tap "fake/tap", trusted: true
# Clone of cat(1) with syntax highlighting
brew "bat"
# Polyglot runtime manager
brew "rtx"
brew "jq", pin: true
brew "postgresql@16", restart_service: :changed, link: false
brew "fake/tap/gizmo", trusted: true
cask "some-app"
mas "Some App", id: 123456789
vscode "some.extension"
"#;

    const INFO: &str = r#"{
  "formulae": [
    {"name": "bat", "full_name": "bat", "tap": "homebrew/core", "oldnames": [], "aliases": [],
     "versions": {"stable": "0.25.0", "head": null, "bottle": true},
     "installed": [{"version": "0.25.0", "used_options": [], "built_as_bottle": true, "poured_from_bottle": true,
                    "time": 1700000000, "runtime_dependencies": [], "installed_as_dependency": false, "installed_on_request": true}],
     "linked_keg": "0.25.0", "pinned": false, "outdated": false, "keg_only": false},
    {"name": "jq", "full_name": "jq", "tap": "homebrew/core", "oldnames": [], "aliases": [],
     "installed": [{"version": "1.7", "installed_on_request": true}, {"version": "1.7.1", "installed_on_request": true}],
     "linked_keg": "1.7.1", "pinned": true},
    {"name": "oniguruma", "full_name": "oniguruma", "tap": "homebrew/core",
     "installed": [{"version": "6.9.9", "installed_on_request": false}], "linked_keg": "6.9.9", "pinned": false},
    {"name": "gizmo", "full_name": "fake/tap/gizmo", "tap": "fake/tap", "oldnames": null, "aliases": null,
     "installed": [{"version": "2.0", "installed_on_request": true}], "linked_keg": null, "pinned": false}
  ],
  "casks": []
}"#;

    const TAP_INFO: &str = r#"[
  {"name": "acme/tools", "user": "acme", "repo": "tools", "path": "/opt/homebrew/Library/Taps/acme/homebrew-tools",
   "installed": true, "official": false, "formula_names": [], "cask_tokens": ["acme/tools/widget"], "command_files": [],
   "remote": "https://github.com/Acme/homebrew-tools.git", "custom_remote": true, "private": true,
   "HEAD": "abc", "last_commit": "2 days ago", "branch": "main", "trusted": true},
  {"name": "fake/tap", "user": "fake", "repo": "tap", "installed": true, "official": false,
   "remote": "https://github.com/fake/homebrew-tap", "custom_remote": false, "private": false}
]"#;

    const SERVICES: &str = r#"[
  {"name": "postgresql@16", "service_name": "homebrew.mxcl.postgresql@16", "running": true, "loaded": true,
   "schedulable": false, "pid": 4242, "exit_code": 0, "user": "someone", "status": "started",
   "file": "/Users/someone/Library/LaunchAgents/homebrew.mxcl.postgresql@16.plist", "registered": true},
  {"name": "dnsmasq", "running": true, "loaded": true, "pid": 99, "user": "root", "status": "started"},
  {"name": "redis", "running": false, "loaded": false, "pid": null, "exit_code": null, "user": null, "status": "none"}
]"#;

    fn fake_repo(with_builtins: bool) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let cmd = dir.path().join("Library/Homebrew/cmd");
        fs::create_dir_all(&cmd).unwrap();
        if with_builtins {
            fs::write(cmd.join("bundle.rb"), "# fake\n").unwrap();
            fs::write(cmd.join("services.rb"), "# fake\n").unwrap();
            fs::write(cmd.join("trust.rb"), "# fake\n").unwrap();
        }
        dir
    }

    fn backup_runner(repo: &Path) -> MockRunner {
        MockRunner::new()
            .with_program("brew")
            .respond(
                "brew --repository",
                Output::ok(format!("{}\n", repo.display())),
            )
            .respond("brew --version", Output::ok("Homebrew 7.0.21\n"))
            .respond("brew --prefix", Output::ok("/opt/homebrew\n"))
            .respond("brew info --json=v2 --installed", Output::ok(INFO))
            .respond("brew tap-info --json --installed", Output::ok(TAP_INFO))
            .respond("brew tap", Output::ok("acme/tools\nfake/tap\n"))
            .respond("brew bundle dump", Output::ok(DUMP))
            .respond("brew services list --json", Output::ok(SERVICES))
    }

    #[test]
    fn parses_brewfile_statements() {
        let text = format!(
            "{DUMP}brew 'single', args: [\"HEAD\"]\nbrew \"multi\", args: [\n  \"with-x\",\n]\nbrew \"homebrew/core/wget\" # trailing comment\nbrew \"bat\"\ntapper \"x/y\"\n"
        );
        let entries = parse_brewfile(&text);
        let names: Vec<(&str, Kind)> = entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
        assert_eq!(
            names,
            vec![
                ("acme/tools", Kind::Tap),
                ("fake/tap", Kind::Tap),
                ("bat", Kind::Brew),
                ("rtx", Kind::Brew),
                ("jq", Kind::Brew),
                ("postgresql@16", Kind::Brew),
                ("fake/tap/gizmo", Kind::Brew),
                ("single", Kind::Brew),
                ("multi", Kind::Brew),
                ("homebrew/core/wget", Kind::Brew),
            ]
        );
        assert_eq!(
            entries[0].remote.as_deref(),
            Some("https://github.com/Acme/homebrew-tools.git")
        );
        assert_eq!(entries[1].remote, None);
        assert!(entries[4].pin);
        assert!(!entries[2].pin);
        // Services are never (re)started by a restore.
        assert_eq!(entries[5].line, "brew \"postgresql@16\", link: false");
        assert_eq!(entries[8].line, "brew \"multi\", args: [\n  \"with-x\",\n]");
        assert_eq!(entries[9].key(), "wget");
        assert_eq!(tap_of("fake/tap/gizmo"), Some("fake/tap"));
        assert_eq!(tap_of("bat"), None);
    }

    #[test]
    fn select_keeps_descriptions_and_drops_other_types() {
        let (body, entries) = select_entries(DUMP);
        assert_eq!(entries.len(), 7);
        assert!(body.contains("# Clone of cat(1) with syntax highlighting\nbrew \"bat\"\n"));
        assert!(!body.contains("cask \""));
        assert!(!body.contains("mas "));
        assert!(!body.contains("vscode"));
        assert!(!body.contains("restart_service"));
    }

    #[test]
    fn parses_brew_json() {
        let info = parse_info(INFO).unwrap();
        assert_eq!(info.len(), 4);
        assert_eq!(info[1].version(), "1.7.1");
        assert!(info[1].pinned);
        assert!(!info[2].on_request());
        assert_eq!(info[3].full(), "fake/tap/gizmo");
        assert!(parse_info("not json").is_none());

        let taps = parse_tap_info(TAP_INFO).unwrap();
        assert_eq!(taps.len(), 2);
        assert!(taps[0].custom_remote && taps[0].private);

        let services = parse_services(SERVICES).unwrap();
        let names: Vec<(&str, bool)> = services.iter().map(|s| (s.name.as_str(), s.root)).collect();
        assert_eq!(names, vec![("postgresql@16", false), ("dnsmasq", true)]);
        assert_eq!(parse_services("[]").unwrap().len(), 0);

        let renames = installed_aliases(
            r#"{"formulae":[{"name":"mise","full_name":"mise","tap":"homebrew/core","oldnames":["rtx"],"aliases":[],
                "installed":[{"version":"2026.1.0","installed_on_request":true}]},
               {"name":"node","full_name":"node","oldnames":[],"aliases":["nodejs"],"installed":[]}]}"#,
        );
        assert_eq!(renames.get("rtx").map(String::as_str), Some("mise"));
        assert!(!renames.contains_key("nodejs"));
    }

    #[test]
    fn backup_writes_brewfile_and_state() {
        let repo = fake_repo(true);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(backup_runner(repo.path()));
        let env = testing::env(home.path(), runner.clone());
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Formulae, &env, snap.path()).unwrap();

        assert_eq!(
            record.artifacts,
            vec![BREWFILE.to_string(), STATE_FILE.to_string()]
        );
        assert_eq!(
            record.summary,
            "5 formulae, 2 taps, 1 pinned, 2 running services"
        );
        let brewfile = fs::read_to_string(snap.path().join(BREWFILE)).unwrap();
        assert!(brewfile.starts_with("# timepill"));
        assert!(brewfile.contains("brew \"jq\", pin: true\n"));
        assert!(
            !brewfile.contains("cask \"")
                && !brewfile.contains("vscode")
                && !brewfile.contains("restart_service")
        );

        let state: State =
            serde_json::from_str(&fs::read_to_string(snap.path().join(STATE_FILE)).unwrap())
                .unwrap();
        assert_eq!(state.brew_version, "7.0.21");
        let jq = state.formulae.iter().find(|f| f.name == "jq").unwrap();
        assert!(jq.pinned);
        assert_eq!(jq.version, "1.7.1");
        let gizmo = state.formulae.iter().find(|f| f.name == "gizmo").unwrap();
        assert_eq!(
            (gizmo.full_name.as_str(), gizmo.tap.as_str()),
            ("fake/tap/gizmo", "fake/tap")
        );
        assert!(state.taps[0].private && state.taps[0].custom_remote);
        assert_eq!(state.services.len(), 2);
        // Service files / user names are not stored.
        let json = fs::read_to_string(snap.path().join(STATE_FILE)).unwrap();
        assert!(!json.contains("someone") && !json.contains("LaunchAgents"));
        assert!(
            runner
                .calls()
                .iter()
                .any(|c| c == "brew bundle dump --file=- --tap --formula --no-restart")
        );
    }

    #[test]
    fn backup_without_builtin_bundle_never_runs_it() {
        let repo = fake_repo(false);
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(backup_runner(repo.path()));
        let env = testing::env(home.path(), runner.clone());
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Formulae, &env, snap.path()).unwrap();

        let calls = runner.calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("brew bundle") || c.starts_with("brew services")),
            "{calls:?}"
        );
        let brewfile = fs::read_to_string(snap.path().join(BREWFILE)).unwrap();
        // On-request formulae only (oniguruma is a dependency), taps with custom remotes.
        assert!(
            brewfile
                .contains("tap \"acme/tools\", \"https://github.com/Acme/homebrew-tools.git\"\n")
        );
        assert!(brewfile.contains("tap \"fake/tap\"\n"));
        assert!(brewfile.contains("brew \"jq\", pin: true\n"));
        assert!(brewfile.contains("brew \"fake/tap/gizmo\"\n"));
        assert!(!brewfile.contains("oniguruma"));
        assert_eq!(record.summary, "3 formulae, 2 taps, 1 pinned");
        assert_eq!(record.warnings.len(), 1);
    }

    #[test]
    fn backup_without_brew_is_empty() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner.clone());
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Formulae, &env, snap.path()).unwrap();
        assert!(!record.has_content());
        assert!(runner.calls().is_empty());
    }

    /// Snapshot directory with the artifacts of a backup made from the fixtures.
    fn snapshot() -> (tempfile::TempDir, ItemRecord) {
        let repo = fake_repo(true);
        let home = tempfile::tempdir().unwrap();
        let env = testing::env(home.path(), Arc::new(backup_runner(repo.path())));
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Formulae, &env, snap.path()).unwrap();
        (snap, record)
    }

    #[test]
    fn restore_installs_only_missing() {
        let (snap, record) = snapshot();
        let repo = fake_repo(true);
        let home = tempfile::tempdir().unwrap();
        // bat, jq (unpinned) and mise (formerly rtx) are installed; fake/tap is tapped.
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond("brew --repository", Output::ok(format!("{}\n", repo.path().display())))
                .respond("brew tap", Output::ok("fake/tap\n"))
                .respond("brew list --formula --full-name -1", Output::ok("bat\njq\nmise\noniguruma\n"))
                .respond("brew list --pinned --formula", Output::ok(""))
                .respond(
                    "brew info --json=v2 --formula",
                    Output::ok(
                        r#"{"formulae":[{"name":"mise","full_name":"mise","tap":"homebrew/core","oldnames":["rtx"],
                        "aliases":[],"installed":[{"version":"2026.1.0","installed_on_request":true}]},
                        {"name":"postgresql@16","full_name":"postgresql@16","oldnames":[],"aliases":[],"installed":[]}],"casks":[]}"#,
                    ),
                )
                .respond("brew pin", Output::ok(""))
                .respond("brew services list --json", Output::ok("[]")),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Formulae, &env, snap.path(), &record, false).unwrap();

        // Explicit commands only: the tap first, then trust, then the formulae.
        // acme/tools could not be added (the mock installs nothing), so its
        // trust entries are skipped.
        assert_eq!(
            runner.interactive_calls(),
            vec![
                "brew tap acme/tools https://github.com/Acme/homebrew-tools.git",
                "brew trust --tap fake/tap",
                "brew trust --formula fake/tap/gizmo",
                "brew install --formula fake/tap/gizmo",
                "brew install --formula postgresql@16 --skip-link",
            ]
        );
        assert_no_bundle_install(&runner);
        // The rename was detected, the formula is not reinstalled.
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.contains("rtx (installed as mise)")),
            "{:?}",
            report.skipped
        );
        // jq is installed but lost its pin.
        assert!(runner.calls().iter().any(|c| c == "brew pin jq"));
        // The mock never installs anything: the verification names what is still missing.
        assert!(
            report.failed.iter().any(|f| f.contains("acme/tools")),
            "{:?}",
            report.failed
        );
        let failed = report
            .failed
            .iter()
            .find(|f| f.contains("Failed to install"))
            .unwrap();
        assert!(failed.contains("postgresql@16") && failed.contains("fake/tap/gizmo"));
        assert!(!failed.contains("bat") && !failed.contains("rtx"));
        // Services are only a hint.
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("brew services start postgresql@16")
                    && m.contains("sudo brew services start dnsmasq"))
        );
        // Private tap hint.
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("acme/tools") && n.contains("private"))
        );
        // Command failures are summarised by the verification, not reported twice.
        assert_eq!(report.failed.len(), 2, "{:?}", report.failed);
    }

    /// No `brew bundle install` (captured or interactive) and every changing
    /// command runs without prompts and without any cleanup.
    fn assert_no_bundle_install(runner: &MockRunner) {
        let all: Vec<String> = runner
            .calls()
            .into_iter()
            .chain(runner.interactive_calls())
            .collect();
        assert!(
            !all.iter().any(|c| c.starts_with("brew bundle install")),
            "{all:?}"
        );
        for cmd in runner.interactive_commands() {
            let env = |k: &str| {
                cmd.envs
                    .iter()
                    .rev()
                    .find(|(key, _)| key == k)
                    .map(|(_, v)| v.as_str())
            };
            let line = cmd.display();
            assert_eq!(env("HOMEBREW_NO_INSTALL_CLEANUP"), Some("1"), "{line}");
            assert_eq!(env("HOMEBREW_NO_ASK"), Some("1"), "{line}");
            assert_eq!(env("HOMEBREW_BUNDLE_INSTALL_CLEANUP"), Some(""), "{line}");
            assert_eq!(
                env("HOMEBREW_BUNDLE_FORCE_INSTALL_CLEANUP"),
                Some(""),
                "{line}"
            );
            assert_eq!(cmd.timeout, None, "{line}");
        }
    }

    /// Regression (brew.env cleanup): a restore never runs `brew bundle
    /// install`, so a `HOMEBREW_BUNDLE_FORCE_INSTALL_CLEANUP=1` in brew.env —
    /// which overrides the process environment — can't make Homebrew
    /// uninstall what a filtered Brewfile leaves out. A failed shared install
    /// is retried formula by formula.
    #[test]
    fn restore_uses_explicit_commands_and_retries_one_by_one() {
        let (snap, record) = snapshot();
        let repo = fake_repo(true);
        let home = tempfile::tempdir().unwrap();
        // Both taps exist, no formula is installed, the shared install fails.
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond(
                    "brew --repository",
                    Output::ok(format!("{}\n", repo.path().display())),
                )
                .respond("brew tap", Output::ok("acme/tools\nfake/tap\n"))
                .respond("brew list --formula --full-name -1", Output::ok(""))
                .respond("brew list --pinned --formula", Output::ok(""))
                .respond("brew services list --json", Output::ok("[]"))
                .respond_interactive("brew install --formula bat rtx jq fake/tap/gizmo", 1),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Formulae, &env, snap.path(), &record, false).unwrap();

        assert_eq!(
            runner.interactive_calls(),
            vec![
                "brew trust --cask acme/tools/widget",
                "brew trust --tap fake/tap",
                "brew trust --formula fake/tap/gizmo",
                "brew install --formula bat rtx jq fake/tap/gizmo",
                "brew install --formula bat",
                "brew install --formula rtx",
                "brew install --formula jq",
                "brew install --formula fake/tap/gizmo",
                "brew install --formula postgresql@16 --skip-link",
            ]
        );
        assert_no_bundle_install(&runner);
        // Nothing got installed (mock): no pin of a missing keg is attempted.
        assert!(!runner.calls().iter().any(|c| c.starts_with("brew pin")));
        assert!(
            report
                .failed
                .iter()
                .any(|f| f.starts_with("Failed to install 5 formulae")),
            "{:?}",
            report.failed
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("brew install --formula bat rtx"))
        );
    }

    /// The success path: what got installed is reported, linked and pinned.
    #[test]
    fn installed_formulae_get_their_link_and_pin() {
        use crate::engine::rollback::Rollback;
        let entries = parse_brewfile("brew \"llvm\", link: true, pin: true\nbrew \"bat\"\n");
        let plan = Plan::compute(
            &entries,
            &Installed {
                full_names: true,
                ..Default::default()
            },
        );
        let home = tempfile::tempdir().unwrap();
        // After the install, `brew list` reports both formulae.
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond(
                    "brew list --formula --full-name -1",
                    Output::ok("bat\nllvm\n"),
                )
                .respond("brew tap", Output::ok("")),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let record = ItemRecord::new(ITEM_ID, Group::Homebrew, "Homebrew");
        let mut rollback = Rollback::disabled();
        let mut cx = RestoreCx::new(
            &env,
            home.path().to_path_buf(),
            &record,
            String::new(),
            false,
            true,
            &mut rollback,
        );
        let pins = install_missing(&mut cx, &plan, &[]).unwrap();
        assert_eq!(pins, vec!["llvm"]);
        assert_eq!(
            runner.interactive_calls(),
            vec!["brew install --formula llvm bat", "brew link --force llvm"]
        );
        assert!(
            cx.report
                .done
                .iter()
                .any(|d| d.starts_with("Installed 2 formulae")),
            "{:?}",
            cx.report.done
        );
        assert!(cx.report.failed.is_empty() && cx.report.warnings.is_empty());
        assert_no_bundle_install(&runner);
    }

    #[test]
    fn options_become_command_arguments() {
        let text = r#"tap "acme/tools", "https://example.com/acme/homebrew-tools.git", trusted: { formulae: ["acme/tools/x"], casks: ["widget", "gadget"], commands: ["cmd"] }
brew "llvm", link: true
brew "vim", link: false
brew "neovim", args: ["HEAD", "with-x"] # comment: link: true
brew "acme/tools/x", trusted: true, :pin => true
brew "multi", args: [
  "HEAD", # args: ["nope"]
], link: :overwrite
"#;
        let entries = parse_brewfile(text);
        let by = |name: &str| entries.iter().find(|e| e.name == name).unwrap();
        let tap = by("acme/tools");
        assert_eq!(tap.trusted.formulae, vec!["x"]);
        assert_eq!(tap.trusted.casks, vec!["widget", "gadget"]);
        assert_eq!(tap.trusted.commands, vec!["cmd"]);
        assert!(!tap.trusted.all && tap.args.is_empty() && tap.link.is_none());
        assert_eq!(
            tap_cmd(tap).display(),
            "brew tap acme/tools https://example.com/acme/homebrew-tools.git"
        );
        let x = by("acme/tools/x");
        assert!(x.trusted.all && x.pin);
        let trust: Vec<String> = trust_cmds(&[tap], &[x, by("llvm")], None)
            .iter()
            .map(Cmd::display)
            .collect();
        assert_eq!(
            trust,
            vec![
                "brew trust --formula acme/tools/x",
                "brew trust --cask acme/tools/widget acme/tools/gadget",
                "brew trust --command acme/tools/cmd",
                "brew trust --formula acme/tools/x",
            ]
        );

        // Already trusted entries are left out (a tap with a custom remote is
        // trusted by URL, so its name entry doesn't count).
        let store: TrustStore = serde_json::from_str(
            r#"{"taps": ["fake/tap", "acme/tools"], "formulae": ["ACME/tools/x"], "casks": ["acme/tools/widget"], "commands": []}"#,
        )
        .unwrap();
        let fake = parse_brewfile(
            "tap \"fake/tap\", trusted: true\ntap \"acme/custom\", \"https://example.com/x.git\", trusted: true\n",
        );
        let taps: Vec<&Entry> = std::iter::once(tap).chain(&fake).collect();
        let trust: Vec<String> = trust_cmds(&taps, &[x], Some(&store))
            .iter()
            .map(Cmd::display)
            .collect();
        assert_eq!(
            trust,
            vec![
                "brew trust --cask acme/tools/gadget",
                "brew trust --command acme/tools/cmd",
                "brew trust --tap acme/custom",
            ]
        );

        assert_eq!(by("llvm").link, Some(Link::Yes));
        assert!(install_args(by("llvm")).is_empty());
        assert_eq!(
            link_cmd(by("llvm")).unwrap().display(),
            "brew link --force llvm"
        );
        assert_eq!(
            install_one_cmd(by("vim")).display(),
            "brew install --formula vim --skip-link"
        );
        assert!(link_cmd(by("vim")).is_none());
        // Comments are not options.
        let neovim = by("neovim");
        assert_eq!(neovim.link, None);
        assert_eq!(
            install_one_cmd(neovim).display(),
            "brew install --formula neovim --HEAD --with-x"
        );
        let multi = by("multi");
        assert_eq!(multi.args, vec!["HEAD"]);
        assert_eq!(
            link_cmd(multi).unwrap().display(),
            "brew link --force --overwrite multi"
        );
        assert_eq!(
            install_batch_cmd(&[by("llvm"), x]).display(),
            "brew install --formula llvm acme/tools/x"
        );
        // Names that would be read as options are rejected.
        assert!(parse_brewfile("brew \"--force\"\n").is_empty());
    }

    #[test]
    fn plan_contains_only_the_difference() {
        let entries = parse_brewfile(DUMP);
        let current = Installed {
            taps: ["fake/tap".to_string()].into(),
            formulae: ["bat".to_string(), "jq".to_string()].into(),
            full_names: true,
            pinned: ["jq".to_string()].into(),
        };
        let plan = Plan::compute(&entries, &current);
        assert!(plan.pin.is_empty());
        assert_eq!(plan.taps_present, vec!["fake/tap"]);
        let missing: Vec<&str> = plan
            .formulae_missing
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(missing, vec!["rtx", "postgresql@16", "fake/tap/gizmo"]);
        let taps: Vec<&str> = plan.taps_missing.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(taps, vec!["acme/tools"]);
        // Trust options of every usable tap (present or missing) apply.
        let usable: Vec<&Entry> = plan.taps_usable.iter().collect();
        let formulae: Vec<&Entry> = plan.formulae_missing.iter().collect();
        let trust: Vec<String> = trust_cmds(&usable, &formulae, None)
            .iter()
            .map(Cmd::display)
            .collect();
        assert_eq!(
            trust,
            vec![
                "brew trust --cask acme/tools/widget",
                "brew trust --tap fake/tap",
                "brew trust --formula fake/tap/gizmo",
            ]
        );
        assert!(
            !plan
                .formulae_missing
                .iter()
                .any(|e| e.line.contains("restart_service"))
        );
        // Everything installed → nothing to do.
        let all = Installed {
            taps: ["acme/tools".to_string(), "fake/tap".to_string()].into(),
            formulae: ["bat", "rtx", "jq", "postgresql@16", "fake/tap/gizmo"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            full_names: true,
            pinned: ["jq".to_string()].into(),
        };
        assert!(!Plan::compute(&entries, &all).has_work());
    }

    #[test]
    fn restore_is_noop_when_everything_is_installed() {
        let (snap, record) = snapshot();
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond("brew tap", Output::ok("acme/tools\nfake/tap\n"))
                .respond(
                    "brew list --formula --full-name -1",
                    Output::ok("bat\nrtx\njq\npostgresql@16\nfake/tap/gizmo\n"),
                )
                .respond("brew list --pinned --formula", Output::ok("jq\n"))
                .respond("brew --repository", Output::fail(1, "")),
        );
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Formulae, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert!(report.done.is_empty() && report.failed.is_empty() && report.planned.is_empty());
        assert!(report.skipped.iter().any(|s| s.contains("already installed")));
        assert!(
            !runner
                .calls()
                .iter()
                .any(|c| c.starts_with("brew info") || c.starts_with("brew pin"))
        );
    }

    // Installs never upgrade what is already there (an old name that
    // resolves to an installed formula, a failed `brew info`, …).
    #[test]
    fn install_commands_never_upgrade() {
        let cmd = brew_change(["install", "--formula", "rtx"]);
        assert!(
            cmd.envs.iter().any(|(k, v)| k == "HOMEBREW_NO_INSTALL_UPGRADE" && v == "1"),
            "{:?}",
            cmd.envs
        );
    }

    // When Homebrew can't list its formulae nothing is installed: guessing
    // "everything is missing" would reinstall or upgrade the lot.
    #[test]
    fn listing_failure_installs_nothing() {
        let (snap, record) = snapshot();
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new().with_program("brew"));
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Formulae, &env, snap.path(), &record, false).unwrap();
        assert!(runner.interactive_calls().is_empty(), "{:?}", runner.interactive_calls());
        assert!(
            report.manual.iter().any(|m| m.contains("`brew list` failed")),
            "{:?}",
            report.manual
        );
    }

    #[test]
    fn sandbox_without_brew_plans_installer_and_runs_nothing() {
        let (snap, record) = snapshot();
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner.clone());
        let report = testing::restore(&Formulae, &env, snap.path(), &record, false).unwrap();
        // M3: later items plan against the Homebrew / formulae planned here.
        assert!(env.tool_planned("brew"));
        assert!(env.tool_planned("jq") && env.tool_planned("postgresql"));

        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
        assert!(runner.interactive_calls().is_empty());
        assert!(
            report.planned[0].starts_with("Run /bin/bash -c "),
            "{:?}",
            report.planned
        );
        assert!(
            report.planned[0]
                .contains("https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh")
        );
        assert!(
            report
                .planned
                .iter()
                .any(|p| p.starts_with("Add 2 taps"))
        );
        assert!(
            report
                .planned
                .iter()
                .any(|p| p.starts_with("Install 5 formulae"))
        );
        // The plan lists every command a live run would execute.
        let commands: Vec<&str> = report
            .planned
            .iter()
            .filter_map(|p| p.strip_prefix("Run brew "))
            .collect();
        assert_eq!(
            commands,
            vec![
                "tap acme/tools https://github.com/Acme/homebrew-tools.git",
                "tap fake/tap",
                "trust --cask acme/tools/widget",
                "trust --tap fake/tap",
                "trust --formula fake/tap/gizmo",
                "install --formula bat rtx jq fake/tap/gizmo",
                "install --formula postgresql@16 --skip-link",
                "pin jq",
            ]
        );
        assert!(report.notes.iter().any(|n| n.contains("brew shellenv")));
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("brew services start"))
        );
        assert!(report.done.is_empty() && report.failed.is_empty());
    }

    #[test]
    fn live_installer_failure_becomes_manual_step() {
        let (snap, record) = snapshot();
        let home = tempfile::tempdir().unwrap();
        // The mock "installs" Homebrew, but brew still can't be found afterwards.
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = testing::restore(&Formulae, &env, snap.path(), &record, false).unwrap();
        let interactive = runner.interactive_calls();
        assert_eq!(interactive.len(), 1);
        assert!(interactive[0].starts_with("/bin/bash -c "));
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("Homebrew installation did not finish"))
        );
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn redacted_tap_remote_becomes_manual() {
        let text = format!(
            "tap \"corp/private\", \"https://bot:{REDACTED}@git.example.com/corp/homebrew-private.git\"\nbrew \"corp/private/tool\"\nbrew \"bat\"\n"
        );
        let entries = parse_brewfile(&text);
        let plan = Plan::compute(
            &entries,
            &Installed {
                full_names: true,
                ..Default::default()
            },
        );
        assert_eq!(plan.taps_blocked.len(), 1);
        assert!(plan.taps_missing.is_empty() && plan.taps_usable.is_empty());
        assert_eq!(plan.formulae_blocked, vec!["corp/private/tool"]);
        let missing: Vec<&str> = plan
            .formulae_missing
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(missing, vec!["bat"]);
        let usable: Vec<&Entry> = plan.taps_usable.iter().collect();
        let commands: Vec<String> = plan
            .taps_missing
            .iter()
            .map(tap_cmd)
            .chain(trust_cmds(
                &usable,
                &plan.formulae_missing.iter().collect::<Vec<_>>(),
                None,
            ))
            .chain(std::iter::once(install_batch_cmd(
                &plan.formulae_missing.iter().collect::<Vec<_>>(),
            )))
            .map(|c| c.display())
            .collect();
        assert!(
            !commands.iter().any(|c| c.contains(REDACTED)),
            "{commands:?}"
        );
    }

    #[test]
    fn unavailable_formulae_are_retried_without_them() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .respond(
                    "brew info --json=v2 --formula gone rtx",
                    Output::fail(1, "Error: No available formula with the name \"gone\".\n"),
                )
                .respond(
                    "brew info --json=v2 --formula rtx",
                    Output::ok(
                        r#"{"formulae":[{"name":"mise","full_name":"mise","oldnames":["rtx"],"aliases":[],
                        "installed":[{"version":"1"}]}]}"#,
                    ),
                ),
        );
        let env = testing::env(home.path(), runner);
        let (resolved, unavailable) =
            resolve_installed(&env, &["gone".into(), "rtx".into(), "x/y/z".into()]);
        assert_eq!(resolved, vec![("rtx".to_string(), "mise".to_string())]);
        assert_eq!(unavailable, vec!["gone"]);
    }

    #[test]
    fn detect_counts_formulae_and_taps() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond(
                    "brew list --installed-on-request --formula -1",
                    Output::ok("bat\njq\nfake/tap/gizmo\n"),
                )
                .respond("brew tap", Output::ok("fake/tap\nhomebrew/core\n")),
        );
        let det = Formulae.detect(&testing::env(home.path(), runner));
        assert!(det.present);
        assert_eq!(det.summary, "3 formulae, 1 tap");
        let det = Formulae.detect(&testing::env(home.path(), Arc::new(MockRunner::new())));
        assert!(!det.present);
        assert_eq!(det.summary, "Homebrew not installed");
    }
}
