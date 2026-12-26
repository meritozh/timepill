//! Privacy protection.
//!
//! timepill works on an *allowlist* basis: only paths explicitly listed in the
//! catalog (or by a module) are ever read. On top of that, this module applies
//! defence in depth:
//!
//! 1. a global path deny-list (keys, credentials, histories, caches, databases…)
//!    that no catalog entry can override,
//! 2. secret scrubbing of every text file / generated artifact (API keys,
//!    tokens, passwords, URL credentials, …): the secret value is replaced with
//!    [`REDACTED`] and the location recorded in the manifest,
//! 3. files containing private key blocks are skipped entirely,
//! 4. a key-name deny-list for macOS preference domains (recent items,
//!    histories, window positions, licences, accounts…).

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;

use crate::manifest::Redaction;

/// Placeholder written in place of a scrubbed secret.
pub const REDACTED: &str = "<timepill:redacted>";

/// What an unresolved placeholder becomes in shell startup files and scripts
/// on restore (see `context::RestoreCx::restore_file`): `<timepill:redacted>`
/// would parse as redirections. Scrubbing leaves it alone, so a backup of a
/// restored file keeps one placeholder per secret.
pub const SHELL_PLACEHOLDER: &str = "TIMEPILL_REDACTED_PLEASE_FILL_IN";

/// Default maximum size of a single backed-up file.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 1024 * 1024;

/// Credential files (relative to `$HOME`, case-insensitive): never backed up,
/// except by items that are explicitly about them (the SSH item reads
/// `~/.ssh`, see [`PrivacyFilter::path_denied_trusted`]).
pub const CREDENTIAL_PATHS: &[&str] = &[
    ".ssh/**",
    ".gnupg/**",
    ".aws/**",
    ".azure/**",
    ".kube/**",
    ".docker/**",
    ".password-store/**",
    ".terraform.d/**",
    ".config/gcloud/**",
    ".config/gh/hosts.yml",
    ".config/hub",
    ".config/git/credentials",
    ".config/op/**",
    ".config/raycast/**",
    ".netrc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".pypirc",
    ".vault-token",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    "Library/Keychains/**",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.keychain",
    "**/*.keychain-db",
    "**/*.kdbx",
    "**/*.gpg",
    "**/*.pgp",
    "**/*.ovpn",
    "**/*.mobileprovision",
    "**/id_rsa*",
    "**/id_dsa*",
    "**/id_ecdsa*",
    "**/id_ed25519*",
    "**/known_hosts*",
    "**/authorized_keys*",
    "**/*credential*",
    "**/*creds*",
    "**/*secret*",
    "**/*token*",
    "**/*password*",
    "**/*passwd*",
    "**/auth.json",
    "**/.env",
    "**/.env.*",
    "**/*.env",
    "**/.envrc",
];

/// Private data (relative to `$HOME`, case-insensitive) that is never backed
/// up by any item: histories, sessions, chats, mail, browser data, caches,
/// databases.
pub const PRIVATE_PATHS: &[&str] = &[
    // --- personal data & accounts ---
    ".claude.json*",
    ".claude/projects/**",
    ".claude/todos/**",
    ".claude/shell-snapshots/**",
    ".claude/statsig/**",
    ".codex/sessions/**",
    "Library/Cookies/**",
    "Library/Mail/**",
    "Library/Messages/**",
    "Library/Safari/**",
    "Library/Containers/**",
    "Library/Group Containers/**",
    "Library/Accounts/**",
    // --- histories, sessions & personal state ---
    "**/*history*",
    "**/*_hist",
    "**/.lesshst",
    "**/.viminfo",
    "**/*.viminfo",
    "**/.netrwhist",
    "**/shada/**",
    "**/*.shada",
    "**/fish_variables",
    ".zsh_sessions/**",
    ".bash_sessions/**",
    "**/.zcompdump*",
    ".z",
    "**/zoxide/**",
    ".local/state/**",
    "**/sessions/**",
    "**/*.session",
    "**/session*.json",
    "**/Cookies",
    "**/Cookies-journal",
    "**/Local Storage/**",
    "**/Session Storage/**",
    "**/IndexedDB/**",
    "**/workspaceStorage/**",
    "**/globalStorage/**",
    "**/User/History/**",
    // --- databases, logs, caches & junk ---
    "**/*.sqlite",
    "**/*.sqlite3",
    "**/*.sqlite-*",
    "**/*.db",
    "**/*.db-*",
    "**/*.log",
    "**/logs/**",
    "**/*cache*/**",
    "**/*.cache",
    "**/Crashpad/**",
    "**/tmp/**",
    "**/*.tmp",
    "**/*.swp",
    "**/*.swo",
    "**/undo/**",
    "**/swap/**",
    "**/.DS_Store",
    "**/node_modules/**",
    "**/.git/**",
    "**/__pycache__/**",
    "**/*.pyc",
];

/// Top-level preference keys matching this (case-insensitive) pattern are
/// dropped when a domain is exported with `all_keys` or a glob key selector.
const KEY_DENY: &str = r"(?i)(recent|histor|\bmru\b|lastused|last[ _-]?(opened|session|launch|visited|directory|folder|path|file|check|update)|nsnav|nswindow|window ?frame|nssplitview|nstableview|nsoutlineview|bookmark ?data|securitybookmark|licen[cs]e|serial|registration|regcode|activation|session|account|e-?mail|username|user ?id|\buuid|device ?id|SULast|SUHasLaunched|SUFeed|crash|telemetry|analytics|install ?date|first ?launch|launch ?count)";
/// Preference key names of secrets, dropped only when redacting.
const KEY_DENY_SECRET: &str = r"(?i)(token|secret|passw|credential|cookie|api[_ -]?key|\bauth)";

/// Credential key names (`OPENAI_API_KEY`, `db_password`, `smtppass`,
/// `SECRET_KEY_BASE`, `API_KEY_2`…), used case-insensitively.
const CREDENTIAL_KEY: &str = r"[A-Za-z0-9_.\-]*(?:api[_.\-]?key|apikey|access[_.\-]?key|secret|token|passw(?:or)?d|passwd|passphrase|smtppass|[_.\-]pwd|credential|auth[_.\-]?key|private[_.\-]?key|session[_.\-]?key|account[_.\-]?key|licen[cs]e[_.\-]?key)(?:s|[_.\-]?(?:id|key|value|str|string))?(?:[_.\-]?\d+|[_.\-](?:base|prod|production|dev|development|staging|stage|test|testing|live|local|old|new|backup|alt|primary|secondary))?";

/// Env-style names ending in `_KEY` (`OPENAI_KEY`, `SIGNING_KEY`), used
/// case-sensitively. Weaker evidence: only random-looking values count.
const ENV_KEY: &str = r"[A-Z][A-Z0-9_]*_KEY";

/// Separator and value of a `key = value` / `"key": "value"` pair. Quoted
/// values are captured up to the closing quote (`tq`, `tq2`, `dq`, `sq`), bare
/// ones up to the next delimiter (`secret`); Cargo's `KEY = { value = "…" }`
/// form is looked through.
const VALUE: &str = r#"(?P<kq>["']?)(?P<pre>\s*)(?P<sep>:=|=|:)(?P<post>\s*)(?:\{\s*(?i:value)\s*=\s*)?(?:"""(?P<tq>[^"]*)"""|'''(?P<tq2>[^']*)'''|"(?P<dq>(?:[^"\\]|\\.)*)"|'(?P<sq>[^']*)'|(?P<q>["']?)(?P<secret>[^\s"'`,;#}\]\)][^\s"'`,;}\]\)]*))"#;

/// fish/csh/launchctl `set [-gx|--export …] NAME value` prefix.
const SHELL_SET: &str = r"\b(?:set\s+(?:--?[a-z]+\s+)*|setenv\s+|launchctl\s+setenv\s+)";

/// Value of a shell-set command.
const SHELL_VALUE: &str =
    r#"(?:"(?P<dq>(?:[^"\\]|\\.)*)"|'(?P<sq>[^']*)'|["']?(?P<secret>[^\s"']+))"#;

/// Secret-named CLI flags (`--api-key`, `--brave-api-key`, `--auth-token`).
const FLAG_NAME: &str = r"--(?P<key>[a-z0-9_-]*(?:api[-_]?key|token|secret|password|passwd|auth[-_]?key))";

/// Upper bound on the continuation lines of one multi-line value.
const MAX_BLOCK_LINES: usize = 200;

/// Capture groups that hold a quoted value.
const QUOTED_GROUPS: [&str; 4] = ["tq", "tq2", "dq", "sq"];

struct SecretRule {
    kind: &'static str,
    re: Regex,
    /// Generic rules match on key names; the value must additionally look like
    /// a secret (not a variable reference, path, number, boolean…).
    generic: bool,
    /// Weak key names (`OPENAI_KEY`, `--api-key value`, `?key=`): only
    /// random-looking values count.
    random_only: bool,
}

/// How aggressively key-name based (generic) rules are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubMode {
    /// Configuration files and generated artifacts: every rule applies.
    Config,
    /// Prose (Markdown docs, agent instructions): key-name based rules only
    /// redact random-looking values (and long mixed passwords), so
    /// `password=your-password` examples in documentation survive.
    Prose,
}

impl ScrubMode {
    /// Pick the mode from a file name.
    pub fn for_path(path: &Path) -> ScrubMode {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "md" | "markdown" | "mdx" | "rst" | "adoc") {
            ScrubMode::Prose
        } else {
            ScrubMode::Config
        }
    }
}

/// Result of scrubbing a text.
#[derive(Debug, Clone, Default)]
pub struct Scrubbed {
    pub text: String,
    pub redactions: Vec<Redaction>,
    /// The text contains a private key block; the file must not be stored at all.
    pub private_key: bool,
}

/// State carried from one line to the next while scrubbing a text.
enum Carry {
    None,
    /// The previous line ended with a secret-named CLI flag (`"--api-key",`
    /// in a pretty-printed argument array): its value is on this line.
    Flag,
    /// Inside a multi-line value of a credential key.
    Block(Block),
}

struct Block {
    end: BlockEnd,
    /// Indentation (in chars) of the key.
    indent: usize,
    key: String,
    random_only: bool,
    lines: usize,
}

#[derive(Clone, Copy)]
enum BlockEnd {
    /// TOML `"""` / `'''` string: up to the closing delimiter.
    Delim(&'static str),
    /// YAML `|` / `>` block scalar: while lines are indented deeper than the key.
    Indent,
    /// YAML `key:` continued by deeper-indented token lines (base64, PEM-like).
    Plain,
}

pub struct PrivacyFilter {
    private_deny: GlobSet,
    private_patterns: Vec<String>,
    credential_deny: GlobSet,
    credential_patterns: Vec<String>,
    /// Replace secrets in file contents / artifacts with [`REDACTED`]
    /// (`privacy.redact_secrets`). Off: backups keep them verbatim (meant for
    /// a private Git repository); credential *files* stay excluded either way.
    redact: bool,
    rules: Vec<SecretRule>,
    private_key: Regex,
    key_deny: Regex,
    key_deny_secret: Regex,
    /// Rest of a bare value written as several words (`smtppass = abcd efgh`).
    /// Text before a key that makes it a shell alias / fish abbreviation name.
    alias_def: Regex,
    word_tail: Regex,
    /// A line ending with a secret-named CLI flag.
    flag_line: Regex,
    /// A line holding just one array element / list item.
    flag_value: Regex,
    /// A credential key opening a multi-line value.
    block_open: Regex,
    /// A continuation line of a plain multi-line value.
    plain_line: Regex,
    max_file_size: u64,
}

impl PrivacyFilter {
    /// Build the filter with the built-in rules plus user supplied extra deny globs.
    pub fn new(extra_deny: &[String]) -> Result<Self> {
        let globs = |patterns: &mut dyn Iterator<Item = String>| -> Result<(GlobSet, Vec<String>)> {
            let mut builder = GlobSetBuilder::new();
            let mut names = Vec::new();
            for pat in patterns {
                let pat = pat.trim_start_matches("~/").to_string();
                let glob = GlobBuilder::new(&pat)
                    .case_insensitive(true)
                    .literal_separator(true)
                    .build()
                    .with_context(|| format!("Invalid privacy exclude pattern: {pat}"))?;
                builder.add(glob);
                names.push(pat);
            }
            Ok((builder.build()?, names))
        };
        // User excludes count as private data: no item may override them.
        let (private_deny, private_patterns) = globs(
            &mut PRIVATE_PATHS
                .iter()
                .map(|s| s.to_string())
                .chain(extra_deny.iter().cloned()),
        )?;
        let (credential_deny, credential_patterns) =
            globs(&mut CREDENTIAL_PATHS.iter().map(|s| s.to_string()))?;
        let rx = |s: &str| Regex::new(s).expect("built-in regex");
        let rule = |kind: &'static str, generic: bool, random_only: bool, re: &str| SecretRule {
            kind,
            generic,
            random_only,
            re: rx(re),
        };
        let rules = vec![
            rule(
                "github-token",
                false,
                false,
                r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})",
            ),
            rule(
                "api-key(sk-)",
                false,
                false,
                r"\bsk-[A-Za-z0-9][A-Za-z0-9_\-]{19,}",
            ),
            rule(
                "slack-token",
                false,
                false,
                r"\bxox[abposr]-[A-Za-z0-9\-]{10,}",
            ),
            rule(
                "aws-access-key",
                false,
                false,
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            ),
            rule("google-api-key", false, false, r"\bAIza[0-9A-Za-z_\-]{35}"),
            rule("gitlab-token", false, false, r"\bglpat-[A-Za-z0-9_\-]{20,}"),
            rule("npm-token", false, false, r"\bnpm_[A-Za-z0-9]{36}\b"),
            rule(
                "huggingface-token",
                false,
                false,
                r"\bhf_[A-Za-z0-9]{30,}\b",
            ),
            rule(
                "stripe-key",
                false,
                false,
                r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}",
            ),
            rule(
                "jwt",
                false,
                false,
                r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
            ),
            // `api.telegram.org/bot<token>/…` has no word boundary before the digits.
            rule(
                "telegram-bot-token",
                false,
                false,
                r"(?:\b|bot)(?P<secret>\d{8,10}:AA[A-Za-z0-9_\-]{33})\b",
            ),
            // Webhook URLs whose path is the posting secret.
            rule(
                "webhook-url",
                false,
                false,
                r"(?i)(?:hooks\.slack\.com/(?:services|workflows|triggers)/|discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/|open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/)(?P<secret>[A-Za-z0-9/_\-]{16,})",
            ),
            rule(
                "webhook-url",
                false,
                false,
                r"(?i)\bapi\.day\.app/(?P<secret>[A-Za-z0-9]{16,})",
            ),
            // Microsoft Teams / Power Automate incoming webhooks.
            rule(
                "webhook-url",
                false,
                false,
                r"(?i)\.webhook\.office\.com/webhookb2/(?P<secret>[A-Za-z0-9/_\-@]{16,})",
            ),
            // Token as user name with an empty or `x-oauth-basic` password.
            rule(
                "url-token",
                false,
                false,
                r#"(?i)\b[a-z][a-z0-9+.\-]*://(?P<secret>[^/\s:@'"<>]{16,}):(?:x-oauth-basic|x-oauth-token)?@"#,
            ),
            // The user may be empty (`redis://:pw@host`); `<>` keeps the
            // placeholder itself from matching.
            rule(
                "url-credentials",
                false,
                false,
                r#"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@'"<>]*:(?P<secret>[^/\s@'"]+)@"#,
            ),
            rule(
                "url-token",
                false,
                false,
                r"(?i)\b(?:https?|git|ssh)://(?P<secret>[A-Za-z0-9_\-]{20,})@",
            ),
            rule(
                "bearer",
                true,
                false,
                r"(?i)\b(?:bearer|basic)\s+(?P<secret>[A-Za-z0-9_\-.=+/]{16,})",
            ),
            rule(
                "assignment",
                true,
                false,
                &format!("(?i)(?P<key>{CREDENTIAL_KEY}){VALUE}"),
            ),
            // npm `_auth` (base64 `user:password`), top-level or `//host/:_auth`.
            rule(
                "npm-auth",
                true,
                false,
                r#"(?:^\s*|:|(?i:npm_config_))(?P<key>(?i:_auth))(?P<pre>\s*)(?P<sep>=)(?P<post>\s*)(?P<q>["']?)(?P<secret>[^\s"']+)"#,
            ),
            rule(
                "shell-set",
                true,
                false,
                &format!(
                    r"(?i){SHELL_SET}(?P<key>[A-Za-z0-9_]*(?:api_?key|access_?key|token|secret|password|passwd|passphrase|_pwd)[A-Za-z0-9_]*)\s+{SHELL_VALUE}"
                ),
            ),
            rule(
                "key-assignment",
                true,
                true,
                &format!("(?P<key>{ENV_KEY}|(?i:cookie)){VALUE}"),
            ),
            rule(
                "shell-set",
                true,
                true,
                &format!(r"(?i){SHELL_SET}(?P<key>[A-Za-z0-9_]*_key)\s+{SHELL_VALUE}"),
            ),
            // `--api-key <value>` and `"--api-key", "<value>"` argument arrays.
            rule(
                "cli-flag",
                true,
                true,
                &format!(
                    r#"(?i){FLAG_NAME}(?:["']?\s*,\s*["']|["']?\s+["']?)(?P<secret>[^\s"',\]\\]+)"#
                ),
            ),
            rule(
                "url-query",
                true,
                false,
                r#"(?i)[?&](?P<key>token|access_token|auth_token|api_key|apikey|secret|password)=(?P<secret>[^&#\s"'<>]+)"#,
            ),
            rule(
                "url-query",
                true,
                true,
                r#"(?i)[?&](?P<key>key|sig|signature)=(?P<secret>[^&#\s"'<>]+)"#,
            ),
        ];
        Ok(PrivacyFilter {
            private_deny,
            private_patterns,
            credential_deny,
            credential_patterns,
            redact: true,
            rules,
            private_key: rx(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
            key_deny: rx(KEY_DENY),
            key_deny_secret: rx(KEY_DENY_SECRET),
            alias_def: rx(r"(?:^|[\s;&|({])(?:alias|abbr)(?:\s+-{1,2}[A-Za-z-]+)*\s+$"),
            word_tail: rx(r#"^(?P<words>(?:[ \t]+[^\s"'`,;#}\]\)]+)+)\s*(?:[#;].*)?$"#),
            flag_line: rx(&format!(
                r#"(?i)(?:^\s*(?:-\s+)?|["']){FLAG_NAME}["']?\s*[,\\]?\s*$"#
            )),
            flag_value: rx(r#"^\s*(?:-\s+)?["']?(?P<secret>[^\s"',\]\\]+)["']?\s*[,\]\\]?\s*(?:(?://|#).*)?$"#),
            block_open: rx(&format!(
                r#"^(?P<indent>\s*(?:-\s+)?)["']?(?:(?P<key>(?i:{CREDENTIAL_KEY}))|(?P<ukey>{ENV_KEY}))["']?\s*(?:=\s*(?P<delim>"""|''')(?P<rest>.*)|:\s*(?P<block>[|>][-+0-9]*)?\s*(?:#.*)?)$"#
            )),
            plain_line: rx(r#"^\s*(?:-\s+)?["']?[A-Za-z0-9+/=_\-.~]+["']?\s*$"#),
            max_file_size: DEFAULT_MAX_FILE_SIZE,
        })
    }

    pub fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    /// If `rel` (relative to `$HOME`) is denied, return the matching pattern.
    pub fn path_denied(&self, rel: &Path) -> Option<&str> {
        self.path_denied_trusted(rel).or_else(|| {
            self.credential_deny
                .matches(rel)
                .first()
                .map(|&i| self.credential_patterns[i].as_str())
        })
    }

    /// Like [`path_denied`](Self::path_denied) for items that are explicitly
    /// about credentials (the SSH item): only private data is denied.
    pub fn path_denied_trusted(&self, rel: &Path) -> Option<&str> {
        self.private_deny
            .matches(rel)
            .first()
            .map(|&i| self.private_patterns[i].as_str())
    }

    /// Whether a whole directory (relative to `$HOME`) can be skipped because
    /// everything below it would be denied.
    pub fn dir_denied(&self, rel_dir: &Path) -> bool {
        let probe = rel_dir.join("__timepill_probe__");
        self.private_deny.is_match(&probe) || self.credential_deny.is_match(&probe)
    }

    /// [`dir_denied`](Self::dir_denied) for credential items.
    pub fn dir_denied_trusted(&self, rel_dir: &Path) -> bool {
        self.private_deny.is_match(rel_dir.join("__timepill_probe__"))
    }

    /// Turn secret redaction on or off (see `privacy.redact_secrets`).
    pub fn with_redaction(mut self, on: bool) -> Self {
        self.redact = on;
        self
    }

    /// Whether secrets in contents are replaced with placeholders.
    pub fn redacts(&self) -> bool {
        self.redact
    }

    /// Whether a top-level preference key name should be dropped.
    pub fn key_denied(&self, key: &str) -> bool {
        self.key_deny.is_match(key) || (self.redact && self.key_deny_secret.is_match(key))
    }

    /// Whether a string contains something that looks like a secret.
    pub fn has_secret(&self, text: &str) -> bool {
        if !self.redact {
            return false;
        }
        if self.private_key.is_match(text) {
            return true;
        }
        !self.scrub_line(text, ScrubMode::Config).1.is_empty()
            || (text.contains('\n')
                && !self
                    .scrub_text_with(text, ScrubMode::Config)
                    .redactions
                    .is_empty())
    }

    /// Scrub secrets from a whole text, line by line (all rules).
    pub fn scrub_text(&self, text: &str) -> Scrubbed {
        self.scrub_text_with(text, ScrubMode::Config)
    }

    /// Scrub secrets from a whole text, line by line. Values spanning several
    /// lines (pretty-printed `"--api-key",` arrays, TOML `"""` strings, YAML
    /// block scalars) are followed across lines.
    pub fn scrub_text_with(&self, text: &str, mode: ScrubMode) -> Scrubbed {
        // Private key material is a credential *file* (only the SSH item may
        // store it), so it is refused whether or not values are redacted.
        if !self.redact && !self.private_key.is_match(text) {
            return Scrubbed {
                text: text.to_string(),
                redactions: Vec::new(),
                private_key: false,
            };
        }
        self.detect(text, mode)
    }

    /// Number of secrets the rules find in `text`, regardless of
    /// `redact_secrets` (restore uses it to protect live values).
    pub fn count_secrets(&self, text: &str, mode: ScrubMode) -> usize {
        let s = self.detect(text, mode);
        s.redactions.len() + usize::from(s.private_key)
    }

    /// Run the secret rules over `text` (always, whatever `redact` says).
    fn detect(&self, text: &str, mode: ScrubMode) -> Scrubbed {
        if self.private_key.is_match(text) {
            return Scrubbed {
                text: String::new(),
                redactions: Vec::new(),
                private_key: true,
            };
        }
        let mut out = String::with_capacity(text.len());
        let mut redactions = Vec::new();
        let mut carry = Carry::None;
        for (idx, line) in text.split_inclusive('\n').enumerate() {
            let (body, eol) = match line.strip_suffix('\n') {
                Some(b) => (b, "\n"),
                None => (line, ""),
            };
            let (scrubbed, kinds) = match self.block_line(&mut carry, body, mode) {
                Some((s, redacted)) => (
                    s,
                    if redacted {
                        vec!["multiline"]
                    } else {
                        Vec::new()
                    },
                ),
                None => {
                    let flag_pending = matches!(carry, Carry::Flag);
                    let (mut s, mut kinds) = self.scrub_line(body, mode);
                    if flag_pending && let Some((start, end)) = self.flag_value_span(&s) {
                        s.replace_range(start..end, REDACTED);
                        kinds.push("cli-flag");
                    }
                    carry = self.next_carry(&mut s, &mut kinds, flag_pending, mode);
                    (s, kinds)
                }
            };
            for kind in kinds {
                redactions.push(Redaction {
                    line: idx + 1,
                    kind: kind.to_string(),
                });
            }
            out.push_str(&scrubbed);
            out.push_str(eol);
        }
        Scrubbed {
            text: out,
            redactions,
            private_key: false,
        }
    }

    /// Scrub one line inside a multi-line value. `None` when no value is open
    /// or it ended before this line (which is then scrubbed normally).
    fn block_line(&self, carry: &mut Carry, body: &str, mode: ScrubMode) -> Option<(String, bool)> {
        let Carry::Block(block) = carry else {
            return None;
        };
        block.lines += 1;
        let blank = body.trim().is_empty();
        let deeper = indent_of(body) > block.indent;
        let (content_end, closed) = match block.end {
            _ if block.lines > MAX_BLOCK_LINES => (None, false),
            BlockEnd::Delim(d) => match body.find(d) {
                Some(pos) => (Some(pos), true),
                None => (Some(body.len()), false),
            },
            BlockEnd::Indent => ((blank || deeper).then_some(body.len()), false),
            BlockEnd::Plain => (
                (!blank && deeper && self.plain_line.is_match(body)).then_some(body.len()),
                false,
            ),
        };
        let Some(content_end) = content_end else {
            *carry = Carry::None;
            return None;
        };
        let (mut start, mut end) = trimmed_span(body, 0, content_end);
        if matches!(block.end, BlockEnd::Plain) {
            // A YAML list item (`- key`, `- "key"`): redact only the value.
            if body[start..end].starts_with("- ") {
                (start, end) = trimmed_span(body, start + 2, end);
            }
            let v = &body[start..end];
            if v.len() >= 2 && (v.starts_with('"') && v.ends_with('"') || v.starts_with('\'') && v.ends_with('\'')) {
                (start, end) = (start + 1, end - 1);
            }
        }
        let value = &body[start..end];
        let redact = !value.is_empty()
            && !value.contains(REDACTED)
            && !value.contains(SHELL_PLACEHOLDER)
            && block_value_is_secret(block, value, mode);
        if closed {
            *carry = Carry::None;
        }
        let text = if redact {
            format!("{}{REDACTED}{}", &body[..start], &body[end..])
        } else {
            body.to_string()
        };
        Some((text, redact))
    }

    /// Span of the value on the line after a secret-named CLI flag.
    fn flag_value_span(&self, line: &str) -> Option<(usize, usize)> {
        let m = self.flag_value.captures(line)?.name("secret")?;
        let v = m.as_str();
        let ctx = ValueCtx {
            quoted: true,
            ..ValueCtx::default()
        };
        (!v.contains(REDACTED) && looks_random(v) && looks_like_secret("", v, ctx))
            .then_some((m.start(), m.end()))
    }

    /// What the next line continues, judging by this (already scrubbed) line.
    /// A TOML `"""` opener with text after it gets that text redacted here.
    fn next_carry(
        &self,
        line: &mut String,
        kinds: &mut Vec<&'static str>,
        flag_pending: bool,
        mode: ScrubMode,
    ) -> Carry {
        if self.flag_line.is_match(line) || (flag_pending && line.trim().is_empty()) {
            return Carry::Flag;
        }
        let Some(c) = self.block_open.captures(line) else {
            return Carry::None;
        };
        let (key, random_only) = match (c.name("key"), c.name("ukey")) {
            (Some(k), _) => (k.as_str().to_string(), false),
            (None, Some(k)) => (k.as_str().to_string(), true),
            (None, None) => return Carry::None,
        };
        let end = match (c.name("delim"), c.name("block")) {
            (Some(d), _)
                if c.name("rest")
                    .is_some_and(|r| r.as_str().contains(d.as_str())) =>
            {
                return Carry::None;
            }
            (Some(d), _) if d.as_str() == "\"\"\"" => BlockEnd::Delim("\"\"\""),
            (Some(_), _) => BlockEnd::Delim("'''"),
            (None, Some(_)) => BlockEnd::Indent,
            (None, None) => BlockEnd::Plain,
        };
        let block = Block {
            end,
            indent: c["indent"].chars().count(),
            key,
            random_only,
            lines: 0,
        };
        if let Some(rest) = c.name("rest") {
            let (start, end) = trimmed_span(line, rest.start(), rest.end());
            let value = &line[start..end];
            if !value.is_empty()
                && !value.contains(REDACTED)
                && block_value_is_secret(&block, value, mode)
            {
                line.replace_range(start..end, REDACTED);
                kinds.push("multiline");
            }
        }
        Carry::Block(block)
    }

    fn scrub_line(&self, line: &str, mode: ScrubMode) -> (String, Vec<&'static str>) {
        let mut current = line.to_string();
        let mut kinds = Vec::new();
        let comment = is_comment(line);
        let prose = mode == ScrubMode::Prose;
        for rule in &self.rules {
            let mut out = String::new();
            let mut last = 0;
            let mut hits = 0;
            for caps in rule.re.captures_iter(&current) {
                let quoted = QUOTED_GROUPS.iter().find_map(|g| caps.name(g));
                let m = caps
                    .name("secret")
                    .or(quoted)
                    .unwrap_or_else(|| caps.get(0).expect("match"));
                let (start, mut end) = (m.start(), m.end());
                if start < last
                    || current[start..end].contains(REDACTED)
                    || current[start..end].contains(SHELL_PLACEHOLDER)
                {
                    continue;
                }
                if rule.kind == "url-credentials"
                    && current[start..end]
                        .to_ascii_lowercase()
                        .starts_with("x-oauth-")
                {
                    continue;
                }
                if rule.generic {
                    let key = caps.name("key").map_or("", |k| k.as_str());
                    let sep = caps.name("sep").map(|s| s.as_str());
                    let empty = |g: &str| caps.name(g).is_none_or(|m| m.as_str().is_empty());
                    let spaced = !empty("pre") || !empty("post");
                    // `smtppass = abcd efgh ijkl` (git/INI/YAML style, key at
                    // the start of the line): the value runs to the end of line.
                    // `alias ghtoken='gh auth token'` defines a command, it
                    // doesn't assign a credential.
                    if let Some(k) = caps.name("key")
                        && self.alias_def.is_match(&current[..k.start()])
                    {
                        continue;
                    }
                    // git aliases run shell commands: `passwd = !pass show -c x`.
                    if quoted.is_none()
                        && current[start..end].starts_with('!')
                        && self.word_tail.is_match(&current[end..])
                    {
                        continue;
                    }
                    if rule.kind == "assignment"
                        && password_key(key)
                        && !comment
                        && !prose
                        && quoted.is_none()
                        && empty("q")
                        && (sep == Some(":") || (sep == Some("=") && spaced))
                        && matches!(
                            current[..caps.name("key").map_or(0, |k| k.start())].trim(),
                            "" | "-"
                        )
                        && let Some(w) = self.word_tail.captures(&current[end..])
                        && !w["words"].contains(REDACTED)
                    {
                        end += w["words"].len();
                    }
                    let value = &current[start..end];
                    if value.is_empty()
                        || (rule.random_only
                            && (weak_key_excluded(key, value) || !random_run(value)))
                    {
                        continue;
                    }
                    let ctx = ValueCtx {
                        // Short values only count as `KEY=value` or quoted
                        // (`"KEY": "value"`), not in `a:API_KEY:_files` specs.
                        loose: sep == Some(":") && quoted.is_none() && empty("q"),
                        quoted: quoted.is_some(),
                        // Digits-only passwords count where a number can't be
                        // meant: quoted, shell `KEY=123`, YAML `key: 123`
                        // (not TOML `key = 123` / JSON `"key": 123`).
                        digits: password_key(key)
                            && (quoted.is_some()
                                || match sep {
                                    None => true,
                                    Some(":") => empty("kq"),
                                    Some(_) => !spaced,
                                }),
                    };
                    if !looks_like_secret(key, value, ctx) {
                        continue;
                    }
                    // In comments and prose only obviously random single
                    // words count (a commented-out real key), not explanations
                    // like `# api_key = "your key here"` or `"see 1Password"`.
                    let random = looks_random(value);
                    let random_word = random && !value.contains(char::is_whitespace);
                    if (rule.random_only && !random)
                        || (comment && !random_word)
                        || (prose && !random_word && !(password_key(key) && mixed_password(value)))
                    {
                        continue;
                    }
                }
                out.push_str(&current[last..start]);
                out.push_str(REDACTED);
                last = end;
                hits += 1;
            }
            if hits > 0 {
                out.push_str(&current[last..]);
                current = out;
                kinds.push(rule.kind);
            }
        }
        (current, kinds)
    }
}

/// Byte span of `line[start..end]` without surrounding whitespace.
fn trimmed_span(line: &str, start: usize, end: usize) -> (usize, usize) {
    let part = &line[start..end];
    let from = start + (part.len() - part.trim_start().len());
    (from, from + part.trim().len())
}

fn indent_of(line: &str) -> usize {
    line.chars().take_while(|c| c.is_whitespace()).count()
}

/// Whether a continuation line of a multi-line value holds a secret.
fn block_value_is_secret(block: &Block, value: &str, mode: ScrubMode) -> bool {
    let ctx = ValueCtx {
        loose: false,
        quoted: true,
        digits: password_key(&block.key),
    };
    let random = looks_random(value);
    looks_like_secret(&block.key, value, ctx)
        && (!block.random_only || random)
        && (mode != ScrubMode::Prose || (random && !value.contains(char::is_whitespace)))
        && !(block.random_only && weak_key_excluded(&block.key, value))
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    // `//registry.example.com/:_authToken=…` is an .npmrc key, not a comment.
    if let Some(rest) = t.strip_prefix("//") {
        let word = rest.split_whitespace().next().unwrap_or("");
        if !rest.starts_with(['/', ' ', '\t']) && word.contains("/:") {
            return false;
        }
    }
    // `--api-key=… \` continuation lines are shell, not Lua/SQL comments.
    if let Some(rest) = t.strip_prefix("--") {
        let name = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(rest.len());
        if rest.starts_with(|c: char| c.is_ascii_alphabetic())
            && (rest[name..].starts_with('=') || t.trim_end().ends_with('\\'))
        {
            return false;
        }
    }
    ["#", "//", "--", ";", "/*", "<!--"]
        .iter()
        .any(|p| t.starts_with(p))
}

/// A long value mixing letters and digits (typical for generated keys).
fn looks_random(value: &str) -> bool {
    let v = value.trim_matches(|c| c == '"' || c == '\'');
    v.chars().count() >= 16
        && v.chars().any(|c| c.is_ascii_digit())
        && v.chars().any(|c| c.is_ascii_alphabetic())
}

/// A generated-looking run: at least 12 consecutive letters/digits (base64
/// `+/=` included) mixing both. `deps-v1-2024-01-15` or `updated_at_2024_01`
/// (cache / sort keys) have none.
fn random_run(value: &str) -> bool {
    let mixed = |s: &str| s.chars().any(|c| c.is_ascii_digit()) && s.chars().any(|c| c.is_ascii_alphabetic());
    let groups: Vec<&str> = value
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
        .filter(|g| !g.is_empty())
        .collect();
    if groups.iter().any(|g| g.len() >= 12 && mixed(g)) {
        return true;
    }
    // Grouped keys (UUIDs, `ctx7sk-…-…`, base64url with `-`/`_`): long in
    // total, letters and digits, no word-like group (`deps`, `updated`) and
    // no date (`2024-01-15`).
    let joined: String = groups.concat();
    let word = |g: &&str| {
        g.len() >= 4
            && g.chars().all(|c| c.is_ascii_lowercase())
            && g.chars().any(|c| !c.is_ascii_hexdigit())
    };
    let year = |g: &&str| g.len() == 4 && (g.starts_with("19") || g.starts_with("20")) && g.chars().all(|c| c.is_ascii_digit());
    joined.len() >= 20 && mixed(&joined) && !groups.iter().any(word) && !groups.iter().any(year)
}

/// A password-like value in prose (`password=hunter2x6kjws`): long enough and
/// mixing letters and digits, unlike `password=your-password` examples.
fn mixed_password(value: &str) -> bool {
    value.chars().count() >= 12
        && !value.contains(char::is_whitespace)
        && value.chars().any(|c| c.is_ascii_digit())
        && value.chars().any(|c| c.is_ascii_alphabetic())
}

/// Key names that are unambiguously credentials (`OPENAI_API_KEY`,
/// `ANTHROPIC_AUTH_TOKEN`, `db_password`…): even short values are redacted.
fn strong_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace(['-', '.'], "_");
    [
        "api_key",
        "apikey",
        "auth_token",
        "access_token",
        "refresh_token",
        "token",
        "secret",
        "secret_key",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "access_key",
        "secret_access_key",
        "passphrase",
        "smtppass",
        "pwd",
    ]
    .iter()
    .any(|s| k == *s || k.ends_with(&format!("_{s}")))
}

/// Key names of passwords (digits-only values can be real passwords).
fn password_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    ["passw", "pwd", "passphrase", "smtppass"]
        .iter()
        .any(|w| k.contains(w))
}

/// `*_KEY` names and values that are not secrets: public keys, GPG/SSH key
/// ids and fingerprints (`GPG_KEY=3AA5C34371567BD2`, `SSH_PUBLIC_KEY="ssh-ed25519 …"`).
fn weak_key_excluded(key: &str, value: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let v = value.trim_matches(|c| c == '"' || c == '\'');
    let segments: Vec<&str> = k.split(['_', '.', '-']).filter(|s| !s.is_empty()).collect();
    // Whole name segments (not substrings: `PUBSUB_API_KEY` is a secret).
    let public = segments
        .iter()
        .any(|s| ["pub", "public", "publishable", "gpg", "pgp", "ssh", "fingerprint"].contains(s));
    // The word right before `_KEY` names a non-secret key kind.
    let kind = segments.len() >= 2
        && segments.last() == Some(&"key")
        && ["cache", "sort", "hot", "leader", "toggle", "shortcut", "group", "lookup", "idempotency"]
            .contains(&segments[segments.len() - 2]);
    public
        || kind
        || ["key_id", "keyid", "hotkey", "keymap", "keybind"]
            .iter()
            .any(|w| k.contains(w))
        || ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|p| v.starts_with(p))
        || (["signing", "sign_key", "signkey"]
            .iter()
            .any(|w| k.contains(w))
            && matches!(v.len(), 8 | 16 | 40)
            && v.chars().all(|c| c.is_ascii_hexdigit()))
}

/// How a value was written, for [`looks_like_secret`].
#[derive(Debug, Clone, Copy, Default)]
struct ValueCtx {
    /// `key: value` without quotes (YAML-ish, completion specs): short values don't count.
    loose: bool,
    /// The value was quoted, so `(`, `*` or `&` are just characters of it.
    quoted: bool,
    /// Digits-only values count.
    digits: bool,
}

/// Heuristic used by generic (key-name based) rules.
fn looks_like_secret(key: &str, value: &str, ctx: ValueCtx) -> bool {
    let v = value.trim_matches(|c| c == '"' || c == '\'');
    let min = if strong_key(key) && !ctx.loose { 4 } else { 8 };
    if v.chars().count() < min {
        return false;
    }
    // Call expressions (`password=getpass(...)`) are code, not secrets.
    if !ctx.quoted && v.contains('(') {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if [
        "true",
        "false",
        "null",
        "none",
        "nil",
        "undefined",
        "required",
        "optional",
        "keychain",
    ]
    .contains(&lower.as_str())
    {
        return false;
    }
    // References, templates, paths and commands are not secrets themselves.
    let ident = |s: &str| {
        s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    let windows_var = v.len() > 2
        && v.starts_with('%')
        && v.ends_with('%')
        && v[1..v.len() - 1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    if v.starts_with(['$', '<', '{', '/', '~', '(', '['])
        || ["./", "../", "%(", "%{", "@/", "@~", "@.", "op://", "env:", "keyring:"].iter().any(|p| v.starts_with(p))
        || windows_var
        // YAML aliases / anchors (`password: *db_password`) and `****` masks.
        || (!ctx.quoted && v.starts_with(['*', '&']) && ident(&v[1..]))
        || v.chars().all(|c| c == '*')
    {
        return false;
    }
    if !ctx.digits
        && v.chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '_')
    {
        return false;
    }
    // Identifiers like `my_token_name` or `GITHUB_TOKEN` (an env var name used
    // as a value) are not secrets.
    if v.chars()
        .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
        && v.contains('_')
    {
        return false;
    }
    true
}

/// Re-insert live secrets on restore.
///
/// A backup line with [`REDACTED`] placeholders is a pattern: the literal text
/// between the placeholders must match a line of the currently installed file
/// (ignoring indentation), and only the spans at the placeholders are taken
/// from it. Because the same key often appears for several services
/// (`api_key` per provider, `"--api-key",` per MCP server, `Bearer` per
/// header), a live value is only used when its *context* provably matches:
///
/// * walk up from the placeholder to the nearest line that occurs exactly
///   once in both files (a section header, a server name …, or the start of
///   the file) and require every line from there down to the placeholder to
///   be identical in both files (other placeholders matching by pattern);
/// * keyless placeholders (a bare array element, a multi-line value) also
///   need the same indentation, must not land on a comment, and the first
///   unchanged line after their run must line up in both files;
/// * a placeholder after a specific, unique key name (`OPENAI_API_KEY=`) that
///   occurs exactly once in both files is matched even without context.
///
/// Anything else stays a placeholder (it's better to ask the user than to send
/// one vendor's key to another). Returns the merged text and the number of
/// placeholders that could not be resolved.
pub fn merge_redacted(backup: &str, live: Option<&str>) -> (String, usize) {
    if !backup.contains(REDACTED) {
        return (backup.to_string(), 0);
    }
    let live_lines: Vec<&str> = live.map(|l| l.lines().collect()).unwrap_or_default();
    let lines: Vec<(&str, &str)> = backup.split_inclusive('\n').map(split_eol).collect();
    let bodies: Vec<&str> = lines.iter().map(|(b, _)| *b).collect();
    let ctx = MergeCtx::new(&bodies, &live_lines);
    let mut unresolved = 0;
    let mut out = String::with_capacity(backup.len());
    for (idx, (body, eol)) in lines.iter().enumerate() {
        if !body.contains(REDACTED) {
            out.push_str(body);
            out.push_str(eol);
            continue;
        }
        let pattern = body.trim_start();
        match ctx.values_for(idx) {
            Some(values) => {
                out.push_str(&body[..body.len() - pattern.len()]);
                for (i, part) in pattern.split(REDACTED).enumerate() {
                    if i > 0 {
                        let value = values[i - 1];
                        if value.contains(REDACTED) {
                            unresolved += 1;
                            out.push_str(REDACTED);
                        } else {
                            out.push_str(value);
                        }
                    }
                    out.push_str(part);
                }
            }
            None => {
                unresolved += body.matches(REDACTED).count();
                out.push_str(body);
            }
        }
        out.push_str(eol);
    }
    (out, unresolved)
}

/// How far up [`MergeCtx`] looks for a unique context line.
const MAX_CONTEXT_LINES: usize = 400;

/// Key names that many services share: matching them by name alone could
/// fill in another service's secret.
const GENERIC_KEYS: &[&str] = &[
    "key", "apikey", "api_key", "api-key", "x-api-key", "token", "secret", "password", "passwd", "pass",
    "authorization", "bearer", "basic", "auth", "access_token", "auth_token", "accesstoken",
    "client_secret", "private_key", "secret_key", "access_key", "credential", "credentials",
    "value", "_auth", "_authtoken", "_password",
];

struct MergeCtx<'a> {
    backup: &'a [&'a str],
    live: &'a [&'a str],
    count_b: HashMap<&'a str, usize>,
    count_l: HashMap<&'a str, usize>,
    pos_l: HashMap<&'a str, usize>,
}

impl<'a> MergeCtx<'a> {
    fn new(backup: &'a [&'a str], live: &'a [&'a str]) -> Self {
        let mut count_b = HashMap::new();
        for l in backup {
            *count_b.entry(l.trim()).or_default() += 1;
        }
        let mut count_l = HashMap::new();
        let mut pos_l = HashMap::new();
        for (i, l) in live.iter().enumerate() {
            *count_l.entry(l.trim()).or_default() += 1;
            pos_l.insert(l.trim(), i);
        }
        MergeCtx { backup, live, count_b, count_l, pos_l }
    }

    /// A context line: occurs exactly once in both files and names something
    /// specific (a section, a server) — `"--api-key",`, `"args": [` or `{`
    /// occur once in many files without identifying anything.
    fn unique_in_both(&self, text: &str) -> Option<usize> {
        (!text.is_empty()
            && !text.contains(REDACTED)
            && self.count_b.get(text) == Some(&1)
            && self.count_l.get(text) == Some(&1)
            && !generic_key(text))
        .then(|| self.pos_l[text])
    }

    fn values_for(&self, idx: usize) -> Option<Vec<&'a str>> {
        if self.live.is_empty() {
            return None;
        }
        let pattern = self.backup[idx].trim_start();
        let parts: Vec<&str> = pattern.split(REDACTED).collect();
        let keyless = !parts[0].chars().any(|c| c.is_ascii_alphanumeric());
        // 1. Unique context line above (or the start of both files).
        let lowest = idx.saturating_sub(MAX_CONTEXT_LINES);
        // The start of both files only counts as context when identical
        // non-placeholder lines precede the placeholder.
        let from_start = idx < MAX_CONTEXT_LINES
            && self.backup[..idx]
                .iter()
                .any(|l| !l.contains(REDACTED) && !l.trim().is_empty());
        let anchor = (lowest..idx)
            .rev()
            .find_map(|j| self.unique_in_both(self.backup[j].trim()).map(|a| (Some(j), Some(a))))
            .or_else(|| from_start.then_some((None, None)));
        if let Some((b_anchor, l_anchor)) = anchor
            && let Some(values) = self.lockstep(idx, b_anchor, l_anchor, keyless)
        {
            // Whatever the context, a value never crosses a section: the
            // nearest section header above must be the same in both files.
            let live_idx = l_anchor.map_or(0, |a| a + 1) + (idx - b_anchor.map_or(0, |a| a + 1));
            return (section_above(self.backup, idx) == section_above(self.live, live_idx))
                .then_some(values);
        }
        // 2. A key that occurs once in both files: fine for a specific name
        //    (`OPENAI_API_KEY=`). A generic one (`token = `) must also sit
        //    under the same section in both files: the nearest specific line
        //    above it (`[model_providers.deepseek]`) is the same, or neither
        //    file has one.
        if keyless {
            return None;
        }
        if self.backup.iter().filter(|l| l.trim_start() == pattern).count() != 1 {
            return None;
        }
        let generic = generic_key(parts[0]);
        let section_b = section_above(self.backup, idx);
        let mut found = self.live.iter().enumerate().filter_map(|(j, l)| {
            let values = match_pattern(l.trim_start(), &parts)?;
            (!generic || section_above(self.live, j) == section_b).then_some(values)
        });
        let values = found.next()?;
        found.next().is_none().then_some(values)
    }

    /// Walk from the anchor (exclusive; `None` = before the first line) to
    /// `idx` in both files at once.
    fn lockstep(
        &self,
        idx: usize,
        b_anchor: Option<usize>,
        l_anchor: Option<usize>,
        keyless: bool,
    ) -> Option<Vec<&'a str>> {
        let b0 = b_anchor.map_or(0, |a| a + 1);
        let l0 = l_anchor.map_or(0, |a| a + 1);
        let live_at = |b: usize| self.live.get(l0 + (b - b0)).copied();
        for (b, &bl) in self.backup.iter().enumerate().take(idx).skip(b0) {
            let ll = live_at(b)?;
            if bl.contains(REDACTED) {
                placeholder_match(bl, ll)?;
            } else if bl.trim() != ll.trim() {
                return None;
            }
        }
        let values = placeholder_match(self.backup[idx], live_at(idx)?)?;
        if keyless {
            // The run of placeholder lines must have the same length: the
            // first unchanged line after it lines up in both files.
            let next = (idx + 1..self.backup.len()).find(|&b| !self.backup[b].contains(REDACTED));
            match next {
                Some(b) => {
                    let (bl, ll) = (self.backup[b], live_at(b)?);
                    if indent_of(bl) != indent_of(ll) || line_key(bl) != line_key(ll) {
                        return None;
                    }
                }
                None => {
                    if live_at(self.backup.len()).is_some_and(|l| !l.trim().is_empty()) {
                        return None;
                    }
                }
            }
        }
        Some(values)
    }
}

/// The nearest section header above `idx` that names something specific:
/// `[model_providers.deepseek]`, `"context7": {`, `github:` (trimmed).
fn section_above<'a>(lines: &[&'a str], idx: usize) -> Option<&'a str> {
    (idx.saturating_sub(MAX_CONTEXT_LINES)..idx)
        .rev()
        .map(|j| lines[j].trim())
        .find(|t| !t.contains(REDACTED) && is_section_header(t) && !generic_key(t))
}

fn is_section_header(t: &str) -> bool {
    let t = t.trim_end_matches(',');
    (t.starts_with('[') && t.ends_with(']'))
        || t.ends_with('{')
        || (t.ends_with(':') && !t.starts_with('-') && !t.starts_with('#'))
}

/// The key of a `key: value` / `key = value` line, or the whole trimmed line
/// (closing delimiters like `"""`, `]`, `},`).
fn line_key(line: &str) -> &str {
    let t = line.trim();
    match t.find([':', '=']) {
        Some(pos) if t[..pos].chars().any(|c| c.is_ascii_alphanumeric()) => t[..pos].trim_end(),
        _ => t,
    }
}

/// Match one placeholder line against a live line. Keyless lines (nothing
/// alphanumeric before the placeholder) additionally need the same
/// indentation and must not match a comment or a blank line.
fn placeholder_match<'a>(backup: &str, live: &'a str) -> Option<Vec<&'a str>> {
    let pattern = backup.trim_start();
    let parts: Vec<&str> = pattern.split(REDACTED).collect();
    let keyless = !parts[0].chars().any(|c| c.is_ascii_alphanumeric());
    if keyless
        && (indent_of(backup) != indent_of(live)
            || live.trim().is_empty()
            || is_comment(live)
            || live.contains(REDACTED))
    {
        return None;
    }
    match_pattern(live.trim_start(), &parts)
}

/// Whether the literal text before the first placeholder only names things
/// many services share (`api_key = `, `"Authorization": "Bearer `,
/// `"--api-key", "`). A specific word (`OPENAI_API_KEY`, a server name such
/// as `"context7"`) identifies the service.
fn generic_key(prefix: &str) -> bool {
    const STRUCTURAL: &[&str] = &[
        "export", "set", "setenv", "launchctl", "gx", "x", "g", "u", "e", "local", "readonly", "declare",
        "typeset", "command", "args", "env", "environment", "headers", "header", "npx", "bunx", "uvx",
        "y", "mcp", "config", "default", "with", "http", "https",
    ];
    !prefix
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .map(|w| w.trim_matches('-').to_ascii_lowercase())
        .filter(|w| !w.is_empty())
        .any(|w| !GENERIC_KEYS.contains(&w.as_str()) && !STRUCTURAL.contains(&w.as_str()))
}

/// Split a line from `split_inclusive('\n')` into body and line ending.
fn split_eol(line: &str) -> (&str, &str) {
    if let Some(b) = line.strip_suffix("\r\n") {
        (b, "\r\n")
    } else if let Some(b) = line.strip_suffix('\n') {
        (b, "\n")
    } else {
        (line, "")
    }
}

/// Match `line` against literal `parts` with a non-empty gap between each
/// (the placeholders); returns the gaps.
fn match_pattern<'a>(line: &'a str, parts: &[&str]) -> Option<Vec<&'a str>> {
    let (first, rest_parts) = parts.split_first()?;
    let (last, middle) = rest_parts.split_last()?;
    let mut rest = line.strip_prefix(first)?;
    let mut gaps = Vec::with_capacity(rest_parts.len());
    for part in middle {
        // The gap is at least one char; take the shortest one.
        let skip = rest.chars().next()?.len_utf8();
        let pos = rest[skip..].find(part)? + skip;
        gaps.push(&rest[..pos]);
        rest = &rest[pos + part.len()..];
    }
    let gap = rest.strip_suffix(last)?;
    if gap.is_empty() {
        return None;
    }
    gaps.push(gap);
    Some(gaps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter() -> PrivacyFilter {
        PrivacyFilter::new(&["Documents/**".to_string()]).unwrap()
    }

    #[test]
    fn denies_sensitive_paths() {
        let f = filter();
        for p in [
            ".ssh/id_ed25519",
            ".ssh/config",
            ".zsh_history",
            ".local/share/fish/fish_history",
            ".config/fish/fish_variables",
            ".config/gh/hosts.yml",
            ".aws/credentials",
            ".config/foo/auth.json",
            ".config/app/Cache/data",
            ".config/app/GPUCache/x",
            ".config/app/state.sqlite",
            ".config/app/logs/today.txt",
            ".zsh_sessions/abc.session",
            ".viminfo",
            "Library/Application Support/Code/User/globalStorage/state.vscdb",
            ".claude.json",
            ".config/nvim/.git/config",
            "Documents/x.txt",
            ".z",
            ".envrc",
            ".config/myapp/github_token",
        ] {
            assert!(
                f.path_denied(Path::new(p)).is_some(),
                "{p} should be denied"
            );
        }
        for p in [
            ".zshrc",
            ".config/fish/config.fish",
            ".config/ghostty/config",
            ".config/nvim/init.lua",
            ".gitconfig",
            ".config/zed/settings.json",
            ".npmrc",
            ".zprofile",
            ".config/starship.toml",
        ] {
            assert!(
                f.path_denied(Path::new(p)).is_none(),
                "{p} should be allowed"
            );
        }
        assert!(f.dir_denied(Path::new(".ssh")));
        assert!(f.dir_denied(Path::new(".config/x/node_modules")));
        assert!(!f.dir_denied(Path::new(".config/fish")));
    }

    #[test]
    fn scrubs_secrets_but_keeps_config() {
        let f = filter();
        let input = concat!(
            "\
export OPENAI_API_KEY=\"sk-proj-abcdefghijklmnopqrstuvwxyz123456\"
export GITHUB_TOKEN=gh", "p_abcdefghijklmnopqrstuvwxyz0123456789
export PATH=\"$HOME/.cargo/bin:$PATH\"
export ANTHROPIC_API_KEY=$(security find-generic-password -s anthropic -w)
export MY_SERVICE_TOKEN=\"a1b2c3d4e5f6g7h8\"
alias ll='ls -la'
//registry.npmjs.org/:_authToken=np", "m_abcdefghijklmnopqrstuvwxyz0123456789
url = https://user:hunter2hunter2@example.com/repo.git
max_tokens = 4096
set -gx fish_key_bindings fish_vi_key_bindings
set -gx DEEPSEEK_API_KEY abcdef0123456789abcdef
token_env = GITHUB_TOKEN
password_command = \"pass show web\"
Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345
"
        );
        let s = f.scrub_text(input);
        assert!(!s.private_key);
        let out = &s.text;
        assert!(!out.contains("sk-proj-abc"), "{out}");
        assert!(!out.contains("ghp_abc"));
        assert!(!out.contains("a1b2c3d4e5f6g7h8"));
        assert!(!out.contains("npm_abc"));
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("abcdef0123456789abcdef"));
        assert!(!out.contains("Bearer abcdefghij"));
        assert!(out.contains("export PATH=\"$HOME/.cargo/bin:$PATH\""));
        assert!(out.contains("security find-generic-password"));
        assert!(out.contains("alias ll='ls -la'"));
        assert!(out.contains("max_tokens = 4096"));
        assert!(out.contains("fish_vi_key_bindings"));
        assert!(out.contains("token_env = GITHUB_TOKEN"));
        assert!(out.contains("url = https://user:"));
        let lines: Vec<usize> = s.redactions.iter().map(|r| r.line).collect();
        for l in [1, 2, 5, 7, 8, 11, 14] {
            assert!(
                lines.contains(&l),
                "line {l} should be redacted: {lines:?}\n{out}"
            );
        }
        for l in [3, 4, 6, 9, 10, 12] {
            assert!(
                !lines.contains(&l),
                "line {l} should be kept: {lines:?}\n{out}"
            );
        }
    }

    #[test]
    fn heuristics_for_short_values_comments_and_prose() {
        let f = filter();
        let s = f.scrub_text(
            "'--api-key=[x]:API_KEY:_files' \\\n  \"ANTHROPIC_AUTH_TOKEN\": \"qwerty\",\n",
        );
        assert!(s.text.contains(":API_KEY:_files"), "{}", s.text);
        assert!(!s.text.contains("qwerty"), "{}", s.text);
        let s = f.scrub_text("export ANTHROPIC_AUTH_TOKEN=abcdef\nexport SOME_ID=abcdef\n");
        assert!(!s.text.contains("=abcdef\nexport SOME"), "{}", s.text);
        assert!(s.text.contains("SOME_ID=abcdef"));
        let s = f.scrub_text("# api_key = \"your-api-key-here\"\n# export MY_TOKEN=abcd1234efgh5678ijkl\npassword=getpass('x')\n");
        assert!(s.text.contains("your-api-key-here"), "{}", s.text);
        assert!(!s.text.contains("abcd1234efgh5678ijkl"));
        assert!(s.text.contains("getpass('x')"));
        let doc = "Use `element_token=s1:42` to click.\nexport OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n";
        let s = f.scrub_text_with(doc, ScrubMode::Prose);
        assert!(s.text.contains("element_token=s1:42"));
        assert!(!s.text.contains("sk-abcdefghij"));
        assert_eq!(
            ScrubMode::for_path(Path::new("x/SKILL.md")),
            ScrubMode::Prose
        );
        assert_eq!(ScrubMode::for_path(Path::new(".zshrc")), ScrubMode::Config);
    }

    #[test]
    fn private_keys_are_rejected() {
        let f = filter();
        let s = f.scrub_text(concat!("x\n-----BEGIN OPENSSH PRIV", "ATE KEY-----\nabc\n"));
        assert!(s.private_key);
        assert!(s.text.is_empty());
        assert!(f.has_secret(concat!("-----BEGIN RSA PRIV", "ATE KEY-----")));
    }

    #[test]
    fn plist_keys() {
        let f = filter();
        for k in [
            "FXRecentFolders",
            "NSNavLastRootDirectory",
            "NSWindow Frame Main",
            "recent-apps",
            "SULastCheckTime",
            "LicenseKey",
            "AppleInputSourceHistory",
        ] {
            assert!(f.key_denied(k), "{k}");
        }
        for k in [
            "autohide",
            "tilesize",
            "AppleShowAllExtensions",
            "KeyRepeat",
            "New Bookmarks",
            "persistent-apps",
            "FXPreferredViewStyle",
        ] {
            assert!(!f.key_denied(k), "{k}");
        }
    }

    #[test]
    fn merge_restores_live_secret() {
        let backup = format!("a=1\nexport OPENAI_API_KEY=\"{REDACTED}\"\nexport OTHER={REDACTED}\n");
        let live = "export OPENAI_API_KEY=\"real-secret\"\nb=2\n";
        let (merged, unresolved) = merge_redacted(&backup, Some(live));
        assert_eq!(
            merged,
            format!("a=1\nexport OPENAI_API_KEY=\"real-secret\"\nexport OTHER={REDACTED}\n")
        );
        assert_eq!(unresolved, 1);
        let (same, n) = merge_redacted("plain\n", None);
        assert_eq!((same.as_str(), n), ("plain\n", 0));
    }

    /// `(line, must_redact, fragments that must not survive)` in config mode.
    /// Every planted format from the review findings plus the false-positive
    /// guards that must stay untouched.
    const CONFIG_CASES: &[(&str, bool, &[&str])] = &[
        // --- v3 verification follow-ups ---
        ("passwd = !pass show -c git/work", false, &[]),
        ("password = !Xk9#mQ2v", true, &["Xk9#mQ2v"]),
        ("export TURBO_REMOTE_CACHE_SIGNATURE_KEY=a8Kd93Ls02Qw7Zx5Vb1Nm4Pq", true, &["a8Kd93Ls02Qw7Zx5Vb1Nm4Pq"]),
        (r#"export COSMOS_PRIMARY_KEY="C2y6yDjf5R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==""#, true, &["C2y6yDjf5R"]),
        ("PUBSUB_API_KEY=q8Wd71Ks03Lp9Zx2Vc5Bn6Mr", true, &["q8Wd71Ks03Lp9Zx2Vc5Bn6Mr"]),
        ("npx -y @upstash/context7-mcp --api-key ctx7sk-12121212-3434-5656-7878-909090909090", true, &["909090909090"]),
        ("STRIPE_PUBLISHABLE_KEY=pk_live_51HqX2kL9sTzWq8rVb3Nm4Pq", false, &[]),
        ("export LEADER_KEY=space", false, &[]),
        (r#"export TOKENS="a:TIMEPILL_REDACTED_PLEASE_FILL_IN,b:TIMEPILL_REDACTED_PLEASE_FILL_IN""#, false, &[]),
        ("export OPENAI_API_KEY=TIMEPILL_REDACTED_PLEASE_FILL_IN", false, &[]),
        // --- v2 verification follow-ups ---
        (r#"  --api_key c7Kx92mQpL4vT8zR1nB6 \"#, true, &["c7Kx92mQpL4vT8zR1nB6"]),
        ("export NPM_CONFIG__AUTH=dXNlcjpodW50ZXIyMjIy", true, &["dXNlcjpodW50ZXIyMjIy"]),
        ("npm_config__auth=dXNlcjpodW50ZXIyMjIy", true, &["dXNlcjpodW50ZXIyMjIy"]),
        (
            concat!("url = https://discord", ".com/api/v10/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
            true,
            &["AbCdEfGhIjKlMnOp"],
        ),
        (
            concat!("TEAMS=https://contoso.webhook.office", ".com/webhookb2/4f2b5c1e-1111-2222-3333-444455556666@aaaa/IncomingWebhook/0123456789abcdef0123/bbbb"),
            true,
            &["0123456789abcdef0123"],
        ),
        ("password: Sq1#wu7j29uk32", true, &["wu7j29uk32"]),
        ("export DB_PASSWORD=S3cure#Pass9x", true, &["Pass9x"]),
        ("GITHUB_TOKEN2=9f8e7d6c5b4a39281706f5e4d3c2b1a098765432", true, &["9f8e7d6c5b4a3928"]),
        ("API_KEY_PROD=k3Jd9sLq0wXv7bNm2cRt", true, &["k3Jd9sLq0wXv7bNm2cRt"]),
        ("DB_PASSWORD_PROD=hunter2hunter2", true, &["hunter2hunter2"]),
        // Regressions found in verification: must be kept.
        ("alias ghtoken='gh auth token | pbcopy'", false, &[]),
        ("alias secrets='op item list --vault Private'", false, &[]),
        ("alias -g genpassword='openssl rand -base64 24'", false, &[]),
        ("    token: auth token", false, &[]),
        ("token = !gh auth token", false, &[]),
        ("secrets = !git secret reveal -f", false, &[]),
        ("secret: rotate monthly", false, &[]),
        (r#"CACHE_KEY = "deps-v1-2024-01-15""#, false, &[]),
        (r#"SORT_KEY = "updated_at_2024_01""#, false, &[]),
        ("smtppass = 5v2s eh60 kvj5 0ce9", true, &["eh60", "kvj5"]),
        // --- P1: secrets passed as CLI flags (MCP args) ---
        (
            r#"args = ["-y", "@upstash/context7-mcp", "--api-key", "ctx7sk-347611a3-ce9d-97dc-bee5-00fe7ee5fc32"]"#,
            true,
            &["347611a3-ce9d"],
        ),
        (
            r#"args = ["-y", "@brave/brave-search-mcp-server", "--brave-api-key", "BSAiwBxfZCGGQccOif7UuXUGfdWG5yP"]"#,
            true,
            &["BSAiwBxfZCGG"],
        ),
        (
            r#"    "context7": { "type": "local", "command": ["npx", "-y", "@upstash/context7-mcp", "--api-key", "ctx7sk-765a6ca7-cff0-0d79-6c25-410335b40014"], "environment": { "X_TOKEN": "aB3dE5fG7hI9jK1lM3nO5pQ7" } },"#,
            true,
            &["765a6ca7-cff0", "aB3dE5fG7hI9"],
        ),
        (
            r"  --api-key abc123def456XYZabc999 \",
            true,
            &["abc123def456XYZ"],
        ),
        (
            "claude mcp add context7 -- npx -y @upstash/context7-mcp --api-key ctx7sk-1f2e3d4c-5b6a-7980-a1b2-c3d4e5f60718",
            true,
            &["1f2e3d4c-5b6a"],
        ),
        (
            r#"      "--api-key=ctx7sk-1f2e3d4c-5b6a-7980-a1b2-c3d4e5f60718","#,
            true,
            &["1f2e3d4c-5b6a"],
        ),
        // --- P2: `*_KEY`, AccountKey, licence keys, Cookie headers ---
        (
            "export AZURE_OPENAI_KEY=8697a8d41bed440e50454f31af317681",
            true,
            &["8697a8d41bed"],
        ),
        (
            "export OPENAI_KEY=yAVHnyrvWdFrK9xiRGHOY32nfr5pyzPCB9t2039bicBTW5ZE",
            true,
            &["yAVHnyrvWdFr"],
        ),
        (
            r#"    "OPENROUTER_KEY": "e19cbae530282bd36cb9d21f6be6abf0d7c1c1e21862ab8a18a8902073fec8df","#,
            true,
            &["e19cbae53028"],
        ),
        (
            r#"GROQ_KEY = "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""#,
            true,
            &["InTEGbOY1xHv"],
        ),
        (
            r#"OPENAI_KEY = "4XPSL2oRlPhDBuqOSg5ApYzTTOkq2BEDbN2AHRQ7""#,
            true,
            &["4XPSL2oRlPhD"],
        ),
        (
            r#"SIGNING_KEY = "HoZ9zDnki7XeZZOmEPJUo09jwQO10Y0ADsWJPiX1""#,
            true,
            &["HoZ9zDnki7Xe"],
        ),
        (
            concat!(r#"export AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=acct;Account"#, r#"Key=XgGCJbW56eCuNGMGmSrCGIZEG8pSH4487q7J58m1CiAhzCueQpBenQtYh5Xj8TPQxjq4i9DoV8gz4FkQ1okTBG==;EndpointSuffix=core.windows.net""#),
            true,
            &["XgGCJbW56eCu"],
        ),
        (
            r#"  "intelephense.licenceKey": "BXNTQ186KYO3I8C","#,
            true,
            &["BXNTQ186KYO3I8C"],
        ),
        (
            r#"      "licenceKey": "O5KHF59GUWGZZF1""#,
            true,
            &["O5KHF59GUWGZZF1"],
        ),
        (
            r#"        "Cookie": "session=pCUVl7dxXVTS2jUWfsOJTFDQ74q69dTcada4PR0N""#,
            true,
            &["pCUVl7dxXVTS"],
        ),
        (
            "set -gx AZURE_OPENAI_KEY 3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c",
            true,
            &["3f9a8b7c6d5e"],
        ),
        // --- P3: npm `_auth`, `//host/:` keys and `--flag=value` continuations ---
        (
            "//nexus.corp.example.com/repository/npm/:_auth=amRvZTpIdW50ZXIycGFzcw==",
            true,
            &["amRvZTpIdW50"],
        ),
        ("_auth=Y2k6UGE1NXdvcmQ5OQ==", true, &["Y2k6UGE1NXdv"]),
        (
            "//artifactory.corp.example.com/:_password=aHVudGVyMjI=",
            true,
            &["aHVudGVyMjI="],
        ),
        ("//registry.corp/:_authToken=abcd1234", true, &["abcd1234"]),
        (r"  --api-key=abc123def456 \", true, &["abc123def456"]),
        (r"  --password=hunter2xyz \", true, &["hunter2xyz"]),
        // --- P5: webhook / bot URLs ---
        (
            concat!(r#"notify() { curl -s "https://api.telegram.org/bot115306329:A"#, r#"AeOV4qBkdfQ1y3GQsMpSscDlkrCaqx9vJu/sendMessage?chat_id=12345&text=$1"; }"#),
            true,
            &["AAeOV4qBkdfQ"],
        ),
        (
            concat!("export SLACK_WEBHOOK_URL=https://hooks.slack", ".com/services/T0RI1QZJ86/B05UFRDL1E/r8bOfZqfM2oeq3hDavJA76rN"),
            true,
            &["r8bOfZqfM2oe"],
        ),
        (
            concat!("export DISCORD_WEBHOOK=https://discord", ".com/api/webhooks/149812769261019240/HTp8hkqdlm7tOtHWnsCGRlrwZbqcabUGJmGEp7CgQ0PBQFI14zGtSnovm14T"),
            true,
            &["HTp8hkqdlm7t"],
        ),
        (
            "curl -s -X POST https://open.feishu.cn/open-apis/bot/v2/hook/63dfe574-de73-9988-b886-e7577496a2c8",
            true,
            &["63dfe574-de73"],
        ),
        (
            "curl -s https://open.larksuite.com/open-apis/bot/v2/hook/63dfe574-de73-9988-b886-e7577496a2c8",
            true,
            &["63dfe574-de73"],
        ),
        (
            r#"{"type": "command", "command": "curl -s https://api.day.app/i7FlaZ7Vt0SXjMpu3uDxYY/ClaudeDone"}"#,
            true,
            &["i7FlaZ7Vt0SX"],
        ),
        (
            "curl 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=693a91f6-7a2b-4bc4-97a0-0ec2f1fa5aaa'",
            true,
            &["693a91f6-7a2b"],
        ),
        (
            "curl 'https://oapi.dingtalk.com/robot/send?access_token=9724caf4941d4072014b3ce107f80e222f828767efc2f916'",
            true,
            &["9724caf4941d"],
        ),
        // --- P6: quoted values with `# ; ( space`, unusual first chars, digits, inline tables ---
        (
            r#"  "password": "Sq1#wu7j29uk32","#,
            true,
            &["Sq1#", "wu7j29uk32"],
        ),
        (
            "export DB_PASSWORD='S3cure#Pass;zv0mwu'",
            true,
            &["S3cure", "zv0mwu"],
        ),
        (
            r#"export WIFI_PASSWORD="correct horse fupxqmb0 staple""#,
            true,
            &["horse", "fupxqmb0", "staple"],
        ),
        (
            "export ADMIN_PASSWORD='*zpt499zhkke!'",
            true,
            &["zpt499zhkke"],
        ),
        (
            r#"export ROOT_PASSWORD="@dm1nn659o2v2""#,
            true,
            &["dm1nn659o2v2"],
        ),
        ("export LDAP_PASSWORD='Ab(i9mpflv9)x'", true, &["i9mpflv9"]),
        ("export VAULT_PASSWORD=67367747", true, &["67367747"]),
        (
            r#"SERVICE_TOKEN = { value = "bjqMVzaVp62BSKLVPA2oQUP4", force = true }"#,
            true,
            &["bjqMVzaVp62B"],
        ),
        // --- P7: URL credential forms ---
        (
            "export REDIS_URL=redis://:Rd7s6ehogfqrcl@localhost:6379/0",
            true,
            &["Rd7s6ehogfqrcl"],
        ),
        (
            r#"[url "https://0123456789abcdef0123456789abcdef01234567:x-oauth-basic@github.com/"]"#,
            true,
            &["0123456789abcdef"],
        ),
        (
            r#"url = "https://0123456789abcdef0123456789abcdef01234567:@pypi.corp.example.com/simple""#,
            true,
            &["0123456789abcdef"],
        ),
        (
            r#"  "api_url": "https://llm.corp.example.com/v1?key=kBaHmsWWdawFgFSY0l9FLw91GqK8ks0n","#,
            true,
            &["kBaHmsWWdawF"],
        ),
        (
            r#"  "azure.blobUrl": "https://acct.blob.core.windows.net/c?sv=2022-11-02&ss=b&srt=sco&sp=rwdlac&se=2027-01-01&sig=SXqLoivDP4SpGmrtWT01NjUjpUuMHwkpu9mq9Ugk9Qg%3D""#,
            true,
            &["SXqLoivDP4Sp"],
        ),
        // --- P9: key synonyms and suffixes ---
        (
            "\tsmtppass = 5v2s eh60 kvj5 0ce9",
            true,
            &["5v2s", "eh60", "kvj5", "0ce9"],
        ),
        ("\tsmtpPass = Sm7puvw53efr4e", true, &["Sm7puvw53efr4e"]),
        (
            "export GPG_PASSPHRASE=Ppdsjpr16umx1bz9",
            true,
            &["Ppdsjpr16umx1bz9"],
        ),
        ("export MYSQL_PWD=Myfxbv932byv", true, &["Myfxbv932byv"]),
        (
            "export SECRET_KEY_BASE=9724caf4941d4072014b3ce107f80e222f828767efc2f91624a8940f1f836f99",
            true,
            &["9724caf4941d"],
        ),
        (
            "export API_KEY_2=pc94tnwlavyfErGPmpGXafq0fjzLczbt",
            true,
            &["pc94tnwlavyf"],
        ),
        (
            "export OPENAI_API_KEY_2=3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c",
            true,
            &["3f9a8b7c6d5e"],
        ),
        // --- P10: fish long options ---
        (
            "set --export GROQ_API_KEY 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",
            true,
            &["YMaaItDr9uP1"],
        ),
        (
            "set --global --export ANTHROPIC_AUTH_TOKEN ZsV2GenFmtX0moDoqW4sg8NFNl5oFA",
            true,
            &["ZsV2GenFmtX0"],
        ),
        // --- P12: single-line triple-quoted value ---
        (
            r#"SIGNING_KEY = """HoZ9zDnki7XeZZOmEPJUo09jwQO10Y0ADsWJPiX1""""#,
            true,
            &["HoZ9zDnki7Xe"],
        ),
        // --- existing protections that must keep working ---
        (
            r#"export OPENAI_API_KEY="sk-proj-abcdefghijklmnopqrstuvwxyz123456""#,
            true,
            &["sk-proj-abc"],
        ),
        (
            "url = https://user:hunter2hunter2@example.com/repo.git",
            true,
            &["hunter2"],
        ),
        (
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
            true,
            &["abcdefghijkl"],
        ),
        (
            "set -gx DEEPSEEK_API_KEY abcdef0123456789abcdef",
            true,
            &["abcdef0123456789"],
        ),
        ("export ANTHROPIC_AUTH_TOKEN=abcdef", true, &["abcdef"]),
        (
            "# export MY_TOKEN=abcd1234efgh5678ijkl",
            true,
            &["abcd1234efgh"],
        ),
        // --- false positives that must be kept ---
        (r#"export PATH="$HOME/.cargo/bin:$PATH""#, false, &[]),
        (
            "export ANTHROPIC_API_KEY=$(security find-generic-password -s anthropic -w)",
            false,
            &[],
        ),
        (
            r#"password = "$(security find-generic-password -s x -w)""#,
            false,
            &[],
        ),
        (r#"password = "$(pass show db)""#, false, &[]),
        ("alias ll='ls -la'", false, &[]),
        ("max_tokens = 4096", false, &[]),
        ("max_tokens = 128000", false, &[]),
        ("context_window_tokens = 128000", false, &[]),
        ("TOKEN_LIMIT = 128000", false, &[]),
        ("set -gx fish_key_bindings fish_vi_key_bindings", false, &[]),
        (
            "set --global fish_key_bindings fish_vi_key_bindings",
            false,
            &[],
        ),
        ("token_env = GITHUB_TOKEN", false, &[]),
        (r#"env_key = "AZURE_OPENAI_API_KEY""#, false, &[]),
        (r#"password_command = "pass show web""#, false, &[]),
        (r"'--api-key=[x]:API_KEY:_files' \", false, &[]),
        ("export SOME_ID=abcdef", false, &[]),
        (r#"# api_key = "your-api-key-here""#, false, &[]),
        (r#"// api_key: "your-api-key-here""#, false, &[]),
        (r#"--api_key = "your-key-here""#, false, &[]),
        (r#"--local api_key = os.getenv("KEY")"#, false, &[]),
        ("password=getpass('x')", false, &[]),
        ("password: *db_password", false, &[]),
        ("password: ********", false, &[]),
        (r#"# password = "see 1Password vault entry 42""#, false, &[]),
        ("# password = see 1Password vault entry 42", false, &[]),
        (
            r#"// "token": "use the 2FA token from the app""#,
            false,
            &[],
        ),
        (
            r#"  "apiKey": "op://Private/OpenAI/credential","#,
            false,
            &[],
        ),
        (r#"  "apiKey": "{env:OPENAI_API_KEY}","#, false, &[]),
        (r#"  "token": "${env:GITHUB_TOKEN}","#, false, &[]),
        ("//registry.npmjs.org/:_authToken=${NPM_TOKEN}", false, &[]),
        ("always-auth=true", false, &[]),
        (r#"basic_auth = "user:pass""#, false, &[]),
        (r#"  { "key": "ctrl-a", "command": "x" }"#, false, &[]),
        (
            r#"  { "key": "ctrl+shift+alt+f12", "command": "workbench.action.x" },"#,
            false,
            &[],
        ),
        ("\tsigningkey = 3AA5C34371567BD2", false, &[]),
        ("\tsigningKey = 3AA5C34371567BD2", false, &[]),
        ("export GPG_KEY=3AA5C34371567BD2", false, &[]),
        ("export GIT_SIGNING_KEY=3AA5C34371567BD2", false, &[]),
        (
            r#"export SSH_PUBLIC_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl jane@mac""#,
            false,
            &[],
        ),
        (
            r#"  "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl""#,
            false,
            &[],
        ),
        ("export PUBLIC_KEY=~/.ssh/id_ed25519.pub", false, &[]),
        (r#"cache-key = "v1-deps-2024""#, false, &[]),
        ("bypass = true", false, &[]),
        (
            r#"token_url = "https://auth0.example.com/oauth/token""#,
            false,
            &[],
        ),
        (r#"secret_name = "prod-db-2024-creds""#, false, &[]),
        (r"  --token-file ~/.config/x/token \", false, &[]),
        ("docker login --password-stdin", false, &[]),
        (
            "docker build --secret id=npmrc,src=$HOME/.npmrc .",
            false,
            &[],
        ),
        (r#"args = ["--api-key", "$CONTEXT7_KEY"]"#, false, &[]),
        ("https://github.com/owner/repo?tab=readme", false, &[]),
        ("https://example.com/search?key=value&token=abc", false, &[]),
        ("url = https://user@github.com/x.git", false, &[]),
        ("git@github.com:owner/repo.git", false, &[]),
        ("ssh://git@github.com/owner/repo.git", false, &[]),
        ("export PWD=/tmp/x", false, &[]),
        ("export SSH_AUTH_SOCK=~/.1password/agent.sock", false, &[]),
        (
            r#"  "editor.semanticTokenColorCustomizations": { "enabled": true },"#,
            false,
            &[],
        ),
        ("pin_password = 12345678", false, &[]),
        (r#"  "pin_password": 12345678,"#, false, &[]),
        ("token: |", false, &[]),
        (r#"SIGNING_KEY = """"#, false, &[]),
    ];

    /// `(line, must_redact, fragments)` in prose mode (Markdown docs, agent
    /// instructions): real-looking tokens go, documentation examples stay.
    const PROSE_CASES: &[(&str, bool, &[&str])] = &[
        (
            "When calling the staging API use header `X-Api-Key: 62b5e803b61ba4168160adb59261ff2d`.",
            true,
            &["62b5e803b61b"],
        ),
        (
            "export INTERNAL_TOKEN=0d5d32cbe54014c2",
            true,
            &["0d5d32cbe54014c2"],
        ),
        (
            r#"curl -H "Authorization: Bearer gYzQJjOIfPkzSrAsQtA9dtVK4wAAb3XZxPmzUzn8" https://deploy.corp.example.com/api"#,
            true,
            &["gYzQJjOIfPkz"],
        ),
        ("Local DB: password=hunter2x6kjws", true, &["hunter2x6kjws"]),
        (
            "export OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx",
            true,
            &["sk-abcdefghij"],
        ),
        ("Use `element_token=s1:42` to click.", false, &[]),
        ("Set `password=your-password` in the config.", false, &[]),
        ("Example: `password=hunter2`.", false, &[]),
        ("Example: `password=password123`.", false, &[]),
        ("Use `max_tokens=4096` for long answers.", false, &[]),
        (
            "The `--api-key` flag sets the key; pass `--token <TOKEN>`.",
            false,
            &[],
        ),
        (
            "See https://example.com/docs?token=latest for details.",
            false,
            &[],
        ),
        ("- `token: string` — the token to use", false, &[]),
        (
            "Run `export GITHUB_TOKEN=$(gh auth token)` first.",
            false,
            &[],
        ),
        (
            r#"Store the password: "in 1Password vault item 42"."#,
            false,
            &[],
        ),
    ];

    fn check_cases(mode: ScrubMode, cases: &[(&str, bool, &[&str])]) {
        let f = filter();
        let mut failures = Vec::new();
        for (line, must_redact, secrets) in cases {
            let s = f.scrub_text_with(line, mode);
            if *must_redact {
                let leaked: Vec<&&str> = secrets.iter().filter(|x| s.text.contains(**x)).collect();
                if s.redactions.is_empty() || !leaked.is_empty() {
                    failures.push(format!(
                        "SHOULD REDACT {line:?}\n    -> {:?} (leaked {leaked:?})",
                        s.text
                    ));
                }
            } else if !s.redactions.is_empty() || s.text != *line {
                failures.push(format!(
                    "SHOULD KEEP {line:?}\n    -> {:?} {:?}",
                    s.text, s.redactions
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} failures:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn table_config_mode() {
        check_cases(ScrubMode::Config, CONFIG_CASES);
    }

    #[test]
    fn table_prose_mode() {
        check_cases(ScrubMode::Prose, PROSE_CASES);
    }

    /// Multi-line samples: pretty-printed MCP args (P1) and block values (P12).
    const MULTILINE_CASES: &[(&str, &[&str])] = &[
        (
            "{\n  \"mcpServers\": {\n    \"context7\": {\n      \"command\": \"npx\",\n      \"args\": [\n        \"-y\",\n        \"@upstash/context7-mcp\",\n        \"--api-key\",\n        \"ctx7sk-1f2e3d4c-5b6a-7980-a1b2-c3d4e5f60718\"\n      ]\n    }\n  }\n}\n",
            &["1f2e3d4c-5b6a"],
        ),
        (
            "args = [\n  \"-y\",\n  \"--brave-api-key\",\n  \"BSAiwBxfZCGGQccOif7UuXUGfdWG5yP\",\n]\n",
            &["BSAiwBxfZCGG"],
        ),
        (
            "args:\n  - -y\n  - --api-key\n  - ctx7sk-1f2e3d4c-5b6a-7980-a1b2-c3d4e5f60718\n",
            &["1f2e3d4c-5b6a"],
        ),
        (
            "[tools]\nnode = \"22\"\n[env]\nSIGNING_KEY = \"\"\"\nHoZ9zDnki7XeZZOmEPJUo09jwQO10Y0ADsWJPiX1\n\"\"\"\n",
            &["HoZ9zDnki7Xe"],
        ),
        (
            "[env]\nOPENAI_API_KEY = '''\nsk-or-v1-KPL76dFKHc0hXZAKS6zCeaRyML8QjE'''\nnext = 1\n",
            &["KPL76dFKHc0h"],
        ),
        (
            "GOOSE_PROVIDER: openai\ntoken: |\n  KPL76dFKHc0hXZAKS6zCeaRyML8QjE\n",
            &["KPL76dFKHc0h"],
        ),
        (
            "providers:\n  openai:\n    OPENAI_API_KEY: >-\n      KPL76dFKHc0hXZAKS6z\n      CeaRyML8QjE0123456789\n    model: gpt-5\n",
            &["KPL76dFKHc0h", "CeaRyML8QjE0"],
        ),
        (
            "client:\n  private_key:\n    MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n    BKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n  name: x\n",
            &["MIIEvQIBADAN", "BKcwggSjAgEA"],
        ),
    ];

    #[test]
    fn multiline_values_are_redacted() {
        let f = filter();
        for (text, secrets) in MULTILINE_CASES {
            let s = f.scrub_text(text);
            assert!(!s.private_key);
            for x in *secrets {
                assert!(
                    !s.text.contains(x),
                    "{x} leaked from\n{text}\n->\n{}",
                    s.text
                );
            }
            assert!(!s.redactions.is_empty(), "{text}");
            assert_eq!(
                s.text.lines().count(),
                text.lines().count(),
                "line structure kept:\n{}",
                s.text
            );
        }
        // Block openers under unrelated keys, and the lines after a closed
        // block, are left alone.
        let text = "description: |\n  KPL76dFKHc0hXZAKS6zCeaRyML8QjE\ntoken: |\n  ${{ secrets.TOKEN }}\nnotes = \"\"\"\nabc123def456ghi789jkl\n\"\"\"\nSIGNING_KEY = \"\"\"\nHoZ9zDnki7XeZZOmEPJUo09jwQO10Y0ADsWJPiX1\n\"\"\"\nafter = \"plain-value-123456789abc\"\n";
        let s = f.scrub_text(text);
        assert!(
            s.text.contains("  KPL76dFKHc0hXZAKS6zCeaRyML8QjE\n"),
            "{}",
            s.text
        );
        assert!(s.text.contains("${{ secrets.TOKEN }}"), "{}", s.text);
        assert!(s.text.contains("abc123def456ghi789jkl"), "{}", s.text);
        assert!(!s.text.contains("HoZ9zDnki7Xe"), "{}", s.text);
        assert!(
            s.text.contains("after = \"plain-value-123456789abc\""),
            "{}",
            s.text
        );
        let lines: Vec<usize> = s.redactions.iter().map(|r| r.line).collect();
        assert_eq!(lines, vec![9], "{}", s.text);
    }

    #[test]
    fn scrubbing_is_idempotent() {
        let f = filter();
        let mut samples: Vec<(String, ScrubMode)> = Vec::new();
        for (line, _, _) in CONFIG_CASES {
            samples.push((line.to_string(), ScrubMode::Config));
            samples.push((format!("{line}\n"), ScrubMode::Config));
        }
        for (line, _, _) in PROSE_CASES {
            samples.push((line.to_string(), ScrubMode::Prose));
        }
        for (text, _) in MULTILINE_CASES {
            samples.push((text.to_string(), ScrubMode::Config));
        }
        for (text, mode) in &samples {
            let once = f.scrub_text_with(text, *mode);
            let twice = f.scrub_text_with(&once.text, *mode);
            assert_eq!(twice.text, once.text, "not idempotent for {text:?}");
            assert!(
                twice.redactions.is_empty(),
                "re-redacted {:?}: {:?}",
                once.text,
                twice.redactions
            );
        }
    }

    #[test]
    fn redacted_json_and_toml_still_parse() {
        let f = filter();
        let json = r#"{
  "env": {
    "ANTHROPIC_AUTH_TOKEN": "qwerty123456",
    "OPENROUTER_KEY": "e19cbae530282bd36cb9d21f6be6abf0d7c1c1e21862ab8a18a8902073fec8df",
    "ANTHROPIC_BASE_URL": "https://proxy.example.com"
  },
  "sqltools": { "password": "Sq1#wu7j29uk32", "pin_password": 12345678 },
  "intelephense.licenceKey": "BXNTQ186KYO3I8C",
  "api_url": "https://llm.corp.example.com/v1?key=kBaHmsWWdawFgFSY0l9FLw91GqK8ks0n",
  "mcpServers": {
    "exa": { "headers": { "Cookie": "session=pCUVl7dxXVTS2jUWfsOJTFDQ74q69dTcada4PR0N", "Authorization": "Bearer gYzQJjOIfPkzSrAsQtA9dtVK4wAAb3XZxPmzUzn8" } },
    "context7": {
      "command": "npx",
      "args": [
        "-y",
        "@upstash/context7-mcp",
        "--api-key",
        "ctx7sk-1f2e3d4c-5b6a-7980-a1b2-c3d4e5f60718"
      ]
    },
    "inline": { "args": ["--api-key", "ctx7sk-765a6ca7-cff0-0d79-6c25-410335b40014"], "escaped": { "password": "ab\"c#d123" } }
  }
}
"#;
        serde_json::from_str::<serde_json::Value>(json).expect("sample is valid");
        let s = f.scrub_text(json);
        let v: serde_json::Value =
            serde_json::from_str(&s.text).unwrap_or_else(|e| panic!("{e}\n{}", s.text));
        assert_eq!(v["env"]["ANTHROPIC_AUTH_TOKEN"], REDACTED);
        assert_eq!(v["env"]["OPENROUTER_KEY"], REDACTED);
        assert_eq!(v["env"]["ANTHROPIC_BASE_URL"], "https://proxy.example.com");
        assert_eq!(v["sqltools"]["password"], REDACTED);
        assert_eq!(v["sqltools"]["pin_password"], 12345678);
        assert_eq!(v["intelephense.licenceKey"], REDACTED);
        assert_eq!(
            v["api_url"],
            format!("https://llm.corp.example.com/v1?key={REDACTED}")
        );
        assert_eq!(v["mcpServers"]["exa"]["headers"]["Cookie"], REDACTED);
        assert_eq!(
            v["mcpServers"]["exa"]["headers"]["Authorization"],
            format!("Bearer {REDACTED}")
        );
        assert_eq!(v["mcpServers"]["context7"]["args"][3], REDACTED);
        assert_eq!(v["mcpServers"]["context7"]["args"][2], "--api-key");
        assert_eq!(v["mcpServers"]["inline"]["args"][1], REDACTED);
        assert_eq!(v["mcpServers"]["inline"]["escaped"]["password"], REDACTED);

        let toml_text = r#"model = "gpt-5"
max_tokens = 4096
pin_password = 12345678
[model_providers.azure]
env_key = "AZURE_OPENAI_API_KEY"
http_headers = { "api-key" = "62b5e803b61ba4168160adb59261ff2d" }
[mcp_servers.context7]
args = ["-y", "@upstash/context7-mcp", "--api-key", "ctx7sk-347611a3-ce9d-97dc-bee5-00fe7ee5fc32"]
env = { "X_TOKEN" = "aB3dE5fG7hI9jK1lM3nO5pQ7", "DB_PASSWORD" = 'S3cure#Pass;zv0mwu' }
[env]
SERVICE_TOKEN = { value = "bjqMVzaVp62BSKLVPA2oQUP4", force = true }
OPENAI_KEY = "4XPSL2oRlPhDBuqOSg5ApYzTTOkq2BEDbN2AHRQ7"
SIGNING_KEY = """
HoZ9zDnki7XeZZOmEPJUo09jwQO10Y0ADsWJPiX1
"""
ONE_LINE_KEY = """HoZ9zDnki7XeZZOmEPJUo09jwQO10Y0ADsWJPiX1"""
"#;
        toml::from_str::<toml::Value>(toml_text).expect("sample is valid");
        let s = f.scrub_text(toml_text);
        let v: toml::Value = toml::from_str(&s.text).unwrap_or_else(|e| panic!("{e}\n{}", s.text));
        assert_eq!(v["max_tokens"].as_integer(), Some(4096));
        assert_eq!(v["pin_password"].as_integer(), Some(12345678));
        assert_eq!(
            v["model_providers"]["azure"]["env_key"].as_str(),
            Some("AZURE_OPENAI_API_KEY")
        );
        assert_eq!(
            v["model_providers"]["azure"]["http_headers"]["api-key"].as_str(),
            Some(REDACTED)
        );
        assert_eq!(
            v["mcp_servers"]["context7"]["args"][3].as_str(),
            Some(REDACTED)
        );
        assert_eq!(
            v["mcp_servers"]["context7"]["env"]["X_TOKEN"].as_str(),
            Some(REDACTED)
        );
        assert_eq!(
            v["mcp_servers"]["context7"]["env"]["DB_PASSWORD"].as_str(),
            Some(REDACTED)
        );
        assert_eq!(v["env"]["SERVICE_TOKEN"]["value"].as_str(), Some(REDACTED));
        assert_eq!(v["env"]["SERVICE_TOKEN"]["force"].as_bool(), Some(true));
        assert_eq!(v["env"]["OPENAI_KEY"].as_str(), Some(REDACTED));
        assert_eq!(
            v["env"]["SIGNING_KEY"].as_str(),
            Some(format!("{REDACTED}\n").as_str())
        );
        assert_eq!(v["env"]["ONE_LINE_KEY"].as_str(), Some(REDACTED));
    }

    #[test]
    fn has_secret_sees_new_formats() {
        let f = filter();
        assert!(f.has_secret(
            concat!("https://hooks.slack", ".com/services/T0RI1QZJ86/B05UFRDL1E/r8bOfZqfM2oeq3hDavJA76rN")
        ));
        assert!(f.has_secret("token: |\n  KPL76dFKHc0hXZAKS6zCeaRyML8QjE"));
        assert!(!f.has_secret("/Users/me/Develop"));
        assert!(!f.has_secret("One Dark"));
    }

    // --- R3: merging live secrets back on restore ---

    #[test]
    fn merge_pairs_repeated_keys_in_order() {
        let backup = format!(
            "[model_providers.openrouter]\napi_key = \"{REDACTED}\"\n[model_providers.deepseek]\napi_key = \"{REDACTED}\"\n"
        );
        let live = "[model_providers.openrouter]\napi_key = \"sk-or-LIVE-OPENROUTER\"\n[model_providers.deepseek]\napi_key = \"sk-LIVE-DEEPSEEK\"\n";
        let (merged, n) = merge_redacted(&backup, Some(live));
        assert_eq!(merged, live);
        assert_eq!(n, 0);
        // Two MCP servers with the same header line.
        let backup = format!(
            "\"a\": {{\n  \"Authorization\": \"Bearer {REDACTED}\"\n}},\n\"b\": {{\n  \"Authorization\": \"Bearer {REDACTED}\"\n}}\n"
        );
        let live = "\"a\": {\n  \"Authorization\": \"Bearer AAAAlive\"\n},\n\"b\": {\n  \"Authorization\": \"Bearer BBBBlive\"\n}\n";
        let (merged, n) = merge_redacted(&backup, Some(live));
        assert_eq!((merged.as_str(), n), (live, 0));
    }

    #[test]
    fn merge_refuses_ambiguous_or_keyless_lines() {
        // A bare array element has no key: it is never matched on its own
        // (against `"keys": [`), only at the same position below the same
        // unchanged line; the rest of the file keeps the backup's content.
        let backup =
            format!("{{\n  \"keys\": [\n    \"{REDACTED}\"\n  ],\n  \"theme\": \"dark\"\n}}\n");
        let live = "{\n  \"keys\": [\n    \"sk-LIVEKEYLIVEKEYLIVEKEY9999\"\n  ],\n  \"theme\": \"light\"\n}\n";
        let (merged, n) = merge_redacted(&backup, Some(live));
        assert_eq!(
            (merged.as_str(), n),
            (
                "{\n  \"keys\": [\n    \"sk-LIVEKEYLIVEKEYLIVEKEY9999\"\n  ],\n  \"theme\": \"dark\"\n}\n",
                0
            )
        );
        serde_json::from_str::<serde_json::Value>(&merged).expect("still valid JSON");
        // Without a matching layout it stays a placeholder (valid JSON).
        let (merged, n) = merge_redacted(&backup, Some("{\n  \"theme\": \"light\"\n}\n"));
        assert_eq!((merged.as_str(), n), (backup.as_str(), 1));
        serde_json::from_str::<serde_json::Value>(&merged).expect("still valid JSON");
        // Different number of occurrences: no guessing which one is which.
        let backup = format!("api_key = \"{REDACTED}\"\napi_key = \"{REDACTED}\"\n");
        let (merged, n) = merge_redacted(&backup, Some("api_key = \"only-one\"\n"));
        assert_eq!((merged.as_str(), n), (backup.as_str(), 2));
        // The text after the placeholder must match too.
        let backup = format!("token = \"{REDACTED}\" # prod\n");
        let (merged, n) = merge_redacted(&backup, Some("token = \"abc\" # dev\n"));
        assert_eq!((merged.as_str(), n), (backup.as_str(), 1));
        // Whole-line placeholders (multi-line values) and YAML list items are
        // taken from the same position below the same key line.
        let backup = format!("token: |\n  {REDACTED}\nkeys:\n  - {REDACTED}\n");
        let live = "token: |\n  live-secret\nkeys:\n  - live\n";
        let (merged, n) = merge_redacted(&backup, Some(live));
        assert_eq!((merged.as_str(), n), (live, 0));
        // … but not when the key line is missing or repeated differently.
        let (merged, n) = merge_redacted(&backup, Some("name: x\n  live-secret\n"));
        assert_eq!((merged.as_str(), n), (backup.as_str(), 2));
    }

    #[test]
    fn yaml_lists_under_credential_keys() {
        let f = filter();
        let s = f.scrub_text("api_keys:\n  - a8Kd93Ls02Qw7Zx5Vb1Nm4Pq\n  - \"q8Wd71Ks03Lp9Zx2Vc5Bn6Mr\"\nname: x\n");
        assert_eq!(
            s.text,
            format!("api_keys:\n  - {REDACTED}\n  - \"{REDACTED}\"\nname: x\n"),
        );
    }

    #[test]
    fn flag_value_line_with_trailing_comment() {
        let f = filter();
        let jsonc = "  \"args\": [\n    \"--api-key\",\n    \"ctx7sk-9f8e7d6c-5b4a-3928-1706-f5e4d3c2b1a0\" // personal key\n  ]\n";
        let s = f.scrub_text(jsonc);
        assert!(!s.text.contains("f5e4d3c2b1a0"), "{}", s.text);
        let toml = "args = [\n  \"--api-key\",\n  \"ctx7sk-9f8e7d6c-5b4a-3928-1706-f5e4d3c2b1a0\", # personal\n]\n";
        let s = f.scrub_text(toml);
        assert!(!s.text.contains("f5e4d3c2b1a0"), "{}", s.text);
    }

    // Keyless placeholder lines (an argument after `"--api-key",`, a YAML
    // block) are matched through the preceding unchanged line.
    #[test]
    fn merge_uses_context_for_keyless_lines() {
        let backup = format!(
            "{{\n  \"args\": [\n    \"--api-key\",\n    \"{REDACTED}\"\n  ],\n  \"x\": 1\n}}\n"
        );
        let live = "{\n  \"args\": [\n    \"--api-key\",\n    \"ctx7sk-live-1234\"\n  ],\n  \"x\": 2\n}\n";
        let (merged, unresolved) = merge_redacted(&backup, Some(live));
        assert_eq!(unresolved, 0, "{merged}");
        assert!(merged.contains("\"ctx7sk-live-1234\""), "{merged}");
        assert!(merged.contains("\"x\": 1"), "backup content wins elsewhere: {merged}");
        let yaml_backup = format!("token: |\n  {REDACTED}\n  {REDACTED}\nname: a\n");
        let yaml_live = "token: |\n  abcdefghijklmnop1234\n  qrstuvwxyz56789012\nname: b\n";
        let (merged, unresolved) = merge_redacted(&yaml_backup, Some(yaml_live));
        assert_eq!(unresolved, 0, "{merged}");
        assert!(merged.starts_with("token: |\n  abcdefghijklmnop1234\n  qrstuvwxyz56789012\n"));
        // A different layout in the live file is not guessed.
        let (_, unresolved) = merge_redacted(&backup, Some("{\n  \"args\": []\n}\n"));
        assert_eq!(unresolved, 1);
    }

    /// A merge may fill the right value or leave the placeholder, never
    /// another service's secret.
    #[test]
    fn merge_never_fills_another_services_secret() {
        let r = REDACTED;
        let mcp = |a: &str, ka: &str, b: &str, kb: &str| {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"{a}\": {{\n      \"command\": \"npx\",\n      \"args\": [\n        \"-y\",\n        \"{a}-mcp\",\n        \"--api-key\",\n        \"{ka}\"\n      ]\n    }},\n    \"{b}\": {{\n      \"command\": \"npx\",\n      \"args\": [\n        \"-y\",\n        \"{b}-mcp\",\n        \"--api-key\",\n        \"{kb}\"\n      ]\n    }}\n  }}\n}}\n"
            )
        };
        // Same file: both filled correctly.
        let backup = mcp("context7", r, "exa", r);
        let live = mcp("context7", "C7-LIVE-KEY", "exa", "EXA-LIVE-KEY");
        let (m, n) = merge_redacted(&backup, Some(&live));
        assert_eq!((m.as_str(), n), (live.as_str(), 0));
        // Servers reordered on the other Mac: still each its own key.
        let live = mcp("exa", "EXA-LIVE-KEY", "context7", "C7-LIVE-KEY");
        let (m, n) = merge_redacted(&backup, Some(&live));
        assert_eq!(n, 0, "{m}");
        assert_eq!(m, mcp("context7", "C7-LIVE-KEY", "exa", "EXA-LIVE-KEY"));
        // A different server with the same flag: nothing is borrowed.
        let one = |a: &str, k: &str| {
            format!("{{\n  \"mcpServers\": {{\n    \"{a}\": {{\n      \"args\": [\n        \"--api-key\",\n        \"{k}\"\n      ]\n    }}\n  }}\n}}\n")
        };
        let (m, n) = merge_redacted(&one("context7", r), Some(&one("brave", "BSA-BRAVE-KEY")));
        assert_eq!(n, 1, "{m}");
        assert!(!m.contains("BSA-BRAVE-KEY"));
        // Providers in a different order / replaced by another provider.
        let codex = |a: &str, ka: &str, b: &str, kb: &str| {
            format!("[model_providers.{a}]\nname = \"{a}\"\napi_key = \"{ka}\"\n\n[model_providers.{b}]\nname = \"{b}\"\napi_key = \"{kb}\"\n")
        };
        let backup = codex("openrouter", r, "deepseek", r);
        let (m, n) = merge_redacted(&backup, Some(&codex("deepseek", "DS-LIVE", "openrouter", "OR-LIVE")));
        assert_eq!((m, n), (codex("openrouter", "OR-LIVE", "deepseek", "DS-LIVE"), 0));
        let (m, n) = merge_redacted(&backup, Some(&codex("openrouter", "OR-LIVE", "anthropic", "ANT-LIVE")));
        assert_eq!(n, 1, "{m}");
        assert!(m.contains("OR-LIVE") && !m.contains("ANT-LIVE"), "{m}");
        // Same key, different counts: the extra one is not guessed.
        let hdr = |names: &[(&str, &str)]| {
            names
                .iter()
                .map(|(n, k)| format!("\"{n}\": {{\n  \"headers\": {{\n    \"Authorization\": \"Bearer {k}\"\n  }}\n}},\n"))
                .collect::<String>()
        };
        let backup = hdr(&[("a", r), ("b", r)]);
        let (m, n) = merge_redacted(&backup, Some(&hdr(&[("b", "B-LIVE"), ("c", "C-LIVE")])));
        assert!(!m.contains("C-LIVE"), "{m}");
        assert!(m.contains("Bearer B-LIVE") && n == 1, "{m}");
        assert!(m.find("Bearer B-LIVE") > m.find("\"b\""), "B's token stays with b: {m}");
    }

    /// A generic key matched by name must sit under the same section in the
    /// live file, not just anywhere in it.
    #[test]
    fn merge_generic_key_must_be_in_the_same_section() {
        let backup = format!("[model_providers.deepseek]\napi_key = \"{REDACTED}\"\n");
        let live = "[model_providers.deepseek]\nbase_url = \"x\"\n[model_providers.openrouter]\napi_key = \"OR-LIVE\"\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert!(!m.contains("OR-LIVE") && n == 1, "{m}");
        // Same section, a line inserted above the key: filled.
        let live = "[model_providers.deepseek]\nbase_url = \"x\"\napi_key = \"DS-LIVE\"\n[model_providers.openrouter]\nname = \"o\"\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert!(m.contains("DS-LIVE") && n == 0, "{m}");
    }

    /// A unique but non-header line (`wire_api = "chat"`) as context must not
    /// carry a value across sections.
    #[test]
    fn merge_anchor_must_share_the_section() {
        let backup = format!("[model_providers.deepseek]\nwire_api = \"chat\"\napi_key = \"{REDACTED}\"\n");
        let live = "[model_providers.openrouter]\nwire_api = \"chat\"\napi_key = \"OR-LIVE\"\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert!(!m.contains("OR-LIVE") && n == 1, "{m}");
        let live = "[model_providers.deepseek]\nwire_api = \"chat\"\napi_key = \"DS-LIVE\"\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert!(m.contains("DS-LIVE") && n == 0, "{m}");
    }

    /// Multi-line values with a different shape in the live file stay
    /// placeholders instead of being spliced together from unrelated lines.
    #[test]
    fn merge_refuses_blocks_of_different_shape() {
        let r = REDACTED;
        // f3: three lines in the backup, one live + another key below.
        let backup = format!("token: |\n  {r}\n  {r}\n  {r}\nname: a\n");
        let live = "token: |\n  LIVE1\npassword: hunter2LIVEpass99\nname: a\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert!(!m.contains("hunter2LIVEpass99") && n == 3, "{m}");
        // f9: TOML triple-quoted value of a different length.
        let backup = format!("token = \"\"\"\n{r}\n{r}\n\"\"\"\nx = 1\n");
        let live = "token = \"\"\"\nLIVE1\n\"\"\"\nx = 1\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert_eq!((m.as_str(), n), (backup.as_str(), 2));
        // f10: a comment inside the live block is not the value.
        let backup = format!("token: |\n  {r}\nname: a\n");
        let live = "token: |\n  # rotated 2024-12\n  LIVE1\nname: a\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert_eq!((m.as_str(), n), (backup.as_str(), 1));
        // f4: one line in the backup, three live: not truncated silently.
        let live = "token: |\n  L1\n  L2\n  L3\nname: a\n";
        let (m, n) = merge_redacted(&backup, Some(live));
        assert_eq!((m.as_str(), n), (backup.as_str(), 1));
    }

    #[test]
    fn merge_splices_only_the_secret_span() {
        // Several placeholders on one line, different indentation, CRLF.
        let backup = format!(
            "    \"context7\": {{ \"command\": [\"npx\", \"--api-key\", \"{REDACTED}\"], \"environment\": {{ \"X_TOKEN\": \"{REDACTED}\" }} }},\r\nuser = \"{REDACTED}\"\r\n"
        );
        let live = "  \"context7\": { \"command\": [\"npx\", \"--api-key\", \"ctx7-live\"], \"environment\": { \"X_TOKEN\": \"x-live\" } },\r\nuser = \"u-live\"\r\n";
        let (merged, n) = merge_redacted(&backup, Some(live));
        assert_eq!(n, 0);
        assert_eq!(
            merged,
            "    \"context7\": { \"command\": [\"npx\", \"--api-key\", \"ctx7-live\"], \"environment\": { \"X_TOKEN\": \"x-live\" } },\r\nuser = \"u-live\"\r\n"
        );
        // A live line that is itself still redacted resolves nothing.
        let backup = format!("export KEY=\"{REDACTED}\"\n");
        let (merged, n) = merge_redacted(&backup, Some(&backup));
        assert_eq!((merged.as_str(), n), (backup.as_str(), 1));
    }
}
