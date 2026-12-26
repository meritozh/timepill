//! Execution context handed to items during backup and restore.
//!
//! All side effects of items go through these helpers so that:
//! * the privacy filter is applied to everything written into a snapshot,
//! * `--dry-run` never changes anything,
//! * sandbox mode (`--home DIR`) never touches the real system (no brew /
//!   defaults / killall …) while still writing files into the fake home,
//! * every overwritten file / preference domain is journaled for `timepill undo`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::catalog::{DefaultsSpec, FileSpec};
use crate::defaults;
use crate::engine::rollback::{self, Rollback};
use crate::fsutil;
use crate::manifest::{DefaultsEntry, Excluded, FileEntry, ItemRecord};
use crate::privacy::{self, PrivacyFilter, REDACTED, ScrubMode};
use crate::runner::{Cmd, Output, Runner};
use crate::ui;

/// The only credential location items may read in trusted mode (relative to
/// HOME). A symlink inside it that points elsewhere (`~/.aws/credentials`)
/// is checked by its target with the normal rules.
const TRUSTED_ROOT: &str = ".ssh";

/// Maximum number of files a single directory spec may contribute.
const MAX_FILES_PER_SPEC: usize = 2000;

/// Permission bits a restored file may get: no setuid / setgid / sticky, no
/// group / other write (on macOS every user shares the `staff` group).
const RESTORE_MODE_MASK: u32 = 0o755;

pub use crate::privacy::SHELL_PLACEHOLDER;

/// Global environment shared by all items.
pub struct Env {
    /// Home directory files are read from / restored into.
    pub home: PathBuf,
    /// True when `home` is an override (`--home`): system-level mutations
    /// (package installs, `defaults import`, `killall`) are never executed.
    pub sandbox: bool,
    pub runner: Arc<dyn Runner>,
    pub privacy: PrivacyFilter,
    pub verbose: bool,
    /// Programs an earlier item of this restore run *planned* to install
    /// (dry-run / sandbox only). Lets later items plan their own steps instead
    /// of reporting "tool missing" (e.g. casks after a planned Homebrew).
    pub planned_tools: std::sync::Mutex<HashSet<String>>,
}

impl Env {
    /// Expand `~/…` against [`Env::home`].
    pub fn expand(&self, path: &str) -> PathBuf {
        fsutil::expand_tilde(path, &self.home)
    }

    /// Path relative to home, if `path` is strictly below it.
    pub fn rel_to_home(&self, path: &Path) -> Option<PathBuf> {
        path.strip_prefix(&self.home)
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .map(Path::to_path_buf)
    }

    pub fn which(&self, program: &str) -> Option<PathBuf> {
        self.runner.which(program)
    }

    pub fn has(&self, program: &str) -> bool {
        self.which(program).is_some()
    }

    /// The same environment with secret redaction switched on or off.
    #[cfg(test)]
    pub fn with_redaction(mut self, on: bool) -> Self {
        self.privacy = self.privacy.with_redaction(on);
        self
    }

    /// Record that `program` would be installed by this (simulated) run.
    pub fn plan_tool(&self, program: &str) {
        if let Ok(mut set) = self.planned_tools.lock() {
            set.insert(program.to_string());
        }
    }

    /// Whether `program` is planned to be installed earlier in this run.
    pub fn tool_planned(&self, program: &str) -> bool {
        self.planned_tools.lock().map(|s| s.contains(program)).unwrap_or(false)
    }

    /// Run a read-only command.
    pub fn query(&self, cmd: Cmd) -> Result<Output> {
        self.runner.capture(&cmd)
    }

    /// Run a read-only command; `Some(stdout)` on exit code 0.
    pub fn query_stdout(&self, cmd: Cmd) -> Option<String> {
        self.runner
            .capture(&cmd)
            .ok()
            .filter(Output::success)
            .map(|o| o.stdout)
    }

    /// `~`-relative display of a path.
    pub fn display(&self, path: &Path) -> String {
        fsutil::tilde(path, &self.home)
    }
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

pub struct BackupCx<'a> {
    pub env: &'a Env,
    /// Item directory inside the snapshot (created lazily).
    pub dir: PathBuf,
    pub record: ItemRecord,
    seen: HashSet<String>,
    /// `env.home` with symlinks resolved (for checking symlink targets).
    canonical_home: Option<PathBuf>,
    /// Inside [`backup_trusted_path`](Self::backup_trusted_path): credential
    /// files are allowed and contents are stored verbatim.
    trusted: bool,
}

impl<'a> BackupCx<'a> {
    pub fn new(env: &'a Env, dir: PathBuf, record: ItemRecord) -> Self {
        let canonical_home = fs::canonicalize(&env.home).ok();
        BackupCx {
            env,
            dir,
            record,
            seen: HashSet::new(),
            canonical_home,
            trusted: false,
        }
    }

    /// Set the one-line summary shown in listings (e.g. "152 formulae").
    pub fn summary(&mut self, text: impl Into<String>) {
        self.record.summary = text.into();
    }

    pub fn note(&mut self, text: impl Into<String>) {
        self.record.notes.push(text.into());
    }

    pub fn warn(&mut self, text: impl Into<String>) {
        let text = text.into();
        if self.env.verbose {
            ui::warn(&text);
        }
        self.record.warnings.push(text);
    }

    /// Run a read-only command.
    pub fn query(&self, cmd: Cmd) -> Result<Output> {
        self.env.query(cmd)
    }

    /// Write a generated text artifact (Brewfile, package list…) into the item
    /// directory. The text is scrubbed for secrets first.
    pub fn write_artifact(&mut self, name: &str, text: &str) -> Result<()> {
        let scrubbed = self.env.privacy.scrub_text(text);
        if scrubbed.private_key {
            self.warn(format!("{name} contains a private key; skipped saving"));
            return Ok(());
        }
        if !scrubbed.redactions.is_empty() {
            let n = scrubbed.redactions.len();
            self.warn(format!(
                "Redacted {n} potential {} in {name}",
                if n == 1 { "secret" } else { "secrets" }
            ));
        }
        fsutil::write_file(&self.dir.join(name), scrubbed.text.as_bytes(), Some(0o600))?;
        if !self.record.artifacts.iter().any(|a| a == name) {
            self.record.artifacts.push(name.to_string());
        }
        Ok(())
    }

    /// Serialize `value` as pretty JSON artifact (scrubbed like any artifact).
    pub fn write_json<T: Serialize>(&mut self, name: &str, value: &T) -> Result<()> {
        let text = serde_json::to_string_pretty(value)?;
        self.write_artifact(name, &format!("{text}\n"))
    }

    /// Back up a single `~/…` file if it exists.
    pub fn backup_file(&mut self, path: &str) -> Result<()> {
        self.backup_path(&FileSpec::file(path))
    }

    /// Back up a file or (allowlisted) directory described by `spec`.
    pub fn backup_path(&mut self, spec: &FileSpec) -> Result<()> {
        let abs = self.env.expand(&spec.path);
        let Some(rel) = self.env.rel_to_home(&abs) else {
            self.warn(format!("{} is outside HOME; skipped", spec.path));
            return Ok(());
        };
        let meta = match fs::metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                self.warn(format!("Failed to read {}: {e}", spec.path));
                return Ok(());
            }
        };
        if meta.is_file() {
            return self.store_file(&abs, &rel, spec);
        }
        if !meta.is_dir() {
            return Ok(());
        }
        if spec.include.is_empty() {
            self.warn(format!(
                "{} is a directory with no `include` allowlist; skipped",
                spec.path
            ));
            return Ok(());
        }
        if self.dir_denied(&rel) {
            self.excluded(&rel, "privacy rule");
            return Ok(());
        }
        let include = build_globs(&spec.include)?;
        let exclude = build_globs(&spec.exclude)?;
        let tree = IncludeTree::new(&spec.include)?;
        let descend = |rel_dir: &Path| {
            tree.may_contain(rel_dir)
                && !exclude.is_match(rel_dir.join("__timepill_probe__"))
                && !self.dir_denied(&rel.join(rel_dir))
        };
        let keep = |rel_file: &Path| include.is_match(rel_file) && !exclude.is_match(rel_file);
        let walk = fsutil::walk_files(&abs, &descend, &keep, MAX_FILES_PER_SPEC)?;
        if walk.truncated {
            self.warn(format!(
                "{} has too many files; only the first {MAX_FILES_PER_SPEC} were backed up",
                spec.path
            ));
        }
        for link in &walk.foreign_links {
            self.excluded(&rel.join(link), "symlink pointing outside directory");
        }
        for f in walk.files {
            self.store_file(&f.abs, &rel.join(&f.rel), spec)?;
        }
        Ok(())
    }

    /// Back up a credential location (e.g. `~/.ssh`) that the user chose to
    /// include: credential deny rules don't apply, private-data rules still
    /// do, and file contents (private keys) are stored verbatim.
    pub fn backup_trusted_path(&mut self, spec: &FileSpec) -> Result<()> {
        self.trusted = true;
        let result = self.backup_path(spec);
        self.trusted = false;
        result
    }

    fn path_denied(&self, rel: &Path) -> Option<&str> {
        if self.trusted && rel.starts_with(TRUSTED_ROOT) {
            self.env.privacy.path_denied_trusted(rel)
        } else {
            self.env.privacy.path_denied(rel)
        }
    }

    fn dir_denied(&self, rel: &Path) -> bool {
        if self.trusted && rel.starts_with(TRUSTED_ROOT) {
            self.env.privacy.dir_denied_trusted(rel)
        } else {
            self.env.privacy.dir_denied(rel)
        }
    }

    fn excluded(&mut self, rel: &Path, reason: &str) {
        self.record.excluded.push(Excluded {
            path: rel.to_string_lossy().to_string(),
            reason: reason.to_string(),
        });
    }

    fn store_file(&mut self, abs: &Path, rel: &Path, spec: &FileSpec) -> Result<()> {
        let rel_str = rel.to_string_lossy().to_string();
        if self.seen.contains(&rel_str) {
            return Ok(());
        }
        if let Some(pattern) = self.path_denied(rel) {
            let reason = format!("privacy rule {pattern}");
            self.excluded(rel, &reason);
            return Ok(());
        }
        if let Some(pattern) = self.target_denied(abs) {
            self.excluded(rel, &format!("symlink points to private path {pattern}"));
            return Ok(());
        }
        let meta = fs::metadata(abs).with_context(|| format!("Failed to read {}", abs.display()))?;
        let limit = spec
            .max_size_kb
            .map(|kb| kb * 1024)
            .unwrap_or(self.env.privacy.max_file_size());
        if meta.len() > limit {
            self.excluded(
                rel,
                &format!("file too large ({})", fsutil::human_size(meta.len())),
            );
            return Ok(());
        }
        let bytes = match fs::read(abs) {
            Ok(b) => b,
            Err(e) => {
                self.warn(format!("Failed to read ~/{rel_str}: {e}"));
                return Ok(());
            }
        };
        let was_symlink = fs::symlink_metadata(abs)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let (data, redactions) = if fsutil::is_binary(&bytes) {
            if !spec.allow_binary {
                self.excluded(rel, "binary file");
                return Ok(());
            }
            (bytes, Vec::new())
        } else if self.trusted && !self.env.privacy.redacts() {
            (bytes, Vec::new())
        } else {
            let text = String::from_utf8_lossy(&bytes);
            let scrubbed = self
                .env
                .privacy
                .scrub_text_with(&text, ScrubMode::for_path(rel));
            if scrubbed.private_key {
                self.excluded(rel, "contains private key");
                return Ok(());
            }
            (scrubbed.text.into_bytes(), scrubbed.redactions)
        };
        let stored = format!("home/{rel_str}");
        let mode = fsutil::mode_of(&meta);
        fsutil::write_file(&self.dir.join(&stored), &data, Some(mode & 0o700 | 0o600))?;
        self.seen.insert(rel_str.clone());
        self.record.files.push(FileEntry {
            rel: rel_str,
            stored,
            size: data.len() as u64,
            mode,
            redactions,
            was_symlink,
        });
        Ok(())
    }

    /// The deny-list pattern matched by the real file behind `abs`, when it
    /// is reached through a symlink (the file itself or a parent directory).
    /// Targets inside home are checked by their home-relative path, targets
    /// outside home (Nix store, external dotfiles…) by their file name.
    fn target_denied(&self, abs: &Path) -> Option<String> {
        let target = fs::canonicalize(abs).ok()?;
        let hit = match self
            .canonical_home
            .as_deref()
            .and_then(|h| target.strip_prefix(h).ok())
        {
            Some(rel) => self.path_denied(rel),
            None => target
                .file_name()
                .and_then(|n| self.path_denied(Path::new(n))),
        };
        hit.map(str::to_string)
    }

    /// Back up allowlisted keys of a preference domain.
    pub fn backup_defaults(&mut self, spec: &DefaultsSpec) -> Result<()> {
        let dict = match defaults::export(self.env, &spec.domain, spec.current_host) {
            Ok(Some(d)) => d,
            Ok(None) => return Ok(()),
            Err(e) => {
                self.warn(format!(
                    "Failed to read preferences {}: {e:#}",
                    spec.domain
                ));
                return Ok(());
            }
        };
        let (kept, dropped) = defaults::filter(&dict, spec, &self.env.privacy)?;
        if kept.is_empty() {
            return Ok(());
        }
        let stored = defaults::stored_name(&spec.domain, spec.current_host);
        if self.record.defaults.iter().any(|d| d.stored == stored) {
            return Ok(());
        }
        defaults::write_plist(&self.dir.join(&stored), &kept)?;
        self.record.defaults.push(DefaultsEntry {
            domain: spec.domain.clone(),
            current_host: spec.current_host,
            stored,
            keys: kept.keys().cloned().collect(),
            dropped,
            strip_nested: spec.strip_nested.clone(),
        });
        Ok(())
    }
}

/// Decides whether a directory can contain files matching any include glob,
/// so the walk can skip unrelated subtrees (plugin clones, runtimes …).
struct IncludeTree {
    /// Per include pattern: its components; `None` stands for `**`.
    patterns: Vec<Vec<Option<globset::GlobMatcher>>>,
}

impl IncludeTree {
    fn new(includes: &[String]) -> Result<Self> {
        let mut patterns = Vec::new();
        for inc in includes {
            let mut comps = Vec::new();
            for c in inc.split('/').filter(|c| !c.is_empty()) {
                comps.push(if c == "**" {
                    None
                } else {
                    Some(globset::Glob::new(c)?.compile_matcher())
                });
            }
            patterns.push(comps);
        }
        Ok(IncludeTree { patterns })
    }

    fn may_contain(&self, rel_dir: &Path) -> bool {
        let dir: Vec<String> = rel_dir
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        self.patterns.iter().any(|pat| {
            for (i, d) in dir.iter().enumerate() {
                match pat.get(i) {
                    Some(None) => return true,
                    // The last component of a pattern names files, not directories.
                    Some(Some(m)) if i + 1 < pat.len() => {
                        if !m.is_match(d) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            true
        })
    }
}

fn build_globs(patterns: &[String]) -> Result<globset::GlobSet> {
    let mut b = globset::GlobSetBuilder::new();
    for p in patterns {
        b.add(
            globset::GlobBuilder::new(p)
                .literal_separator(true)
                .build()?,
        );
    }
    Ok(b.build()?)
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

/// Outcome of restoring one item.
#[derive(Debug, Default, Clone)]
pub struct ItemReport {
    pub id: String,
    pub name: String,
    /// Changes performed.
    pub done: Vec<String>,
    /// Changes that would be performed (dry-run / sandbox).
    pub planned: Vec<String>,
    /// Nothing to do (already up to date, not applicable…).
    pub skipped: Vec<String>,
    /// Steps the user has to do by hand.
    pub manual: Vec<String>,
    pub warnings: Vec<String>,
    pub failed: Vec<String>,
    pub notes: Vec<String>,
    /// Processes to restart (`killall`) after the whole restore.
    pub restarts: Vec<String>,
}

pub struct RestoreCx<'a> {
    pub env: &'a Env,
    /// Item directory inside the snapshot.
    pub dir: PathBuf,
    /// What the backup recorded for this item.
    pub record: &'a ItemRecord,
    /// `$HOME` at backup time (for path rewriting).
    pub source_home: String,
    pub dry_run: bool,
    /// `--yes`: accept every confirmation with "yes".
    pub assume_yes: bool,
    pub report: ItemReport,
    rollback: &'a mut Rollback,
    /// Inside [`restore_trusted_files`](Self::restore_trusted_files):
    /// credential paths (`~/.ssh/…`) may be written.
    trusted: bool,
}

impl<'a> RestoreCx<'a> {
    pub fn new(
        env: &'a Env,
        dir: PathBuf,
        record: &'a ItemRecord,
        source_home: String,
        dry_run: bool,
        assume_yes: bool,
        rollback: &'a mut Rollback,
    ) -> Self {
        let report = ItemReport {
            id: record.id.clone(),
            name: record.name.clone(),
            ..Default::default()
        };
        RestoreCx {
            env,
            dir,
            record,
            source_home,
            dry_run,
            assume_yes,
            report,
            rollback,
            trusted: false,
        }
    }

    /// Whether system-level changes may actually be executed.
    pub fn can_mutate(&self) -> bool {
        !self.dry_run && !self.env.sandbox
    }

    /// Command that re-runs restore for `ids` from this snapshot (same
    /// `--home` / `--dry-run`), for "fix X, then run …" instructions.
    pub fn retry_command(&self, ids: &[&str]) -> String {
        // The item directory is `<snapshot>/<group>/<item>`.
        let snapshot = self.dir.parent().and_then(Path::parent).unwrap_or(&self.dir);
        let snapshot = std::path::absolute(snapshot).unwrap_or_else(|_| snapshot.to_path_buf());
        crate::engine::restore::retry_command(
            &snapshot,
            ids,
            self.dry_run,
            self.env.sandbox.then_some(self.env.home.as_path()),
        )
    }

    /// Note that this (dry-run / sandbox) run planned to install `program`.
    /// No-op in live runs, where the real program is looked up instead.
    pub fn plan_tool(&self, program: &str) {
        if !self.can_mutate() {
            self.env.plan_tool(program);
        }
    }

    /// `program` is available now, or — in dry-run / sandbox — an earlier item
    /// planned to install it, so this item should plan its steps too.
    pub fn has_tool(&self, program: &str) -> bool {
        self.env.has(program) || (!self.can_mutate() && self.env.tool_planned(program))
    }

    /// `program` only exists in the plan (dry-run / sandbox), not on disk:
    /// queries against it can't be run, treat its state as empty.
    pub fn tool_simulated(&self, program: &str) -> bool {
        !self.env.has(program) && !self.can_mutate() && self.env.tool_planned(program)
    }

    pub fn done(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        ui::ok(&msg);
        self.report.done.push(msg);
    }

    pub fn planned(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        ui::plan(&msg);
        self.report.planned.push(msg);
    }

    pub fn skipped(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if self.env.verbose {
            ui::dim(&msg);
        }
        self.report.skipped.push(msg);
    }

    pub fn manual(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        ui::todo(&msg);
        self.report.manual.push(msg);
    }

    pub fn warn(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        ui::warn(&msg);
        self.report.warnings.push(msg);
    }

    pub fn failed(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        ui::error(&msg);
        self.report.failed.push(msg);
    }

    /// Informational note shown in the final summary.
    pub fn note(&mut self, msg: impl Into<String>) {
        self.report.notes.push(msg.into());
    }

    /// Ask to `killall <process>` once the whole restore has finished.
    pub fn request_restart(&mut self, process: &str) {
        if !self.report.restarts.iter().any(|p| p == process) {
            self.report.restarts.push(process.to_string());
        }
    }

    pub fn artifact_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Read a text artifact written by [`BackupCx::write_artifact`].
    pub fn read_artifact(&self, name: &str) -> Result<Option<String>> {
        let p = self.artifact_path(name);
        match fs::read_to_string(&p) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("Failed to read {}", p.display())),
        }
    }

    /// Read a JSON artifact written by [`BackupCx::write_json`].
    pub fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        match self.read_artifact(name)? {
            Some(text) => Ok(Some(
                serde_json::from_str(&text).with_context(|| format!("Failed to parse {name}"))?,
            )),
            None => Ok(None),
        }
    }

    /// Run a read-only command (always executed, also in dry-run).
    pub fn query(&self, cmd: Cmd) -> Result<Output> {
        self.env.query(cmd)
    }

    /// Confirmation prompt. `--yes` → true; dry-run → true (so the plan shows
    /// everything); non-interactive → `default`.
    pub fn confirm(&self, prompt: &str, default: bool) -> bool {
        if self.assume_yes || self.dry_run || self.env.sandbox {
            return true;
        }
        ui::confirm(prompt, default).unwrap_or(default)
    }

    /// Execute a mutating command attached to the terminal (output streams to
    /// the user). In dry-run / sandbox mode it is only recorded as planned.
    /// Returns whether it succeeded (planned counts as success).
    pub fn exec(&mut self, cmd: Cmd) -> Result<bool> {
        let line = cmd.display();
        if !self.can_mutate() {
            self.planned(format!("Run {line}"));
            return Ok(true);
        }
        ui::command(&line);
        match self.env.runner.interactive(&cmd) {
            Ok(0) => {
                self.report.done.push(format!("Run {line}"));
                Ok(true)
            }
            Ok(code) => {
                self.failed(format!("{line} (exit code {code})"));
                Ok(false)
            }
            Err(e) => {
                self.failed(format!("{line}: {e:#}"));
                Ok(false)
            }
        }
    }

    /// Like [`exec`](Self::exec), but a non-zero exit is recorded as a warning
    /// instead of a failure — for steps whose failure the caller turns into a
    /// manual instruction (e.g. `mas install` without App Store sign-in).
    pub fn try_exec(&mut self, cmd: Cmd) -> Result<bool> {
        let line = cmd.display();
        if !self.can_mutate() {
            self.planned(format!("Run {line}"));
            return Ok(true);
        }
        ui::command(&line);
        match self.env.runner.interactive(&cmd) {
            Ok(0) => {
                self.report.done.push(format!("Run {line}"));
                Ok(true)
            }
            Ok(code) => {
                self.warn(format!("{line} did not succeed (exit code {code})"));
                Ok(false)
            }
            Err(e) => {
                self.warn(format!("{line}: {e:#}"));
                Ok(false)
            }
        }
    }

    /// Like [`exec`](Self::exec) but captures output and only prints it on failure.
    pub fn exec_quiet(&mut self, cmd: Cmd) -> Result<bool> {
        let line = cmd.display();
        if !self.can_mutate() {
            self.planned(format!("Run {line}"));
            return Ok(true);
        }
        ui::command(&line);
        match self.env.runner.capture(&cmd.timeout(None)) {
            Ok(out) if out.success() => {
                self.report.done.push(format!("Run {line}"));
                Ok(true)
            }
            Ok(out) => {
                let detail = last_lines(&format!("{}{}", out.stdout, out.stderr), 6);
                self.failed(format!("{line} (exit code {})\n{detail}", out.code));
                Ok(false)
            }
            Err(e) => {
                self.failed(format!("{line}: {e:#}"));
                Ok(false)
            }
        }
    }

    /// Warn when `app` is running: apps may overwrite restored preferences on quit.
    pub fn warn_if_running(&mut self, app: &str) {
        let running = self
            .env
            .query(Cmd::new("pgrep").args(["-x", app]))
            .map(|o| o.success())
            .unwrap_or(false);
        if running {
            self.warn(format!(
                "{app} is currently running; quit it before restoring or it may overwrite restored settings on exit"
            ));
        }
    }

    /// Restore every file recorded for this item.
    /// Restore the files of a credential item (see
    /// [`BackupCx::backup_trusted_path`]): credential paths may be written,
    /// private-data paths still may not.
    pub fn restore_trusted_files(&mut self) -> Result<()> {
        self.trusted = true;
        let result = self.restore_files();
        self.trusted = false;
        result
    }

    pub fn restore_files(&mut self) -> Result<()> {
        let record = self.record;
        for entry in &record.files {
            if let Err(e) = self.restore_file(entry) {
                self.failed(format!("~/{}: {e:#}", entry.rel));
            }
        }
        Ok(())
    }

    /// Resolve a `stored` path from the manifest: it must be a relative path
    /// below `<item dir>/<prefix>/`, stay inside the item directory once
    /// symlinks are resolved, and name a regular file.
    fn snapshot_file(&self, stored: &str, prefix: &str) -> std::result::Result<PathBuf, String> {
        let p = Path::new(stored);
        let mut comps = p.components();
        let prefixed = comps.next() == Some(std::path::Component::Normal(prefix.as_ref()))
            && comps.next().is_some();
        if !rollback::is_normal_rel(p) || !prefixed {
            return Err(format!("invalid stored path `{stored}` in snapshot"));
        }
        let joined = self.dir.join(p);
        let missing = || format!("missing {} in snapshot", joined.display());
        let canon = fs::canonicalize(&joined).map_err(|_| missing())?;
        // Check against the snapshot root (`<snapshot>/<group>/<item>`), not
        // just the item directory: a tampered snapshot could make the item or
        // group directory itself a symlink to somewhere else.
        let snapshot_root = self
            .dir
            .parent()
            .and_then(Path::parent)
            .unwrap_or(&self.dir);
        let root = fs::canonicalize(snapshot_root).map_err(|_| missing())?;
        let item = fs::canonicalize(&self.dir).map_err(|_| missing())?;
        if !canon.starts_with(&root) || !item.starts_with(&root) || !canon.starts_with(&item) {
            return Err(format!("`{stored}` points outside the snapshot directory"));
        }
        match fs::metadata(&canon) {
            Ok(m) if m.is_file() => Ok(canon),
            _ => Err(format!("`{stored}` in snapshot is not a regular file")),
        }
    }

    /// Restore a single recorded file into `$HOME`.
    pub fn restore_file(&mut self, entry: &FileEntry) -> Result<()> {
        let rel = Path::new(&entry.rel);
        if !rollback::is_normal_rel(rel) {
            self.failed(format!("Invalid path {}; skipped", entry.rel));
            return Ok(());
        }
        let denied = if self.trusted && rel.starts_with(TRUSTED_ROOT) {
            let inbound = rel
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("authorized_keys"));
            if inbound { Some("authorized_keys") } else { self.env.privacy.path_denied_trusted(rel) }
        } else {
            self.env.privacy.path_denied(rel)
        };
        if denied.is_some() {
            self.failed(format!(
                "~/{} matches a privacy rule; refusing to restore",
                entry.rel
            ));
            return Ok(());
        }
        let shown = format!("~/{}", entry.rel);
        let src = match self.snapshot_file(&entry.stored, "home") {
            Ok(p) => p,
            Err(why) => {
                self.failed(format!("{shown}: {why}; skipped"));
                return Ok(());
            }
        };
        // Never write (or even read) through a symlinked directory below home:
        // it may belong to a dotfiles repository or lead out of a `--home` sandbox.
        if let Some(link) = rollback::symlinked_ancestor(&self.env.home, rel) {
            let link = format!("~/{}", link.display());
            self.skipped(format!(
                "{shown} has a symlinked parent directory {link} (possibly managed by a dotfiles repo); skipped"
            ));
            self.report.warnings.push(format!(
                "{shown} has a symlinked parent directory {link}; not overwritten"
            ));
            return Ok(());
        }
        let dest = self.env.home.join(rel);
        let live_meta = fs::symlink_metadata(&dest).ok();
        if let Some(m) = &live_meta {
            if m.file_type().is_symlink() {
                self.skipped(format!(
                    "{shown} is a symlink (possibly managed by a dotfiles repo); skipped"
                ));
                self.report
                    .warnings
                    .push(format!("{shown} is a symlink; not overwritten"));
                return Ok(());
            }
            if m.is_dir() {
                self.failed(format!(
                    "{shown} is a directory; cannot overwrite with a file"
                ));
                return Ok(());
            }
        }
        let mut data = fs::read(&src)
            .with_context(|| format!("Missing {} in snapshot", src.display()))?;
        let mut unresolved = 0;
        let mut resolved = 0;
        let mut shell_safe = false;
        if !fsutil::is_binary(&data) {
            let mut text = String::from_utf8(data).expect("checked utf-8");
            let new_home = self.env.home.to_string_lossy().to_string();
            if !self.source_home.is_empty() && self.source_home != new_home {
                text = fsutil::replace_home(&text, &self.source_home, &new_home);
            }
            let shell = is_shell_source(rel);
            if shell && text.contains(SHELL_PLACEHOLDER) {
                text = text.replace(SHELL_PLACEHOLDER, REDACTED);
            }
            if text.contains(REDACTED) {
                let placeholders = text.matches(REDACTED).count();
                let live = fs::read_to_string(&dest)
                    .ok()
                    .map(|l| if shell { l.replace(SHELL_PLACEHOLDER, REDACTED) } else { l });
                let (merged, n) = privacy::merge_redacted(&text, live.as_deref());
                // The current file holds secrets that could not be matched
                // to the backup's placeholders: overwriting it would replace
                // working values with placeholders. Keep it and say how to
                // apply the backup by hand.
                let live_secrets = live
                    .as_deref()
                    .map_or(0, |l| self.env.privacy.count_secrets(l, ScrubMode::for_path(rel)));
                if n > 0 && live_secrets > placeholders - n {
                    let s_word = if n == 1 { "secret" } else { "secrets" };
                    self.skipped(format!(
                        "{shown} not overwritten (local file contains unmatched secrets)"
                    ));
                    self.manual(format!(
                        "{shown} kept local version: {n} redacted {s_word} in the backup could not be matched to the local file; overwriting would lose local secrets. To apply the backup, merge manually from {}",
                        src.display()
                    ));
                    return Ok(());
                }
                text = merged;
                unresolved = n;
                resolved = placeholders.saturating_sub(n);
                if unresolved > 0 && shell {
                    text = text.replace(REDACTED, SHELL_PLACEHOLDER);
                    shell_safe = true;
                }
            }
            data = text.into_bytes();
        }
        let s_word = if unresolved == 1 { "secret" } else { "secrets" };
        let reminder = if shell_safe {
            Some(format!(
                "{shown}: {unresolved} redacted {s_word} written as placeholder {SHELL_PLACEHOLDER} (safe for shell startup); replace with real values"
            ))
        } else if unresolved > 0 {
            Some(format!(
                "{shown}: {unresolved} redacted {s_word} ({REDACTED}); fill in manually"
            ))
        } else {
            None
        };
        if live_meta.is_some() && fs::read(&dest).ok().as_deref() == Some(data.as_slice()) {
            self.skipped(format!("{shown} is up to date"));
            if let Some(r) = reminder {
                self.manual(r);
            }
            return Ok(());
        }
        // Never widen permissions: snapshot mode without unsafe bits, no more
        // than the file currently has, owner-only once live secrets are merged in.
        let mut mode = entry.mode & RESTORE_MODE_MASK;
        if let Some(m) = live_meta.as_ref().filter(|m| m.is_file()) {
            mode &= fsutil::mode_of(m);
        }
        if resolved > 0 {
            mode &= 0o700;
        }
        let verb = if live_meta.is_some() {
            "Overwrite"
        } else {
            "Create"
        };
        if self.dry_run {
            self.planned(format!("{verb} {shown}"));
        } else {
            self.rollback.save_file(&self.env.home, &entry.rel, &data)?;
            fsutil::write_file(&dest, &data, Some(mode))?;
            self.done(format!("{verb} {shown}"));
        }
        if let Some(r) = reminder {
            self.manual(r);
        }
        Ok(())
    }

    /// Restore every preference domain recorded for this item (merge, not replace).
    pub fn restore_defaults(&mut self) -> Result<()> {
        let record = self.record;
        for entry in &record.defaults {
            if let Err(e) = self.restore_domain(entry) {
                self.failed(format!("Preferences {}: {e:#}", entry.domain));
            }
        }
        Ok(())
    }

    fn restore_domain(&mut self, entry: &DefaultsEntry) -> Result<()> {
        if !defaults::valid_domain(&entry.domain) {
            self.failed(format!(
                "Invalid preference domain {:?}; skipped",
                entry.domain
            ));
            return Ok(());
        }
        let label = if entry.current_host {
            format!("{} (currentHost)", entry.domain)
        } else {
            entry.domain.clone()
        };
        let src = match self.snapshot_file(&entry.stored, "defaults") {
            Ok(p) => p,
            Err(why) => {
                self.failed(format!("Preferences {label}: {why}; skipped"));
                return Ok(());
            }
        };
        let mut backup = defaults::read_plist(&src)?;
        let new_home = self.env.home.to_string_lossy().to_string();
        if !self.source_home.is_empty() && self.source_home != new_home {
            let mut v = plist::Value::Dictionary(backup);
            defaults::rewrite_home(&mut v, &self.source_home, &new_home);
            backup = v.into_dictionary().unwrap_or_default();
        }
        let current =
            defaults::export(self.env, &entry.domain, entry.current_host)?.unwrap_or_default();
        let (merged, changed) = defaults::merge_stripped(&current, &backup, &entry.strip_nested);
        if changed.is_empty() {
            self.skipped(format!("Preferences {label} are up to date"));
            return Ok(());
        }
        let preview = preview_list(&changed, 6);
        let key_word = if changed.len() == 1 { "key" } else { "keys" };
        if !self.can_mutate() {
            self.planned(format!(
                "Update preferences {label}: {} {key_word} ({preview})",
                changed.len()
            ));
            return Ok(());
        }
        self.rollback.save_defaults(
            &entry.domain,
            entry.current_host,
            &current,
            &merged,
            &changed,
            &entry.strip_nested,
        )?;
        if let Err(e) = defaults::import(self.env, &entry.domain, entry.current_host, &merged) {
            let msg = format!("{e:#}");
            if msg.contains("Could not write")
                || msg.contains("not permitted")
                || msg.contains("Permission")
            {
                self.manual(format!(
                    "macOS denied writing preferences {label}: grant Full Disk Access to your terminal in System Settings › Privacy & Security › Full Disk Access, then re-run {}",
                    self.retry_command(&[self.record.id.as_str()])
                ));
                return Ok(());
            }
            return Err(e);
        }
        self.done(format!(
            "Update preferences {label}: {} {key_word} ({preview})",
            changed.len()
        ));
        Ok(())
    }
}

/// Shell startup files and scripts (zsh / bash / sh / fish / nushell), where
/// an unresolved `<timepill:redacted>` placeholder is a syntax error that
/// stops the rest of the file from loading.
fn is_shell_source(rel: &Path) -> bool {
    const NAMES: &[&str] = &[
        ".zshenv",
        ".zprofile",
        ".zshrc",
        ".zlogin",
        ".zlogout",
        ".zsh_aliases",
        ".zimrc",
        ".zpreztorc",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".bash_aliases",
        ".profile",
        ".kshrc",
        ".mkshrc",
        ".aliases",
        ".alias",
        ".functions",
        ".exports",
        ".path",
        ".extra",
        ".direnvrc",
        "direnvrc",
    ];
    const EXTENSIONS: &[&str] = &["sh", "bash", "zsh", "ksh", "fish", "nu", "zsh-theme"];
    const DIRS: &[&str] = &[
        ".zfunc",
        ".zsh",
        ".config/zsh",
        ".config/shell",
        ".config/fish",
        ".config/nushell",
        ".bashrc.d",
        ".oh-my-zsh/custom",
        "Library/Application Support/nushell",
    ];
    let name = rel
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let ext = rel
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    NAMES.contains(&name.as_str())
        || name.starts_with(".zshrc.")
        || name.starts_with(".bashrc.")
        || EXTENSIONS.contains(&ext.as_str())
        || DIRS.iter().any(|d| rel.starts_with(d))
        || rel == Path::new(".local/bin/env")
}

fn preview_list(items: &[String], max: usize) -> String {
    let mut s = items
        .iter()
        .take(max)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > max {
        s.push_str(&format!(", … ({} total)", items.len()));
    }
    s
}

fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..]
        .iter()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Helpers for unit tests of items.
#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::runner::mock::MockRunner;

    /// A sandboxed [`Env`] rooted at `home` using `runner`.
    pub fn env(home: &Path, runner: Arc<MockRunner>) -> Env {
        Env {
            home: home.to_path_buf(),
            sandbox: true,
            runner,
            privacy: PrivacyFilter::new(&[]).unwrap(),
            verbose: false,
            planned_tools: Default::default(),
        }
    }

    /// A non-sandboxed env (system mutations "allowed" — use with a MockRunner only!).
    pub fn live_env(home: &Path, runner: Arc<MockRunner>) -> Env {
        Env {
            sandbox: false,
            ..env(home, runner)
        }
    }

    /// An [`Env`] whose runner is a [`FakeDefaults`].
    pub fn fake_env(home: &Path, runner: Arc<FakeDefaults>, sandbox: bool) -> Env {
        Env {
            home: home.to_path_buf(),
            sandbox,
            runner,
            privacy: PrivacyFilter::new(&[]).unwrap(),
            verbose: false,
            planned_tools: Default::default(),
        }
    }

    /// Minimal stand-in for the `defaults` tool: one in-memory domain that
    /// supports `export -`, `import <file>` (replaces the domain) and
    /// `delete <key>`. Every command line is recorded in `calls`.
    pub struct FakeDefaults {
        pub name: String,
        pub dict: std::sync::Mutex<plist::Dictionary>,
        pub calls: std::sync::Mutex<Vec<String>>,
    }

    impl FakeDefaults {
        pub fn new(name: &str, dict: plist::Dictionary) -> Self {
            FakeDefaults {
                name: name.to_string(),
                dict: std::sync::Mutex::new(dict),
                calls: Default::default(),
            }
        }
    }

    impl Runner for FakeDefaults {
        fn capture(&self, cmd: &Cmd) -> Result<Output> {
            self.calls.lock().unwrap().push(cmd.display());
            let a: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
            let mut d = self.dict.lock().unwrap();
            if cmd.program != "defaults" || a.get(1) != Some(&self.name.as_str()) {
                return Ok(Output::fail(127, "unexpected command"));
            }
            Ok(match a.as_slice() {
                ["export", _, "-"] => {
                    let mut buf = Vec::new();
                    plist::Value::Dictionary(d.clone()).to_writer_xml(&mut buf)?;
                    Output::ok(String::from_utf8(buf)?)
                }
                ["import", _, path] => {
                    *d = defaults::read_plist(Path::new(path))?;
                    Output::ok("")
                }
                ["delete", _, key] => match d.remove(key) {
                    Some(_) => Output::ok(""),
                    None => Output::fail(1, "does not exist"),
                },
                _ => Output::fail(127, "unexpected command"),
            })
        }

        fn interactive(&self, _: &Cmd) -> Result<i32> {
            Ok(127)
        }

        fn which(&self, _: &str) -> Option<PathBuf> {
            None
        }
    }

    /// Run `item.backup` into `snapshot_item_dir`, returning the record.
    pub fn backup(item: &dyn crate::modules::Item, env: &Env, dir: &Path) -> Result<ItemRecord> {
        let record = ItemRecord::new(item.id(), item.group(), item.name());
        let mut cx = BackupCx::new(env, dir.to_path_buf(), record);
        item.backup(&mut cx)?;
        Ok(cx.record)
    }

    /// Run `item.restore` from `dir` with `record`.
    pub fn restore(
        item: &dyn crate::modules::Item,
        env: &Env,
        dir: &Path,
        record: &ItemRecord,
        dry_run: bool,
    ) -> Result<ItemReport> {
        let mut rollback = Rollback::disabled();
        let mut cx = RestoreCx::new(
            env,
            dir.to_path_buf(),
            record,
            env.home.to_string_lossy().to_string(),
            dry_run,
            true,
            &mut rollback,
        );
        item.restore(&mut cx)?;
        Ok(cx.report)
    }
}

#[cfg(test)]
mod tests {
    use super::testing;
    use super::*;
    use crate::catalog::{ConfigItem, ConfigItemSpec};
    use crate::modules::Group;
    use crate::runner::mock::MockRunner;

    fn spec() -> ConfigItemSpec {
        ConfigItemSpec {
            id: "shell.test".into(),
            group: Group::Shell,
            name: "Test".into(),
            description: String::new(),
            default: true,
            app: None,
            restart: vec![],
            notes: vec![],
            files: vec![
                FileSpec::file("~/.zshrc"),
                FileSpec::dir(
                    "~/.config/fish",
                    &["config.fish", "functions/**", "conf.d/*.fish"],
                ),
                FileSpec::file("~/.missing"),
            ],
            defaults: vec![],
        }
    }

    #[test]
    fn file_backup_applies_privacy_and_restores() {
        let src_home = tempfile::tempdir().unwrap();
        let h = src_home.path();
        fs::write(
            h.join(".zshrc"),
            "alias g=git\nexport OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n",
        )
        .unwrap();
        fs::create_dir_all(h.join(".config/fish/functions")).unwrap();
        fs::create_dir_all(h.join(".config/fish/conf.d")).unwrap();
        fs::write(h.join(".config/fish/config.fish"), "set -g x 1\n").unwrap();
        fs::write(h.join(".config/fish/fish_variables"), "SETUVAR secret\n").unwrap();
        fs::write(
            h.join(".config/fish/functions/ll.fish"),
            "function ll; ls -l; end\n",
        )
        .unwrap();
        fs::write(h.join(".config/fish/conf.d/a.fish"), "# a\n").unwrap();
        fs::write(h.join(".config/fish/conf.d/notes.txt"), "not included\n").unwrap();
        fs::write(h.join(".config/fish/functions/bin.fish"), b"\x00\x01binary").unwrap();

        let runner = Arc::new(MockRunner::new());
        let env = testing::env(h, runner.clone());
        let snap = tempfile::tempdir().unwrap();
        let item = ConfigItem::new(spec());
        let record = testing::backup(&item, &env, snap.path()).unwrap();

        let rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                ".zshrc",
                ".config/fish/conf.d/a.fish",
                ".config/fish/config.fish",
                ".config/fish/functions/ll.fish"
            ]
        );
        let stored = fs::read_to_string(snap.path().join("home/.zshrc")).unwrap();
        assert!(!stored.contains("sk-abc"));
        assert_eq!(record.files[0].redactions.len(), 1);
        assert!(record.excluded.iter().any(|e| e.path.ends_with("bin.fish")));
        assert!(
            !snap
                .path()
                .join("home/.config/fish/fish_variables")
                .exists()
        );

        // Restore into a fresh home that already has the live secret.
        let dst_home = tempfile::tempdir().unwrap();
        fs::write(
            dst_home.path().join(".zshrc"),
            "export OPENAI_API_KEY=sk-livelivelivelivelivelive\n",
        )
        .unwrap();
        let env2 = testing::env(dst_home.path(), runner);
        let report = testing::restore(&item, &env2, snap.path(), &record, false).unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let restored = fs::read_to_string(dst_home.path().join(".zshrc")).unwrap();
        assert_eq!(
            restored,
            "alias g=git\nexport OPENAI_API_KEY=sk-livelivelivelivelivelive\n"
        );
        assert!(report.manual.is_empty());
        assert!(
            dst_home
                .path()
                .join(".config/fish/functions/ll.fish")
                .exists()
        );

        // Second restore is a no-op.
        let report = testing::restore(&item, &env2, snap.path(), &record, false).unwrap();
        assert!(report.done.is_empty(), "{:?}", report.done);
    }

    #[test]
    fn include_tree_prunes_unrelated_dirs() {
        let t = IncludeTree::new(&[
            "*.lua".into(),
            "themes/**".into(),
            "profiles/*/settings.json".into(),
        ])
        .unwrap();
        assert!(t.may_contain(Path::new("themes")));
        assert!(t.may_contain(Path::new("themes/a/b")));
        assert!(t.may_contain(Path::new("profiles/work")));
        assert!(!t.may_contain(Path::new("profiles/work/deeper")));
        assert!(!t.may_contain(Path::new("plugins")));
        let all = IncludeTree::new(&["**".into()]).unwrap();
        assert!(all.may_contain(Path::new("x/y")));
    }

    // M3: a dry run plans later steps against tools an earlier item planned.
    #[test]
    fn planned_tools_only_count_in_simulated_runs() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let record = ItemRecord::new("apps.casks", Group::Apps, "x");
        let mut rb = Rollback::disabled();
        let env = testing::env(home.path(), runner.clone());
        {
            let cx = RestoreCx::new(&env, home.path().to_path_buf(), &record, String::new(), false, true, &mut rb);
            assert!(!cx.has_tool("brew"));
            cx.plan_tool("brew");
            assert!(cx.has_tool("brew"));
            assert!(cx.tool_simulated("brew"));
        }
        // Live runs never pretend: only real programs count.
        let live = testing::live_env(home.path(), runner);
        let cx = RestoreCx::new(&live, home.path().to_path_buf(), &record, String::new(), false, true, &mut rb);
        cx.plan_tool("brew");
        assert!(!cx.has_tool("brew"));
        assert!(!cx.tool_simulated("brew"));
    }

    #[test]
    fn dry_run_changes_nothing() {
        let src_home = tempfile::tempdir().unwrap();
        fs::write(src_home.path().join(".zshrc"), "alias g=git\n").unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(src_home.path(), runner.clone());
        let snap = tempfile::tempdir().unwrap();
        let item = ConfigItem::new(spec());
        let record = testing::backup(&item, &env, snap.path()).unwrap();
        let dst = tempfile::tempdir().unwrap();
        let env2 = testing::env(dst.path(), runner);
        let report = testing::restore(&item, &env2, snap.path(), &record, true).unwrap();
        assert_eq!(report.planned.len(), 1);
        assert!(!dst.path().join(".zshrc").exists());
    }

    /// Item directory with `home/<rel>` copies and the matching record.
    fn snapshot(files: &[(&str, &str, u32)]) -> (tempfile::TempDir, ItemRecord) {
        let snap = tempfile::tempdir().unwrap();
        let mut record = ItemRecord::new("shell.test", Group::Shell, "Test");
        for (rel, content, mode) in files {
            let stored = format!("home/{rel}");
            fsutil::write_file(&snap.path().join(&stored), content.as_bytes(), Some(0o600))
                .unwrap();
            record.files.push(FileEntry {
                rel: rel.to_string(),
                stored,
                size: content.len() as u64,
                mode: *mode,
                redactions: vec![],
                was_symlink: false,
            });
        }
        (snap, record)
    }

    /// Restore `record` with a real rollback journal in `env.home`.
    fn restore_journaled(env: &Env, dir: &Path, record: &ItemRecord) -> ItemReport {
        let mut rb = Rollback::new(&env.home, "snap");
        let source_home = env.home.to_string_lossy().to_string();
        let mut cx = RestoreCx::new(
            env,
            dir.to_path_buf(),
            record,
            source_home,
            false,
            true,
            &mut rb,
        );
        cx.restore_files().unwrap();
        cx.restore_defaults().unwrap();
        cx.report
    }

    fn mode(p: &Path) -> u32 {
        fsutil::mode_of(&fs::metadata(p).unwrap())
    }

    // R2: a symlinked directory below home is never written (or read) through.
    #[test]
    fn restore_skips_symlinked_parent_dirs() {
        let (snap, record) = snapshot(&[
            (".config/nvim/init.lua", "-- FROM SNAPSHOT\n", 0o644),
            (".zshrc", "alias g=git\n", 0o644),
        ]);
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let outside = tmp.path().join("outside/nvim");
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("init.lua"), "-- ORIGINAL OUTSIDE\n").unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".config/nvim")).unwrap();
        let env = testing::env(&home, Arc::new(MockRunner::new()));
        let report = restore_journaled(&env, snap.path(), &record);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(
            fs::read_to_string(outside.join("init.lua")).unwrap(),
            "-- ORIGINAL OUTSIDE\n"
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("~/.config/nvim") && w.contains("symlink")),
            "{:?}",
            report.warnings
        );
        assert_eq!(
            fs::read_to_string(home.join(".zshrc")).unwrap(),
            "alias g=git\n"
        );
        assert_eq!(report.done, vec!["Create ~/.zshrc"]);
    }

    // R7 follow-up: a symlinked item directory can't pull in outside files.
    #[test]
    fn symlinked_item_dir_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(outside.path().join("home")).unwrap();
        fs::write(outside.path().join("home/.zshrc"), "stolen\n").unwrap();
        let snap = tempfile::tempdir().unwrap();
        fs::create_dir_all(snap.path().join("shell")).unwrap();
        std::os::unix::fs::symlink(outside.path(), snap.path().join("shell/zsh")).unwrap();
        let mut record = ItemRecord::new("shell.zsh", Group::Shell, "Zsh");
        record.files.push(FileEntry {
            rel: ".zshrc".into(),
            stored: "home/.zshrc".into(),
            size: 7,
            mode: 0o644,
            redactions: vec![],
            was_symlink: false,
        });
        let dst = tempfile::tempdir().unwrap();
        let env = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let mut rb = Rollback::disabled();
        let mut cx = RestoreCx::new(
            &env,
            snap.path().join("shell/zsh"),
            &record,
            String::new(),
            false,
            true,
            &mut rb,
        );
        cx.restore_files().unwrap();
        assert!(!dst.path().join(".zshrc").exists());
        assert!(!cx.report.failed.is_empty());
    }

    // A live file whose secrets can't be matched is kept, not overwritten
    // with placeholders; a live file without secrets is replaced as usual.
    #[test]
    fn unmatched_live_secrets_keep_the_live_file() {
        let backup = format!("[model_providers.deepseek]\napi_key = \"{REDACTED}\"\ntheme = \"dark\"\n");
        let (snap, record) = snapshot(&[(".codex/config.toml", &backup, 0o600)]);
        let dst = tempfile::tempdir().unwrap();
        let live = "[model_providers.anthropic]\napi_key = \"sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123\"\ntheme = \"light\"\n";
        fs::create_dir_all(dst.path().join(".codex")).unwrap();
        fs::write(dst.path().join(".codex/config.toml"), live).unwrap();
        let env = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let report = restore_journaled(&env, snap.path(), &record);
        assert_eq!(fs::read_to_string(dst.path().join(".codex/config.toml")).unwrap(), live);
        assert!(report.manual.iter().any(|m| m.contains("kept local version")), "{:?}", report.manual);
        // Without secrets in the live file the backup version is restored.
        fs::write(dst.path().join(".codex/config.toml"), "theme = \"light\"\n").unwrap();
        let report = restore_journaled(&env, snap.path(), &record);
        assert_eq!(fs::read_to_string(dst.path().join(".codex/config.toml")).unwrap(), backup);
        assert!(report.manual.iter().any(|m| m.contains("fill in manually")), "{:?}", report.manual);
    }

    // R4: unresolved placeholders in shell files become a plain word, so
    // the file still parses (functions, multi-line strings, comments …).
    #[test]
    fn unresolved_secrets_in_shell_files_stay_valid_shell() {
        let zshrc = format!(
            "alias g=git\nexport OPENAI_API_KEY={REDACTED}\nif true; then\n  export GH_TOKEN=\"{REDACTED}\" # gh\nfi\ngpt() {{ OPENAI_API_KEY={REDACTED} command gpt \"$@\"\n}}\nexport MULTI=\"{REDACTED}\nsecond-line\"\nexport PATH=\"$HOME/bin:$PATH\"  # old key: {REDACTED}\necho ZSHRC_REST_LOADED\n"
        );
        let profile = format!("f() {{\n  export X_API_KEY={REDACTED}\n}}\necho rest\n");
        let toml = format!("model = \"x\"\napi_key = \"{REDACTED}\"\n");
        let (snap, record) = snapshot(&[
            (".zshrc", &zshrc, 0o644),
            (".profile", &profile, 0o644),
            (
                ".config/fish/conf.d/keys.fish",
                &format!("set -gx API_KEY {REDACTED}\n"),
                0o644,
            ),
            (".codex/config.toml", &toml, 0o600),
        ]);
        let dst = tempfile::tempdir().unwrap();
        let env = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let report = restore_journaled(&env, snap.path(), &record);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let restored = fs::read_to_string(dst.path().join(".zshrc")).unwrap();
        assert_eq!(restored, zshrc.replace(REDACTED, SHELL_PLACEHOLDER));
        // Parse-only checks: the files are valid shell, and every line runs.
        for (shell, file) in [
            ("/bin/bash", ".zshrc"),
            ("/bin/zsh", ".zshrc"),
            ("/bin/bash", ".profile"),
            ("/bin/sh", ".profile"),
        ] {
            if Path::new(shell).exists() {
                let st = std::process::Command::new(shell)
                    .arg("-n")
                    .arg(dst.path().join(file))
                    .status()
                    .unwrap();
                assert!(st.success(), "{shell} -n rejects the restored {file}");
            }
        }
        let fish = fs::read_to_string(dst.path().join(".config/fish/conf.d/keys.fish")).unwrap();
        assert_eq!(fish, format!("set -gx API_KEY {SHELL_PLACEHOLDER}\n"));
        // Other formats keep the placeholder in place.
        assert_eq!(
            fs::read_to_string(dst.path().join(".codex/config.toml")).unwrap(),
            toml
        );
        let zsh_note = report.manual.iter().find(|m| m.starts_with("~/.zshrc")).unwrap();
        assert!(zsh_note.contains("5 redacted secrets") && zsh_note.contains(SHELL_PLACEHOLDER), "{zsh_note}");
        let toml_note = report.manual.iter().find(|m| m.starts_with("~/.codex")).unwrap();
        assert!(toml_note.contains("fill in manually"), "{toml_note}");
        // Running restore again changes nothing but still reminds the user.
        let report = restore_journaled(&env, snap.path(), &record);
        assert!(report.done.is_empty(), "{:?}", report.done);
        assert!(report.manual.iter().any(|m| m.starts_with("~/.zshrc")));
        // A filled-in value is kept by later restores.
        let filled = restored.replacen(
            &format!("export OPENAI_API_KEY={SHELL_PLACEHOLDER}"),
            "export OPENAI_API_KEY=sk-live",
            1,
        );
        fs::write(dst.path().join(".zshrc"), &filled).unwrap();
        restore_journaled(&env, snap.path(), &record);
        assert!(
            fs::read_to_string(dst.path().join(".zshrc"))
                .unwrap()
                .contains("export OPENAI_API_KEY=sk-live\n")
        );
    }

    // R4 follow-up: a backup of a restored file (placeholder word) restored
    // elsewhere still yields one placeholder per secret and a reminder.
    #[test]
    fn shell_placeholder_round_trips_without_stacking() {
        let zshrc = format!("export OPENAI_API_KEY={SHELL_PLACEHOLDER}\n");
        let (snap, record) = snapshot(&[(".zshrc", &zshrc, 0o644)]);
        let dst = tempfile::tempdir().unwrap();
        let env = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let report = restore_journaled(&env, snap.path(), &record);
        assert_eq!(fs::read_to_string(dst.path().join(".zshrc")).unwrap(), zshrc);
        assert!(report.manual.iter().any(|m| m.contains("1 redacted secret")), "{:?}", report.manual);
    }

    #[test]
    fn shell_source_detection() {
        for p in [
            ".zshrc",
            ".zshrc.local",
            ".bash_profile",
            ".profile",
            ".aliases",
            ".config/zsh/exports",
            ".zfunc/mkcd",
            "x/y.sh",
            ".config/fish/config.fish",
            ".config/nushell/env.nu",
            ".local/bin/env",
            ".oh-my-zsh/custom/a.zsh",
        ] {
            assert!(is_shell_source(Path::new(p)), "{p}");
        }
        for p in [
            ".codex/config.toml",
            ".gitconfig",
            ".npmrc",
            ".config/zed/settings.json",
            ".zsh_plugins.txt.bak.json",
        ] {
            assert!(!is_shell_source(Path::new(p)), "{p}");
        }
    }

    // R5: undo after a restore keeps files the user edited afterwards.
    #[test]
    fn undo_after_restore_preserves_later_edits() {
        let (snap, record) = snapshot(&[
            (
                ".zshrc",
                &format!("export OPENAI_API_KEY={REDACTED}\nalias g=git\n"),
                0o644,
            ),
            (".gitconfig", "[user]\n\tname = snap\n", 0o644),
            (".vimrc", "set nu\n", 0o644),
        ]);
        let dst = tempfile::tempdir().unwrap();
        let h = dst.path();
        fs::write(h.join(".gitconfig"), "[user]\n\tname = before\n").unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new()));
        restore_journaled(&env, snap.path(), &record);
        // The user fills in the key and keeps working.
        let edited = "export OPENAI_API_KEY=sk-handtyped\nalias g=git\nalias ll='ls -l'\n";
        fs::write(h.join(".zshrc"), edited).unwrap();
        crate::engine::rollback::undo(&env, None, false, true).unwrap();
        assert_eq!(fs::read_to_string(h.join(".zshrc")).unwrap(), edited);
        assert_eq!(
            fs::read_to_string(h.join(".gitconfig")).unwrap(),
            "[user]\n\tname = before\n"
        );
        assert!(!h.join(".vimrc").exists());
    }

    // R7: manifest paths and modes are validated.
    #[test]
    fn manifest_paths_and_modes_are_validated() {
        let tmp = tempfile::tempdir().unwrap();
        let planted = tmp.path().join("planted.txt");
        fs::write(&planted, "PLANTED-FILE-OUTSIDE-SNAPSHOT\n").unwrap();
        let (snap, mut record) = snapshot(&[
            (".a", "a\n", 0o6777),
            (".b", "b\n", 0o644),
            (".c", "c\n", 0o644),
            (".d", "d\n", 0o644),
            (".e", "e\n", 0o644),
        ]);
        record.files[1].stored = planted.to_string_lossy().to_string();
        record.files[2].stored = "home/../../planted.txt".into();
        std::os::unix::fs::symlink(&planted, snap.path().join("home/link")).unwrap();
        record.files[3].stored = "home/link".into();
        fs::create_dir_all(snap.path().join("defaults")).unwrap();
        fs::write(snap.path().join("defaults/e"), "e\n").unwrap();
        record.files[4].stored = "defaults/e".into();
        let dst = tempfile::tempdir().unwrap();
        let env = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let report = restore_journaled(&env, snap.path(), &record);
        assert_eq!(report.failed.len(), 4, "{:?}", report.failed);
        for rel in [".b", ".c", ".d", ".e"] {
            assert!(!dst.path().join(rel).exists(), "{rel}");
        }
        // setuid/setgid/sticky and group/other write are dropped.
        assert_eq!(mode(&dst.path().join(".a")), 0o755);
    }

    // R7: an invalid domain or stored plist never reaches `defaults`.
    #[test]
    fn manifest_defaults_entries_are_validated() {
        let snap = tempfile::tempdir().unwrap();
        let mut d = plist::Dictionary::new();
        d.insert("k".into(), plist::Value::Boolean(true));
        defaults::write_plist(&snap.path().join("defaults/x.plist"), &d).unwrap();
        let outside = tempfile::tempdir().unwrap();
        defaults::write_plist(&outside.path().join("o.plist"), &d).unwrap();
        let mut record = ItemRecord::new("macos.x", Group::Macos, "X");
        let entry = |domain: &str, stored: String| DefaultsEntry {
            domain: domain.into(),
            current_host: false,
            stored,
            keys: vec!["k".into()],
            dropped: vec![],
            strip_nested: vec![],
        };
        record
            .defaults
            .push(entry("/tmp/evil", "defaults/x.plist".into()));
        record.defaults.push(entry("", "defaults/x.plist".into()));
        record.defaults.push(entry(
            "com.example",
            outside.path().join("o.plist").to_string_lossy().to_string(),
        ));
        record
            .defaults
            .push(entry("com.example", "defaults/../../o.plist".into()));
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(home.path(), runner.clone());
        let report = restore_journaled(&env, snap.path(), &record);
        assert_eq!(report.failed.len(), 4, "{:?}", report.failed);
        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
    }

    // R9: overwriting never widens the permissions of an existing file.
    #[test]
    fn overwrite_never_widens_permissions() {
        let npmrc = format!("registry=https://r.example/\n//r.example/:_authToken={REDACTED}\n");
        let (snap, record) = snapshot(&[
            (".npmrc", &npmrc, 0o644),
            (".gitconfig", "[core]\n", 0o644),
            (".tool", "x\n", 0o644),
            (".new", "n\n", 0o644),
        ]);
        let dst = tempfile::tempdir().unwrap();
        let h = dst.path();
        let live = concat!("registry=https://old.example/\n//r.example/:_authToken=np", "m_LIVELIVELIVELIVELIVELIVELIVELIVE1234\n");
        fsutil::write_file(&h.join(".npmrc"), live.as_bytes(), Some(0o600)).unwrap();
        fsutil::write_file(&h.join(".gitconfig"), b"[old]\n", Some(0o600)).unwrap();
        // Live secrets merged into a group-readable file make it owner-only.
        let tool = format!("token = {REDACTED}\ncolor = blue\n");
        fsutil::write_file(
            &snap.path().join("home/.tool"),
            tool.as_bytes(),
            Some(0o600),
        )
        .unwrap();
        fsutil::write_file(
            &h.join(".tool"),
            b"token = abcdefghijklmnopqrstuvwxyz123456\ncolor = red\n",
            Some(0o644),
        )
        .unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new()));
        let report = restore_journaled(&env, snap.path(), &record);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let restored = fs::read_to_string(h.join(".npmrc")).unwrap();
        assert!(
            restored.contains("npm_LIVE") && restored.contains("r.example/\n"),
            "{restored}"
        );
        assert_eq!(mode(&h.join(".npmrc")), 0o600);
        assert_eq!(mode(&h.join(".gitconfig")), 0o600);
        assert_eq!(
            fs::read_to_string(h.join(".tool")).unwrap(),
            "token = abcdefghijklmnopqrstuvwxyz123456\ncolor = blue\n"
        );
        assert_eq!(
            mode(&h.join(".tool")),
            0o600,
            "live secrets merged in: owner-only"
        );
        assert_eq!(
            mode(&h.join(".new")),
            0o644,
            "new files get the snapshot mode"
        );
    }

    // R6: restore journals only the keys it changed; undo keeps later changes.
    #[test]
    fn defaults_restore_and_undo_touch_only_changed_keys() {
        let snap = tempfile::tempdir().unwrap();
        let int = |v: i64| plist::Value::Integer(v.into());
        let mut backup = plist::Dictionary::new();
        backup.insert("a".into(), int(5));
        defaults::write_plist(&snap.path().join("defaults/com.example.plist"), &backup).unwrap();
        let mut record = ItemRecord::new("macos.x", Group::Macos, "X");
        record.defaults.push(DefaultsEntry {
            domain: "com.example".into(),
            current_host: false,
            stored: "defaults/com.example.plist".into(),
            keys: vec!["a".into()],
            dropped: vec![],
            strip_nested: vec![],
        });
        let mut live = plist::Dictionary::new();
        live.insert("a".into(), int(1));
        live.insert("b".into(), int(2));
        let fake = Arc::new(testing::FakeDefaults::new("com.example", live));
        let home = tempfile::tempdir().unwrap();
        let env = testing::fake_env(home.path(), fake.clone(), false);
        let report = restore_journaled(&env, snap.path(), &record);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(fake.dict.lock().unwrap().get("a"), Some(&int(5)));
        // The user changes b and adds a key after the restore.
        fake.dict.lock().unwrap().insert("b".into(), int(3));
        fake.dict
            .lock()
            .unwrap()
            .insert("c_new_pref".into(), plist::Value::Boolean(true));
        crate::engine::rollback::undo(&env, None, false, true).unwrap();
        let mut expected = plist::Dictionary::new();
        expected.insert("a".into(), int(1));
        expected.insert("b".into(), int(3));
        expected.insert("c_new_pref".into(), plist::Value::Boolean(true));
        assert_eq!(*fake.dict.lock().unwrap(), expected);
    }

    // P8: symlinked files are checked against the deny-list by their target.
    #[test]
    fn symlink_targets_are_checked_against_the_deny_list() {
        let tmp = tempfile::tempdir().unwrap();
        let h = tmp.path().join("home");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(h.join(".ssh")).unwrap();
        fs::create_dir_all(h.join(".config/fish/conf.d")).unwrap();
        fs::create_dir_all(h.join("dotfiles/fish")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            h.join(".ssh/config"),
            "Host symlinked-bastion.acme.example\n  User root\n",
        )
        .unwrap();
        fs::write(h.join("dotfiles/fish/abbr.fish"), "abbr g git\n").unwrap();
        fs::write(outside.join("plain.fish"), "set -g x 1\n").unwrap();
        fs::write(outside.join("x.key"), "not really a key\n").unwrap();
        let conf = h.join(".config/fish/conf.d");
        std::os::unix::fs::symlink(h.join(".ssh/config"), conf.join("hosts.fish")).unwrap();
        std::os::unix::fs::symlink(h.join("dotfiles/fish/abbr.fish"), conf.join("dot.fish"))
            .unwrap();
        std::os::unix::fs::symlink(outside.join("plain.fish"), conf.join("out.fish")).unwrap();
        std::os::unix::fs::symlink(outside.join("x.key"), conf.join("key.fish")).unwrap();
        fs::write(conf.join("plain.fish"), "set -g y 2\n").unwrap();
        std::os::unix::fs::symlink(h.join(".ssh/config"), h.join(".hosts")).unwrap();
        let mut s = spec();
        s.files.push(FileSpec::file("~/.hosts"));
        let env = testing::env(&h, Arc::new(MockRunner::new()));
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&ConfigItem::new(s), &env, snap.path()).unwrap();
        let mut rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
        rels.sort();
        assert_eq!(
            rels,
            vec![
                ".config/fish/conf.d/dot.fish",
                ".config/fish/conf.d/out.fish",
                ".config/fish/conf.d/plain.fish"
            ]
        );
        let reason = |p: &str| {
            record
                .excluded
                .iter()
                .find(|e| e.path == p)
                .map(|e| e.reason.clone())
                .unwrap_or_default()
        };
        assert!(reason(".config/fish/conf.d/hosts.fish").contains("symlink points to private path .ssh/**"));
        assert!(reason(".config/fish/conf.d/key.fish").contains("**/*.key"));
        assert!(reason(".hosts").contains(".ssh/**"));
        let stored = crate::fsutil::dir_size(snap.path());
        assert_eq!(stored.1, 3);
        assert!(!format!("{record:?}").contains("bastion"));
    }

    #[test]
    fn exec_is_suppressed_in_sandbox() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(home.path(), runner.clone());
        let record = ItemRecord::new("homebrew.x", Group::Homebrew, "x");
        let mut rb = Rollback::disabled();
        let mut cx = RestoreCx::new(
            &env,
            home.path().to_path_buf(),
            &record,
            String::new(),
            false,
            true,
            &mut rb,
        );
        assert!(cx.exec(Cmd::new("brew").arg("install")).unwrap());
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(cx.report.planned.len(), 1);

        let env = testing::live_env(home.path(), runner.clone());
        let mut cx = RestoreCx::new(
            &env,
            home.path().to_path_buf(),
            &record,
            String::new(),
            false,
            true,
            &mut rb,
        );
        assert!(cx.exec(Cmd::new("brew").arg("install")).unwrap());
        assert_eq!(runner.interactive_calls(), vec!["brew install"]);
    }
}
