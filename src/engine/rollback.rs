//! Rollback journal: before restore overwrites a file or a preference domain,
//! the previous state is saved under
//! `~/.local/state/timepill/rollback/<id>/` (mode 0700, never part of a
//! backup). `timepill undo` puts it back.
//!
//! Undo never destroys changes made *after* the restore: every file entry
//! records a hash of what restore wrote, and every preference entry records
//! the keys restore changed together with the value it wrote. Files / keys
//! that no longer hold what restore wrote are skipped with a warning.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};

use crate::context::Env;
use crate::defaults;
use crate::fsutil;
use crate::ui;

const JOURNAL: &str = "journal.json";

/// Keys of the plist that holds the changes of a [`Entry::DefaultsKeys`].
const BEFORE: &str = "before";
const WRITTEN: &str = "written";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub created_at: String,
    pub snapshot: String,
    /// Set once an undo finished without errors (entries skipped because they
    /// were changed after the restore don't count as errors).
    #[serde(default)]
    pub undone: bool,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Entry {
    File {
        rel: String,
        existed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        /// [`content_hash`] of the bytes restore wrote. `None` in journals of
        /// older versions (undo then can't detect later edits).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        written_hash: Option<String>,
        /// This entry has been reverted by `timepill undo`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        undone: bool,
    },
    /// A whole preference domain before the restore (journals of older versions).
    Defaults {
        domain: String,
        current_host: bool,
        /// Plist inside the journal directory.
        saved: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        undone: bool,
    },
    /// The keys of a preference domain restore changed. A separate `kind`, so
    /// older timepill binaries (e.g. the copy in an old snapshot's `bin/`)
    /// reject the journal instead of importing `changes` as a whole domain.
    DefaultsKeys {
        domain: String,
        current_host: bool,
        /// Plist inside the journal directory: `{before: {…}, written: {…}}`
        /// with the previous value of each changed key (absent = the key
        /// didn't exist) and the value restore wrote.
        changes: String,
        keys: Vec<String>,
        /// Nested keys ignored when comparing values (see `DefaultsSpec::strip_nested`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        strip_nested: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        undone: bool,
    },
}

impl Entry {
    fn is_undone(&self) -> bool {
        match self {
            Entry::File { undone, .. }
            | Entry::Defaults { undone, .. }
            | Entry::DefaultsKeys { undone, .. } => *undone,
        }
    }

    fn mark_undone(&mut self) {
        match self {
            Entry::File { undone, .. }
            | Entry::Defaults { undone, .. }
            | Entry::DefaultsKeys { undone, .. } => *undone = true,
        }
    }
}

pub struct Rollback {
    dir: Option<PathBuf>,
    journal: Journal,
}

pub fn rollback_root(home: &Path) -> PathBuf {
    home.join(".local/state/timepill/rollback")
}

/// Stable content fingerprint stored in the journal (FNV-1a 64 + length).
/// Only used to notice that a file changed after the restore, not for security.
pub fn content_hash(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("fnv1a64:{}:{h:016x}", bytes.len())
}

/// A non-empty relative path made only of normal components (no `/`, `..`, `.`).
pub fn is_normal_rel(path: &Path) -> bool {
    path.components().next().is_some()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// The first proper ancestor of `rel` (relative to `home`, `home` itself
/// excluded) that is a symbolic link. Writing below such a directory would
/// land in the link target, e.g. a dotfiles repository or a path outside a
/// `--home` sandbox.
pub fn symlinked_ancestor(home: &Path, rel: &Path) -> Option<PathBuf> {
    let parent = rel.parent()?;
    let mut prefix = PathBuf::new();
    for c in parent.components() {
        prefix.push(c);
        match fs::symlink_metadata(home.join(&prefix)) {
            Ok(m) if m.file_type().is_symlink() => return Some(prefix),
            Ok(_) => {}
            // Deeper components can't exist either.
            Err(_) => return None,
        }
    }
    None
}

impl Rollback {
    /// A journal for a new restore run.
    pub fn new(home: &Path, snapshot: &str) -> Self {
        let now = chrono::Local::now();
        let id = now.format("%Y-%m-%d_%H%M%S").to_string();
        let mut dir = rollback_root(home).join(&id);
        let mut n = 1;
        while dir.exists() {
            n += 1;
            dir = rollback_root(home).join(format!("{id}-{n}"));
        }
        Rollback {
            dir: Some(dir),
            journal: Journal {
                created_at: now.to_rfc3339(),
                snapshot: snapshot.to_string(),
                undone: false,
                entries: Vec::new(),
            },
        }
    }

    /// A journal that records nothing (dry-run, tests).
    pub fn disabled() -> Self {
        Rollback {
            dir: None,
            journal: Journal {
                created_at: String::new(),
                snapshot: String::new(),
                undone: false,
                entries: Vec::new(),
            },
        }
    }

    pub fn is_empty(&self) -> bool {
        self.journal.entries.is_empty()
    }

    pub fn id(&self) -> Option<String> {
        self.dir
            .as_ref()
            .and_then(|d| d.file_name())
            .map(|n| n.to_string_lossy().to_string())
    }

    fn flush(&self) -> Result<()> {
        if let Some(dir) = &self.dir {
            let text = serde_json::to_string_pretty(&self.journal)?;
            fsutil::write_file(&dir.join(JOURNAL), text.as_bytes(), Some(0o600))?;
        }
        Ok(())
    }

    fn ensure_dir(&self) -> Result<()> {
        if let Some(dir) = &self.dir {
            fsutil::ensure_private_dir(dir)?;
        }
        Ok(())
    }

    /// Save `home/rel` (if it exists) before it gets overwritten with
    /// `written`. The first call for a path saves the original; every call
    /// records the hash of the bytes about to be written, so `undo` can tell
    /// whether the file was edited afterwards.
    pub fn save_file(&mut self, home: &Path, rel: &str, written: &[u8]) -> Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        let hash = content_hash(written);
        let existing = self.journal.entries.iter_mut().find_map(|e| match e {
            Entry::File {
                rel: r,
                written_hash,
                ..
            } if r == rel => Some(written_hash),
            _ => None,
        });
        if let Some(written_hash) = existing {
            *written_hash = Some(hash);
            return self.flush();
        }
        let rel_path = Path::new(rel);
        if !is_normal_rel(rel_path) {
            bail!("Invalid path {rel}");
        }
        if let Some(link) = symlinked_ancestor(home, rel_path) {
            bail!(
                "~/{} is a symlink; refusing to write ~/{rel}",
                link.display()
            );
        }
        self.ensure_dir()?;
        let src = home.join(rel);
        let entry = match fs::symlink_metadata(&src) {
            Ok(m) if m.is_file() => {
                let bytes = fs::read(&src)
                    .with_context(|| format!("Failed to back up original file {}", src.display()))?;
                fsutil::write_file(&dir.join("files").join(rel), &bytes, Some(0o600))?;
                Entry::File {
                    rel: rel.to_string(),
                    existed: true,
                    mode: Some(fsutil::mode_of(&m)),
                    written_hash: Some(hash),
                    undone: false,
                }
            }
            Ok(_) => bail!("{} is not a regular file", src.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Entry::File {
                rel: rel.to_string(),
                existed: false,
                mode: None,
                written_hash: Some(hash),
                undone: false,
            },
            Err(e) => return Err(e).with_context(|| format!("Failed to read {}", src.display())),
        };
        self.journal.entries.push(entry);
        self.flush()
    }

    /// Record the keys of a preference domain that restore is about to change:
    /// their previous value in `current` (or absence) and the value in
    /// `merged` that will be written. Several items may change the same
    /// domain in one run; the first previous value of a key is kept.
    pub fn save_defaults(
        &mut self,
        domain: &str,
        current_host: bool,
        current: &Dictionary,
        merged: &Dictionary,
        changed: &[String],
        strip_nested: &[String],
    ) -> Result<()> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        if changed.is_empty() {
            return Ok(());
        }
        self.ensure_dir()?;
        let idx = self.journal.entries.iter().position(|e| {
            matches!(e, Entry::DefaultsKeys { domain: d, current_host: h, .. } if d == domain && *h == current_host)
        });
        let (saved, mut before, mut written, mut keys, mut strip) = match idx {
            Some(i) => {
                let Entry::DefaultsKeys {
                    changes,
                    keys,
                    strip_nested,
                    ..
                } = &self.journal.entries[i]
                else {
                    unreachable!()
                };
                let (before, written) = read_changes(&dir.join(changes))?;
                (
                    changes.clone(),
                    before,
                    written,
                    keys.clone(),
                    strip_nested.clone(),
                )
            }
            None => (
                self.unique_saved_name(domain, current_host),
                Dictionary::new(),
                Dictionary::new(),
                Vec::new(),
                Vec::new(),
            ),
        };
        for key in changed {
            if !keys.contains(key) {
                keys.push(key.clone());
                if let Some(v) = current.get(key) {
                    before.insert(key.clone(), v.clone());
                }
            }
            match merged.get(key) {
                Some(v) => {
                    written.insert(key.clone(), v.clone());
                }
                None => {
                    written.remove(key);
                }
            }
        }
        for s in strip_nested {
            if !strip.contains(s) {
                strip.push(s.clone());
            }
        }
        let mut changes = Dictionary::new();
        changes.insert(BEFORE.into(), Value::Dictionary(before));
        changes.insert(WRITTEN.into(), Value::Dictionary(written));
        defaults::write_plist(&dir.join(&saved), &changes)?;
        let entry = Entry::DefaultsKeys {
            domain: domain.to_string(),
            current_host,
            changes: saved,
            keys,
            strip_nested: strip,
            undone: false,
        };
        match idx {
            Some(i) => self.journal.entries[i] = entry,
            None => self.journal.entries.push(entry),
        }
        self.flush()
    }

    fn unique_saved_name(&self, domain: &str, current_host: bool) -> String {
        let base = defaults::stored_name(domain, current_host);
        let stem = base.strip_suffix(".plist").unwrap_or(&base).to_string();
        let taken = |name: &str| {
            self.journal
                .entries
                .iter()
                .any(|e| matches!(e, Entry::Defaults { saved: f, .. } | Entry::DefaultsKeys { changes: f, .. } if f == name))
        };
        let mut name = base.clone();
        let mut n = 1;
        while taken(&name) {
            n += 1;
            name = format!("{stem}-{n}.plist");
        }
        name
    }
}

fn read_changes(path: &Path) -> Result<(Dictionary, Dictionary)> {
    let mut d = defaults::read_plist(path)?;
    let mut take = |k: &str| match d.remove(k) {
        Some(Value::Dictionary(v)) => Ok(v),
        None => Ok(Dictionary::new()),
        Some(_) => bail!("Invalid format in {}", path.display()),
    };
    let before = take(BEFORE)?;
    let written = take(WRITTEN)?;
    Ok((before, written))
}

/// Available journals, newest first.
pub fn list(home: &Path) -> Vec<(String, Journal)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(rollback_root(home)) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path().join(JOURNAL);
        if let Ok(text) = fs::read_to_string(&p)
            && let Ok(j) = serde_json::from_str::<Journal>(&text)
        {
            out.push((e.file_name().to_string_lossy().to_string(), j));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out
}

/// What undo will do with a file entry.
#[derive(Debug, PartialEq, Eq)]
enum FilePlan {
    /// Write the saved original back (`existed`) or delete the created file.
    Revert,
    /// The file is already in its pre-restore state.
    Clean,
    /// Left alone; the reason is shown to the user.
    Skip(String),
}

fn plan_file(
    env: &Env,
    dir: &Path,
    rel: &str,
    existed: bool,
    written_hash: Option<&str>,
) -> Result<FilePlan> {
    let rel_path = Path::new(rel);
    if !is_normal_rel(rel_path) {
        bail!("Invalid path {rel} in rollback journal");
    }
    if let Some(link) = symlinked_ancestor(&env.home, rel_path) {
        return Ok(FilePlan::Skip(format!(
            "~/{rel} has a symlinked parent directory ~/{}; skipped",
            link.display()
        )));
    }
    let path = env.home.join(rel);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Recreating a deleted original loses nothing.
            return Ok(if existed {
                FilePlan::Revert
            } else {
                FilePlan::Clean
            });
        }
        Err(e) => return Err(e).with_context(|| format!("Failed to read {}", path.display())),
    };
    if !meta.is_file() {
        if !existed {
            // The file restore created is gone; leave whatever is there now.
            return Ok(FilePlan::Clean);
        }
        if meta.file_type().is_symlink() {
            return Ok(FilePlan::Skip(format!(
                "~/{rel} became a symlink after restore; skipped"
            )));
        }
        // A directory (or other non-file) is in the way: an error, so the
        // journal stays pending and the next `timepill undo` retries it.
        bail!(
            "~/{rel} is no longer a regular file (e.g. a directory); cannot write back original. Resolve it and re-run `timepill undo` to retry"
        );
    }
    let current = fs::read(&path).with_context(|| format!("Failed to read {}", path.display()))?;
    if existed {
        let original = fs::read(dir.join("files").join(rel))
            .with_context(|| format!("Missing original copy of ~/{rel} in rollback journal"))?;
        if current == original {
            return Ok(FilePlan::Clean);
        }
    }
    match written_hash {
        // Journal of an older version: no way to detect later edits.
        None => Ok(FilePlan::Revert),
        Some(h) if content_hash(&current) == h => Ok(FilePlan::Revert),
        Some(_) => Ok(FilePlan::Skip(format!(
            "~/{rel} was modified after restore; skipped (keeping current contents)"
        ))),
    }
}

/// What undo will do with a (current-format) preference entry.
#[derive(Debug, Default)]
struct DefaultsPlan {
    /// Live domain at planning time.
    current: Dictionary,
    /// Keys to set back to their previous value.
    set: Vec<(String, Value)>,
    /// Keys restore added (absent before): delete them.
    delete: Vec<String>,
    /// Keys changed again after the restore: left alone.
    skipped: Vec<String>,
}

impl DefaultsPlan {
    fn is_noop(&self) -> bool {
        self.set.is_empty() && self.delete.is_empty()
    }

    /// The domain content to import: live values with the reverted keys.
    fn adjusted(&self) -> Dictionary {
        let mut d = self.current.clone();
        for k in &self.delete {
            d.remove(k);
        }
        for (k, v) in &self.set {
            d.insert(k.clone(), v.clone());
        }
        d
    }

    fn changed_keys(&self) -> Vec<String> {
        self.set
            .iter()
            .map(|(k, _)| k.clone())
            .chain(self.delete.iter().cloned())
            .collect()
    }
}

fn plan_defaults(
    current: Dictionary,
    before: &Dictionary,
    written: &Dictionary,
    keys: &[String],
    strip: &[String],
) -> DefaultsPlan {
    let mut plan = DefaultsPlan::default();
    for key in keys {
        let cur = current.get(key);
        let old = before.get(key);
        if defaults::same_value(cur, old, strip) {
            continue; // already in the pre-restore state
        }
        if defaults::same_value(cur, written.get(key), strip) {
            match old {
                Some(v) => plan.set.push((key.clone(), v.clone())),
                None => plan.delete.push(key.clone()),
            }
        } else {
            plan.skipped.push(key.clone());
        }
    }
    plan.current = current;
    plan
}

fn load_defaults_plan(
    env: &Env,
    dir: &Path,
    domain: &str,
    current_host: bool,
    saved: &str,
    keys: &[String],
    strip: &[String],
) -> Result<DefaultsPlan> {
    let (before, written) = read_changes(&dir.join(saved))?;
    let current = defaults::export(env, domain, current_host)?.unwrap_or_default();
    Ok(plan_defaults(current, &before, &written, keys, strip))
}

fn preview(keys: &[String]) -> String {
    let mut s = keys.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
    if keys.len() > 6 {
        s.push_str(&format!(", … ({} total)", keys.len()));
    }
    s
}

/// Print what undo will do with `entry`; returns whether it would change anything.
fn describe(env: &Env, dir: &Path, entry: &Entry) -> bool {
    match entry {
        Entry::File {
            rel,
            existed,
            written_hash,
            ..
        } => match plan_file(env, dir, rel, *existed, written_hash.as_deref()) {
            Ok(FilePlan::Revert) if *existed => {
                ui::info(&format!("Revert ~/{rel}"));
                true
            }
            Ok(FilePlan::Revert) => {
                ui::info(&format!("Remove ~/{rel} (created during restore)"));
                true
            }
            Ok(FilePlan::Clean) => {
                ui::dim(&format!("~/{rel} is already in its pre-restore state"));
                false
            }
            Ok(FilePlan::Skip(why)) => {
                ui::warn(&why);
                false
            }
            Err(e) => {
                ui::error(&format!("~/{rel}: {e:#}"));
                false
            }
        },
        Entry::Defaults { domain, .. } | Entry::DefaultsKeys { domain, .. } if env.sandbox => {
            ui::dim(&format!("[sandbox] Skip preferences {domain}"));
            false
        }
        Entry::Defaults { domain, .. } => {
            ui::info(&format!(
                "Revert preferences {domain} (legacy journal: restoring entire domain)"
            ));
            true
        }
        Entry::DefaultsKeys {
            domain,
            current_host,
            changes,
            keys,
            strip_nested,
            ..
        } => match load_defaults_plan(env, dir, domain, *current_host, changes, keys, strip_nested)
        {
            Ok(plan) => {
                if !plan.skipped.is_empty() {
                    ui::warn(&format!(
                        "Preferences {domain} key(s) {} were modified after restore; skipped",
                        preview(&plan.skipped)
                    ));
                }
                if plan.is_noop() {
                    ui::dim(&format!(
                        "Preferences {domain} are already in their pre-restore state"
                    ));
                    false
                } else {
                    let changed = plan.changed_keys();
                    let word = if changed.len() == 1 { "key" } else { "keys" };
                    ui::info(&format!(
                        "Revert preferences {domain}: {} {word} ({})",
                        changed.len(),
                        preview(&changed)
                    ));
                    true
                }
            }
            Err(e) => {
                ui::error(&format!("Preferences {domain}: {e:#}"));
                false
            }
        },
    }
}

/// Result of undoing one entry.
enum Outcome {
    /// Reverted (or already in the pre-restore state).
    Done,
    /// Deliberately left alone (changed after the restore, sandbox…); the
    /// reason was listed before the confirmation.
    Skipped,
}

fn undo_entry(env: &Env, dir: &Path, entry: &Entry) -> Result<Outcome> {
    match entry {
        Entry::File {
            rel,
            existed,
            mode,
            written_hash,
            ..
        } => {
            match plan_file(env, dir, rel, *existed, written_hash.as_deref())? {
                FilePlan::Clean => {}
                FilePlan::Skip(_) => return Ok(Outcome::Skipped),
                FilePlan::Revert if *existed => {
                    let bytes = fs::read(dir.join("files").join(rel))
                        .with_context(|| {
                            format!("Missing original copy of ~/{rel} in rollback journal")
                        })?;
                    fsutil::write_file(&env.home.join(rel), &bytes, *mode)?;
                }
                FilePlan::Revert => {
                    fs::remove_file(env.home.join(rel))
                        .with_context(|| format!("Failed to remove ~/{rel}"))?;
                }
            }
            Ok(Outcome::Done)
        }
        Entry::Defaults { .. } | Entry::DefaultsKeys { .. } if env.sandbox => Ok(Outcome::Skipped),
        Entry::Defaults {
            domain,
            current_host,
            saved,
            ..
        } => {
            // Journal of an older version: the whole previous domain.
            let dict = defaults::read_plist(&dir.join(saved))?;
            defaults::import(env, domain, *current_host, &dict)?;
            Ok(Outcome::Done)
        }
        Entry::DefaultsKeys {
            domain,
            current_host,
            changes,
            keys,
            strip_nested,
            ..
        } => {
            let plan =
                load_defaults_plan(env, dir, domain, *current_host, changes, keys, strip_nested)?;
            for key in &plan.delete {
                defaults::delete_key(env, domain, *current_host, key)?;
            }
            if !plan.set.is_empty() {
                defaults::import(env, domain, *current_host, &plan.adjusted())?;
            }
            // Keys changed after the restore stay pending for `undo <id>`.
            Ok(if plan.skipped.is_empty() {
                Outcome::Done
            } else {
                Outcome::Skipped
            })
        }
    }
}

fn entry_label(entry: &Entry) -> String {
    match entry {
        Entry::File { rel, .. } => format!("~/{rel}"),
        Entry::Defaults { domain, .. } | Entry::DefaultsKeys { domain, .. } => {
            format!("Preferences {domain}")
        }
    }
}

/// Undo a restore run (the most recent one not yet undone by default).
pub fn undo(env: &Env, id: Option<&str>, dry_run: bool, yes: bool) -> Result<()> {
    let journals = list(&env.home);
    let (id, mut journal) = match id {
        Some(id) => journals
            .into_iter()
            .find(|(i, _)| i == id)
            .with_context(|| format!("Rollback journal {id} not found"))?,
        None => journals
            .into_iter()
            .find(|(_, j)| !j.undone)
            .context("No restore records available to undo")?,
    };
    let dir = rollback_root(&env.home).join(&id);
    ui::title(&format!("Undo restore {id} (from snapshot {})", journal.snapshot));
    let pending: Vec<usize> = (0..journal.entries.len())
        .filter(|&i| !journal.entries[i].is_undone())
        .collect();
    if pending.is_empty() {
        ui::ok("This restore has already been fully undone; nothing to do");
        return Ok(());
    }
    if journal.undone {
        ui::warn("This restore was already undone; re-checking any remaining entries");
    }
    let mut actionable = 0;
    for &i in &pending {
        if describe(env, &dir, &journal.entries[i]) {
            actionable += 1;
        }
    }
    if dry_run {
        ui::dim("(--dry-run: no changes made)");
        return Ok(());
    }
    if actionable > 0 && !yes && !ui::confirm("Confirm undo?", false)? {
        ui::warn("Cancelled");
        return Ok(());
    }
    let mut failures = 0;
    let mut skipped = 0;
    for &i in pending.iter().rev() {
        match undo_entry(env, &dir, &journal.entries[i]) {
            Ok(Outcome::Done) => journal.entries[i].mark_undone(),
            Ok(Outcome::Skipped) => skipped += 1,
            Err(err) => {
                failures += 1;
                ui::error(&format!("{}: {err:#}", entry_label(&journal.entries[i])));
            }
        }
    }
    // Entries that failed stay pending, so the next `timepill undo` retries
    // this journal (and only them) instead of moving on to an older restore.
    journal.undone = failures == 0;
    let text = serde_json::to_string_pretty(&journal)?;
    fsutil::write_file(&dir.join(JOURNAL), text.as_bytes(), Some(0o600))?;
    if failures > 0 {
        let word = if failures == 1 { "entry" } else { "entries" };
        bail!(
            "{failures} {word} failed during undo; fix the issue and re-run `timepill undo` to retry"
        );
    }
    if skipped > 0 {
        let word = if skipped == 1 { "entry was" } else { "entries were" };
        ui::ok(&format!(
            "Undone ({skipped} {word} modified after restore or could not be written safely; current contents kept. Re-check with: timepill undo {id})"
        ));
    } else {
        ui::ok("Undone. Some system settings may require logging out or restarting apps to take effect.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing::{self, FakeDefaults};
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    fn journal(h: &Path) -> (String, Journal) {
        list(h).into_iter().next().unwrap()
    }

    #[test]
    fn save_and_undo_files() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        fs::write(h.join(".zshrc"), "old").unwrap();
        let mut rb = Rollback::new(h, "snap");
        rb.save_file(h, ".zshrc", b"new").unwrap();
        rb.save_file(h, ".new", b"created").unwrap();
        rb.save_file(h, ".zshrc", b"new").unwrap(); // second save keeps the original
        fs::write(h.join(".zshrc"), "new").unwrap();
        fs::write(h.join(".new"), "created").unwrap();
        assert_eq!(list(h).len(), 1);
        let env = testing::env(h, Arc::new(MockRunner::new()));
        undo(&env, None, false, true).unwrap();
        assert_eq!(fs::read_to_string(h.join(".zshrc")).unwrap(), "old");
        assert!(!h.join(".new").exists());
        assert!(list(h)[0].1.undone);
        assert!(
            undo(&env, None, false, true).is_err(),
            "nothing left to undo"
        );
    }

    #[test]
    fn content_hash_is_stable() {
        // Journals persist across versions: the fingerprint must never change.
        assert_eq!(content_hash(b""), "fnv1a64:0:cbf29ce484222325");
        assert_eq!(content_hash(b"a"), "fnv1a64:1:af63dc4c8601ec8c");
        assert_ne!(content_hash(b"ab"), content_hash(b"ba"));
    }

    // R5: edits made after the restore survive an undo.
    #[test]
    fn undo_keeps_files_edited_after_restore() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        fs::write(h.join(".gitconfig"), "old git").unwrap();
        fs::write(h.join(".vimrc"), "old vim").unwrap();
        let mut rb = Rollback::new(h, "snap");
        for (rel, data) in [
            (".gitconfig", "restored git"),
            (".vimrc", "restored vim"),
            (".zshrc", "restored zsh"),
            (".tmux.conf", "restored tmux"),
        ] {
            rb.save_file(h, rel, data.as_bytes()).unwrap();
            fs::write(h.join(rel), data).unwrap();
        }
        // The user edits two files (one existed before, one was created).
        fs::write(h.join(".vimrc"), "restored vim\nuser edit").unwrap();
        fs::write(h.join(".zshrc"), "export KEY=hand-typed").unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new()));
        undo(&env, None, false, true).unwrap();
        assert_eq!(fs::read_to_string(h.join(".gitconfig")).unwrap(), "old git");
        assert!(!h.join(".tmux.conf").exists());
        assert_eq!(
            fs::read_to_string(h.join(".vimrc")).unwrap(),
            "restored vim\nuser edit"
        );
        assert_eq!(
            fs::read_to_string(h.join(".zshrc")).unwrap(),
            "export KEY=hand-typed"
        );
        let (id, j) = journal(h);
        assert!(j.undone, "skipped entries are not failures");
        // Undoing the same journal again never touches files re-created since.
        fs::write(h.join(".tmux.conf"), "re-created by the user").unwrap();
        undo(&env, Some(&id), false, true).unwrap();
        assert_eq!(
            fs::read_to_string(h.join(".tmux.conf")).unwrap(),
            "re-created by the user"
        );
        assert_eq!(
            fs::read_to_string(h.join(".zshrc")).unwrap(),
            "export KEY=hand-typed"
        );
    }

    #[test]
    fn plan_lists_modified_files() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let mut rb = Rollback::new(h, "snap");
        rb.save_file(h, ".zshrc", b"restored").unwrap();
        fs::write(h.join(".zshrc"), "restored").unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new()));
        let dir = rollback_root(h).join(rb.id().unwrap());
        let hash = Some(content_hash(b"restored"));
        assert_eq!(
            plan_file(&env, &dir, ".zshrc", false, hash.as_deref()).unwrap(),
            FilePlan::Revert
        );
        fs::write(h.join(".zshrc"), "edited").unwrap();
        assert!(
            matches!(plan_file(&env, &dir, ".zshrc", false, hash.as_deref()).unwrap(), FilePlan::Skip(m) if m.contains("modified after restore"))
        );
        // Journals of older versions (no hash) keep the previous behaviour.
        assert_eq!(
            plan_file(&env, &dir, ".zshrc", false, None).unwrap(),
            FilePlan::Revert
        );
        fs::remove_file(h.join(".zshrc")).unwrap();
        assert_eq!(
            plan_file(&env, &dir, ".zshrc", false, hash.as_deref()).unwrap(),
            FilePlan::Clean
        );
        // dry-run lists but changes nothing
        fs::write(h.join(".zshrc"), "restored").unwrap();
        undo(&env, None, true, true).unwrap();
        assert!(h.join(".zshrc").exists());
        assert!(!journal(h).1.undone);
    }

    // R8 (reviewer's repro): a directory in place of an overwritten file is a
    // failure that keeps the journal pending; once it's cleared the retry works.
    #[test]
    fn obstructed_file_keeps_journal_pending() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        fs::create_dir_all(h.join(".codex")).unwrap();
        fs::write(h.join(".codex/config.toml"), "orig").unwrap();
        let mut rb = Rollback::new(h, "snap");
        rb.save_file(h, ".codex/config.toml", b"restored").unwrap();
        rb.save_file(h, ".created", b"new").unwrap();
        fs::remove_file(h.join(".codex/config.toml")).unwrap();
        fs::create_dir_all(h.join(".codex/config.toml/sub")).unwrap();
        fs::create_dir_all(h.join(".created")).unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new()));
        assert!(undo(&env, None, false, true).is_err());
        let j = journal(h).1;
        assert!(!j.undone);
        assert!(!j.entries[0].is_undone());
        assert!(
            j.entries[1].is_undone(),
            "a created file that is gone is done"
        );
        assert!(h.join(".created").is_dir(), "the user's directory is kept");
        fs::remove_dir_all(h.join(".codex/config.toml")).unwrap();
        undo(&env, None, false, true).unwrap();
        assert_eq!(
            fs::read_to_string(h.join(".codex/config.toml")).unwrap(),
            "orig"
        );
        assert!(journal(h).1.undone);
    }

    #[test]
    fn deleted_original_is_recreated() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        fs::write(h.join(".zshrc"), "orig").unwrap();
        let mut rb = Rollback::new(h, "snap");
        rb.save_file(h, ".zshrc", b"restored").unwrap();
        fs::remove_file(h.join(".zshrc")).unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new()));
        undo(&env, None, false, true).unwrap();
        assert_eq!(fs::read_to_string(h.join(".zshrc")).unwrap(), "orig");
    }

    // R2: neither the journal nor undo writes through a symlinked parent directory.
    #[test]
    fn symlinked_parent_is_never_written_through() {
        let tmp = tempfile::tempdir().unwrap();
        let h = tmp.path().join("home");
        let outside = tmp.path().join("outside/nvim");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(h.join(".config")).unwrap();
        fs::write(outside.join("init.lua"), "-- outside").unwrap();
        std::os::unix::fs::symlink(&outside, h.join(".config/nvim")).unwrap();
        assert_eq!(
            symlinked_ancestor(&h, Path::new(".config/nvim/init.lua")),
            Some(PathBuf::from(".config/nvim"))
        );
        assert_eq!(symlinked_ancestor(&h, Path::new(".config/other/x")), None);
        assert_eq!(symlinked_ancestor(&h, Path::new(".zshrc")), None);

        let mut rb = Rollback::new(&h, "snap");
        assert!(rb.save_file(&h, ".config/nvim/init.lua", b"x").is_err());

        // A directory restored as a real directory and replaced by a link later.
        fs::rename(h.join(".config/nvim"), tmp.path().join("nvim-link")).unwrap();
        fs::create_dir_all(h.join(".config/nvim")).unwrap();
        fs::write(h.join(".config/nvim/init.lua"), "orig").unwrap();
        rb.save_file(&h, ".config/nvim/init.lua", b"restored")
            .unwrap();
        fs::remove_dir_all(h.join(".config/nvim")).unwrap();
        std::os::unix::fs::symlink(&outside, h.join(".config/nvim")).unwrap();
        fs::write(outside.join("init.lua"), "restored").unwrap();
        let env = testing::env(&h, Arc::new(MockRunner::new()));
        undo(&env, None, false, true).unwrap();
        assert_eq!(
            fs::read_to_string(outside.join("init.lua")).unwrap(),
            "restored",
            "outside file untouched"
        );
    }

    // R8: a failed entry keeps the journal pending; the retry handles only it.
    #[test]
    fn partially_failed_undo_is_retried() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        // An older restore that must not be touched by the retry.
        fs::write(h.join(".older"), "older orig").unwrap();
        let mut older = Rollback::new(h, "snap1");
        older.save_file(h, ".older", b"older restored").unwrap();
        fs::write(h.join(".older"), "older restored").unwrap();
        let older_id = older.id().unwrap();

        fs::write(h.join(".a"), "a orig").unwrap();
        fs::write(h.join(".b"), "b orig").unwrap();
        let mut rb = Rollback::new(h, "snap2");
        rb.save_file(h, ".a", b"a new").unwrap();
        rb.save_file(h, ".b", b"b new").unwrap();
        fs::write(h.join(".a"), "a new").unwrap();
        fs::write(h.join(".b"), "b new").unwrap();
        let id = rb.id().unwrap();
        assert_ne!(id, older_id);
        // Make reverting `.b` fail: its saved original is unreadable.
        let saved_b = rollback_root(h).join(&id).join("files/.b");
        fs::rename(&saved_b, saved_b.with_extension("gone")).unwrap();

        let env = testing::env(h, Arc::new(MockRunner::new()));
        assert!(undo(&env, None, false, true).is_err());
        assert_eq!(fs::read_to_string(h.join(".a")).unwrap(), "a orig");
        let (newest, j) = journal(h);
        assert_eq!(newest, id);
        assert!(!j.undone, "a partially failed undo stays pending");
        assert!(j.entries[0].is_undone());
        assert!(!j.entries[1].is_undone());

        // The user edits `.a` again; the retry must not touch it (already undone).
        fs::write(h.join(".a"), "a user edit").unwrap();
        fs::rename(saved_b.with_extension("gone"), &saved_b).unwrap();
        undo(&env, None, false, true).unwrap();
        assert_eq!(fs::read_to_string(h.join(".b")).unwrap(), "b orig");
        assert_eq!(fs::read_to_string(h.join(".a")).unwrap(), "a user edit");
        assert_eq!(
            fs::read_to_string(h.join(".older")).unwrap(),
            "older restored",
            "older restore untouched"
        );
        assert!(journal(h).1.undone);
    }

    #[test]
    fn old_journals_still_load_and_undo() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let dir = rollback_root(h).join("2026-01-01_000000");
        fs::create_dir_all(dir.join("files")).unwrap();
        fs::write(dir.join("files/.zshrc"), "orig").unwrap();
        let mut prev = Dictionary::new();
        prev.insert("a".into(), Value::Integer(1.into()));
        defaults::write_plist(&dir.join("defaults/com.example.plist"), &prev).unwrap();
        let text = r#"{"created_at":"x","snapshot":"s","entries":[
            {"kind":"file","rel":".zshrc","existed":true,"mode":420},
            {"kind":"file","rel":".new","existed":false},
            {"kind":"defaults","domain":"com.example","current_host":false,"saved":"defaults/com.example.plist"}]}"#;
        fs::write(dir.join(JOURNAL), text).unwrap();
        fs::write(h.join(".zshrc"), "restored").unwrap();
        fs::write(h.join(".new"), "created").unwrap();
        let (_, j) = journal(h);
        assert!(matches!(&j.entries[2], Entry::Defaults { .. }));
        // Legacy defaults entries are imported whole, as before (sandbox: skipped).
        let env = testing::env(h, Arc::new(MockRunner::new()));
        undo(&env, None, false, true).unwrap();
        assert_eq!(fs::read_to_string(h.join(".zshrc")).unwrap(), "orig");
        assert!(!h.join(".new").exists());
        let runner = Arc::new(
            MockRunner::new().respond("defaults import com.example", crate::runner::Output::ok("")),
        );
        let live = testing::live_env(h, runner.clone());
        undo(&live, Some("2026-01-01_000000"), false, true).unwrap();
        assert!(
            runner
                .calls()
                .iter()
                .any(|c| c.starts_with("defaults import com.example ")),
            "{:?}",
            runner.calls()
        );
    }

    fn dict(pairs: &[(&str, i64)]) -> Dictionary {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Value::Integer((*v).into())))
            .collect()
    }

    // R6: only keys restore changed are reverted, and only while they still
    // hold what restore wrote; keys restore added are deleted.
    #[test]
    fn defaults_undo_reverts_only_changed_keys() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let fake = Arc::new(FakeDefaults::new(
            "com.example",
            dict(&[("a", 1), ("b", 2), ("d", 7)]),
        ));
        let env = testing::fake_env(h, fake.clone(), false);
        let mut rb = Rollback::new(h, "snap");
        // Restore (as RestoreCx::restore_domain does): a 1→5, new key x=9, d 7→8.
        let current = defaults::export(&env, "com.example", false)
            .unwrap()
            .unwrap();
        let (merged, changed) = defaults::merge(&current, &dict(&[("a", 5), ("x", 9), ("d", 8)]));
        rb.save_defaults("com.example", false, &current, &merged, &changed, &[])
            .unwrap();
        defaults::import(&env, "com.example", false, &merged).unwrap();
        // The user changes b (never touched by timepill), d (restored), adds c.
        {
            let mut d = fake.dict.lock().unwrap();
            d.insert("b".into(), Value::Integer(3.into()));
            d.insert("d".into(), Value::Integer(100.into()));
            d.insert("c".into(), Value::Boolean(true));
        }
        undo(&env, None, false, true).unwrap();
        let d = fake.dict.lock().unwrap().clone();
        let mut expected = dict(&[("a", 1), ("b", 3), ("d", 100)]);
        expected.insert("c".into(), Value::Boolean(true));
        assert_eq!(d, expected);
        assert!(
            fake.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "defaults delete com.example x")
        );
        let (_, j) = journal(h);
        assert!(j.undone);
        assert!(
            !j.entries[0].is_undone(),
            "d was skipped and stays pending for `undo <id>`"
        );
    }

    // Several items changing the same domain in one run share one entry.
    #[test]
    fn defaults_journal_accumulates_per_domain() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let fake = Arc::new(FakeDefaults::new(
            "com.example",
            dict(&[("a", 1), ("b", 2)]),
        ));
        let env = testing::fake_env(h, fake.clone(), false);
        let mut rb = Rollback::new(h, "snap");
        for backup in [dict(&[("a", 5)]), dict(&[("a", 6), ("b", 7), ("n", 1)])] {
            let current = defaults::export(&env, "com.example", false)
                .unwrap()
                .unwrap();
            let (merged, changed) = defaults::merge(&current, &backup);
            rb.save_defaults("com.example", false, &current, &merged, &changed, &[])
                .unwrap();
            defaults::import(&env, "com.example", false, &merged).unwrap();
        }
        assert_eq!(journal(h).1.entries.len(), 1);
        undo(&env, None, false, true).unwrap();
        assert_eq!(*fake.dict.lock().unwrap(), dict(&[("a", 1), ("b", 2)]));
    }

    // Older binaries (the copy in an old snapshot's `bin/`) must not read a
    // per-key entry as a whole-domain one: they reject the journal instead.
    #[test]
    fn old_binaries_reject_per_key_defaults_entries() {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "kebab-case")]
        #[allow(dead_code)]
        enum OldEntry {
            File {
                rel: String,
                existed: bool,
                mode: Option<u32>,
            },
            Defaults {
                domain: String,
                current_host: bool,
                saved: String,
            },
        }
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OldJournal {
            created_at: String,
            snapshot: String,
            #[serde(default)]
            undone: bool,
            entries: Vec<OldEntry>,
        }
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let mut rb = Rollback::new(h, "snap");
        rb.save_file(h, ".zshrc", b"x").unwrap();
        let read = |h: &Path| {
            let (id, _) = journal(h);
            fs::read_to_string(rollback_root(h).join(id).join(JOURNAL)).unwrap()
        };
        assert!(
            serde_json::from_str::<OldJournal>(&read(h)).is_ok(),
            "file entries stay readable"
        );
        let current = dict(&[("a", 1)]);
        let (merged, changed) = defaults::merge(&current, &dict(&[("a", 2)]));
        rb.save_defaults("com.example", false, &current, &merged, &changed, &[])
            .unwrap();
        assert!(serde_json::from_str::<OldJournal>(&read(h)).is_err());
    }

    // Sandbox mode never runs `defaults` during undo.
    #[test]
    fn sandbox_undo_never_touches_defaults() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let fake = Arc::new(FakeDefaults::new("com.example", dict(&[("a", 1)])));
        let live = testing::fake_env(h, fake.clone(), false);
        let mut rb = Rollback::new(h, "snap");
        let current = defaults::export(&live, "com.example", false)
            .unwrap()
            .unwrap();
        let (merged, changed) = defaults::merge(&current, &dict(&[("a", 2), ("x", 1)]));
        rb.save_defaults("com.example", false, &current, &merged, &changed, &[])
            .unwrap();
        fake.calls.lock().unwrap().clear();
        let sandbox = testing::fake_env(h, fake.clone(), true);
        undo(&sandbox, None, true, true).unwrap();
        undo(&sandbox, None, false, true).unwrap();
        assert!(
            fake.calls.lock().unwrap().is_empty(),
            "{:?}",
            fake.calls.lock().unwrap()
        );
        assert!(defaults::delete_key(&sandbox, "com.example", false, "x").is_err());
        assert!(defaults::import(&sandbox, "com.example", false, &merged).is_err());
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn plan_compares_stripped_values() {
        let mut tile = Dictionary::new();
        tile.insert("label".into(), Value::String("Zed".into()));
        let written = Value::Array(vec![Value::Dictionary(tile.clone())]);
        let mut live_tile = tile.clone();
        live_tile.insert("book".into(), Value::Data(vec![1, 2]));
        let mut current = Dictionary::new();
        current.insert(
            "apps".into(),
            Value::Array(vec![Value::Dictionary(live_tile)]),
        );
        let mut w = Dictionary::new();
        w.insert("apps".into(), written);
        let mut before = Dictionary::new();
        before.insert("apps".into(), Value::Array(vec![]));
        let plan = plan_defaults(current, &before, &w, &["apps".into()], &["book".into()]);
        assert_eq!(
            plan.set.len(),
            1,
            "live blobs added by the app don't count as a user edit"
        );
    }
}
