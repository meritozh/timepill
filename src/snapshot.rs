//! Snapshot directories: `<backup_root>/<YYYY-MM-DD_HHMMSS>/`.
//!
//! A snapshot is assembled in a hidden `.partial-…` directory and renamed into
//! place only after the manifest has been written, so an interrupted backup
//! never looks like a valid snapshot.
//!
//! Directory names use the local time of the backup and are only labels:
//! snapshots are ordered by the instant in `manifest.created_at`, so a
//! timezone change (or two Macs in different zones sharing one root) never
//! makes an older snapshot look newer.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, FixedOffset};

use crate::fsutil;
use crate::manifest::{MANIFEST_FILE, Manifest};

pub struct Snapshot {
    pub name: String,
    pub path: PathBuf,
    pub manifest: Manifest,
}

impl Snapshot {
    /// Creation instant (`None` when the manifest's timestamp is unparsable).
    pub fn created(&self) -> Option<DateTime<FixedOffset>> {
        DateTime::parse_from_rfc3339(&self.manifest.created_at).ok()
    }

    /// Random id of the Mac that made the snapshot (empty for old snapshots).
    pub fn machine_id(&self) -> &str {
        &self.manifest.host.machine_id
    }

    /// True unless the snapshot was made with `backup --groups` covering only
    /// part of the configuration.
    pub fn is_full(&self) -> bool {
        !self.manifest.partial
    }
}

/// `.partial-…` directories of other Macs are only considered abandoned
/// after this long (they may be in the middle of a backup into a shared root).
const FOREIGN_PARTIAL_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// Prepare a new in-progress snapshot directory. Returns (final_name, partial_dir).
///
/// The backup root is created with mode 0700 only when timepill creates it; an
/// existing folder chosen by the user keeps its permissions (the snapshot
/// directory itself is always 0700).
pub fn begin(root: &Path, machine_id: &str) -> Result<(String, PathBuf)> {
    if !root.exists() {
        fsutil::ensure_private_dir(root)?;
    } else if !root.is_dir() {
        bail!("Backup location {} is not a directory", root.display());
    }
    let mut base = chrono::Local::now().format("%Y-%m-%d_%H%M%S").to_string();
    // Two Macs sharing a root (a synced repository) may back up in the same
    // second: a short machine id suffix keeps their directory names apart.
    let short: String = machine_id.chars().filter(|c| c.is_ascii_alphanumeric()).take(6).collect();
    if !short.is_empty() {
        base.push('_');
        base.push_str(&short);
    }
    let mut name = base.clone();
    let mut n = 1;
    while root.join(&name).exists() {
        n += 1;
        name = format!("{base}-{n}");
    }
    let partial = root.join(partial_name(machine_id, &name));
    if partial.exists() {
        fs::remove_dir_all(&partial)?;
    }
    fsutil::ensure_private_dir(&partial)?;
    Ok((name, partial))
}

fn partial_prefix(machine_id: &str) -> String {
    if machine_id.is_empty() {
        ".partial-".to_string()
    } else {
        format!(".partial-{machine_id}-")
    }
}

fn partial_name(machine_id: &str, name: &str) -> String {
    format!("{}{name}", partial_prefix(machine_id))
}

/// Move a finished snapshot into place.
pub fn commit(root: &Path, name: &str, partial: &Path) -> Result<PathBuf> {
    let dest = root.join(name);
    fs::rename(partial, &dest)
        .with_context(|| format!("Failed to finalize snapshot {}", dest.display()))?;
    Ok(dest)
}

/// All valid snapshots directly under `root`, oldest first (by the creation
/// instant recorded in the manifest, then by name). `root` itself is never
/// included, even when it is a snapshot (see [`at`]).
pub fn list(root: &Path) -> Vec<Snapshot> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || !e.path().join(MANIFEST_FILE).is_file() {
            continue;
        }
        if let Ok(manifest) = Manifest::load(&e.path()) {
            out.push(Snapshot {
                name,
                path: e.path(),
                manifest,
            });
        }
    }
    sort(&mut out);
    out
}

/// Sort oldest first by creation instant (`DateTime<FixedOffset>` compares
/// the UTC instant), unparsable timestamps first, names as tie-breaker.
pub fn sort(snaps: &mut [Snapshot]) {
    snaps.sort_by(|a, b| (a.created(), &a.name).cmp(&(b.created(), &b.name)));
}

/// `path` itself as a snapshot, when it contains a manifest.
pub fn at(path: &Path) -> Result<Option<Snapshot>> {
    if !path.join(MANIFEST_FILE).is_file() {
        return Ok(None);
    }
    let manifest = Manifest::load(path)?;
    let name = path
        .canonicalize()
        .ok()
        .as_deref()
        .and_then(Path::file_name)
        .or_else(|| path.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    Ok(Some(Snapshot {
        name,
        path: path.to_path_buf(),
        manifest,
    }))
}

/// Resolve a snapshot reference:
/// * `None` / `"latest"` → `root` itself when it is a snapshot directory,
///   otherwise the newest full snapshot under `root` (see [`latest_index`])
/// * a directory containing `manifest.json` → that directory
/// * a name under `root`
/// * a backup root directory → its newest full snapshot
pub fn resolve(root: &Path, reference: Option<&str>) -> Result<Snapshot> {
    match reference {
        None | Some("latest") => match at(root)? {
            Some(s) => Ok(s),
            None => latest(root),
        },
        Some(r) => {
            let p = PathBuf::from(r);
            let candidates = [p.clone(), root.join(r)];
            for c in candidates {
                if let Some(s) = at(&c)? {
                    return Ok(s);
                }
            }
            if p.is_dir() {
                return latest(&p);
            }
            bail!("Snapshot `{r}` not found (run `timepill list` to view available snapshots)")
        }
    }
}

fn latest(root: &Path) -> Result<Snapshot> {
    let mut snaps = list(root);
    match latest_index(&snaps, |_| true) {
        Some(i) => Ok(snaps.swap_remove(i)),
        None => Err(no_snapshots(root)),
    }
}

/// Error for a root without snapshots, with a hint on how to proceed.
pub fn no_snapshots(root: &Path) -> anyhow::Error {
    if !root.exists() {
        return anyhow::anyhow!(
            "Directory {} does not exist (unmounted USB drive or wrong path?). Use --from <backup-dir> to specify a backup location",
            root.display()
        );
    }
    anyhow::anyhow!(
        "No snapshots found in {}. Use --from <backup-dir> to specify a backup location (e.g. iCloud Drive/timepill or a USB drive), \
         or run `timepill list --from <backup-dir>` first",
        root.display()
    )
}

/// Index of the newest full snapshot among those matching `filter`, or of the
/// newest one when none of them is full. `snaps` must be sorted (see [`list`]).
pub fn latest_index(snaps: &[Snapshot], filter: impl Fn(&Snapshot) -> bool) -> Option<usize> {
    let matching = || snaps.iter().enumerate().filter(|(_, s)| filter(s));
    matching()
        .filter(|(_, s)| s.is_full())
        .map(|(i, _)| i)
        .last()
        .or_else(|| matching().map(|(i, _)| i).last())
}

/// Distinct machine ids (non-empty) present in `snaps`, most recently active first.
pub fn machine_ids(snaps: &[Snapshot]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for s in snaps.iter().rev() {
        if !s.machine_id().is_empty() && !ids.iter().any(|i| i == s.machine_id()) {
            ids.push(s.machine_id().to_string());
        }
    }
    ids
}

/// How the default ("latest") snapshot of a root was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultPick {
    /// Index of the chosen snapshot.
    pub chosen: usize,
    /// A newer snapshot of the same Mac that covers only some groups.
    pub newer_partial: Option<usize>,
    /// This Mac's newest snapshot, when `chosen` was made by another Mac.
    pub own_newest: Option<usize>,
    /// Number of distinct Macs (with a machine id) in the root.
    pub machines: usize,
}

/// Choose the default snapshot: the newest *full* snapshot overall (a new Mac
/// restores the old Mac's backup), falling back to the newest partial one.
/// When `machine` is given, only snapshots of that machine id are
/// considered. `this_machine` is the current Mac's id (from its config).
pub fn default_pick(
    snaps: &[Snapshot],
    machine: Option<&str>,
    this_machine: Option<&str>,
) -> Option<DefaultPick> {
    let chosen = latest_index(snaps, |s| machine.is_none_or(|m| s.machine_id() == m))?;
    let chosen_snap = &snaps[chosen];
    let newer_partial = (chosen + 1..snaps.len())
        .rev()
        .find(|&i| !snaps[i].is_full() && snaps[i].machine_id() == chosen_snap.machine_id());
    let own_newest = this_machine
        .filter(|id| !id.is_empty() && *id != chosen_snap.machine_id())
        .and_then(|id| snaps.iter().rposition(|s| s.machine_id() == id));
    Some(DefaultPick {
        chosen,
        newer_partial,
        own_newest,
        machines: machine_ids(snaps).len(),
    })
}

/// Remove abandoned `.partial-*` directories left behind by a crash: this
/// Mac's own ones immediately, those of other Macs (or of old versions) only
/// once they have not changed for a day — another Mac may be writing into a
/// shared backup root right now.
pub fn cleanup_partials(root: &Path, machine_id: &str) {
    let Ok(rd) = fs::read_dir(root) else { return };
    let own = (!machine_id.is_empty()).then(|| partial_prefix(machine_id));
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with(".partial-") {
            continue;
        }
        let mine = own.as_deref().is_some_and(|p| name.starts_with(p));
        let stale = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > FOREIGN_PARTIAL_MAX_AGE);
        if mine || stale {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::manifest::{FORMAT_VERSION, HostInfo};
    use crate::modules::Group;
    use std::os::unix::fs::PermissionsExt;

    /// Write a minimal snapshot `root/name` (test helper, also used by engine tests).
    pub fn make(
        root: &Path,
        name: &str,
        created_at: &str,
        machine_id: &str,
        partial: bool,
    ) -> PathBuf {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let manifest = Manifest {
            format: FORMAT_VERSION,
            tool_version: "test".into(),
            created_at: created_at.into(),
            host: HostInfo {
                machine: "Mac15,9".into(),
                machine_id: machine_id.into(),
                label: if machine_id.is_empty() {
                    String::new()
                } else {
                    format!("Mac {machine_id}")
                },
                ..Default::default()
            },
            groups: if partial {
                vec![Group::Shell]
            } else {
                vec![Group::Shell, Group::Terminals]
            },
            items: vec![],
            message: Some(name.into()),
            partial,
        };
        manifest.save(&dir).unwrap();
        dir
    }

    fn names(snaps: &[Snapshot]) -> Vec<&str> {
        snaps.iter().map(|s| s.name.as_str()).collect()
    }

    #[test]
    fn ordered_by_creation_instant_not_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // Backed up in UTC+8, then one second later after switching to UTC-8:
        // the newer snapshot has the smaller (local time) name.
        make(
            root,
            "2026-12-17_185614",
            "2026-12-17T18:56:14+08:00",
            "",
            false,
        );
        make(
            root,
            "2026-12-17_025615",
            "2026-12-17T02:56:15-08:00",
            "",
            false,
        );
        let snaps = list(root);
        assert_eq!(names(&snaps), ["2026-12-17_185614", "2026-12-17_025615"]);
        assert_eq!(resolve(root, None).unwrap().name, "2026-12-17_025615");
        assert_eq!(
            resolve(root, Some("latest")).unwrap().name,
            "2026-12-17_025615"
        );
    }

    #[test]
    fn latest_prefers_full_snapshots() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        make(root, "a-full", "2026-12-01T10:00:00+00:00", "", false);
        make(root, "b-partial", "2026-12-02T10:00:00+00:00", "", true);
        assert_eq!(resolve(root, None).unwrap().name, "a-full");
        // Only partial snapshots: fall back to the newest one.
        let only = tempfile::tempdir().unwrap();
        make(only.path(), "p1", "2026-12-01T10:00:00+00:00", "", true);
        make(only.path(), "p2", "2026-12-02T10:00:00+00:00", "", true);
        assert_eq!(resolve(only.path(), None).unwrap().name, "p2");
    }

    #[test]
    fn from_may_point_at_a_snapshot_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let snap = make(
            tmp.path(),
            "2026-12-17_185324",
            "2026-12-17T18:53:24+08:00",
            "",
            false,
        );
        let s = resolve(&snap, None).unwrap();
        assert_eq!(s.name, "2026-12-17_185324");
        assert_eq!(s.path, snap);
        assert!(resolve(&snap, Some("latest")).is_ok());
        assert!(at(&snap).unwrap().is_some());
        assert!(at(tmp.path()).unwrap().is_none());
        // `list` stays children-only (prune must never delete the root itself).
        assert!(list(&snap).is_empty());
    }

    #[test]
    fn missing_root_and_empty_root_errors_give_hints() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("NoSuchUSB/timepill-backups");
        let err = resolve(&missing, None).err().unwrap().to_string();
        assert!(err.contains("does not exist"), "{err}");
        assert!(err.contains("--from"), "{err}");
        let err = resolve(tmp.path(), None).err().unwrap().to_string();
        assert!(
            err.contains("No snapshots found") && err.contains("--from"),
            "{err}"
        );
    }

    #[test]
    fn begin_keeps_permissions_of_an_existing_root() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = tmp.path().join("userdir");
        fs::create_dir_all(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        let (_, partial) = begin(&existing, "abc").unwrap();
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&partial).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // A root created by timepill is private.
        let fresh = tmp.path().join("new/root");
        begin(&fresh, "abc").unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // A file is rejected.
        fs::write(tmp.path().join("file"), "x").unwrap();
        assert!(begin(&tmp.path().join("file"), "abc").is_err());
    }

    #[test]
    fn cleanup_only_removes_own_or_stale_partials() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (_, mine) = begin(root, "aaaa").unwrap();
        fs::create_dir_all(root.join(".partial-bbbb-2026-12-17_190000")).unwrap();
        fs::create_dir_all(root.join(".partial-2026-12-17_180000")).unwrap();
        cleanup_partials(root, "aaaa");
        assert!(!mine.exists());
        assert!(
            root.join(".partial-bbbb-2026-12-17_190000").exists(),
            "another Mac's backup in progress"
        );
        assert!(root.join(".partial-2026-12-17_180000").exists());
        // Once stale, any partial goes.
        let old = SystemTime::now() - Duration::from_secs(2 * 24 * 3600);
        for n in [
            ".partial-bbbb-2026-12-17_190000",
            ".partial-2026-12-17_180000",
        ] {
            fs::File::open(root.join(n))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        cleanup_partials(root, "aaaa");
        assert!(!root.join(".partial-bbbb-2026-12-17_190000").exists());
        assert!(!root.join(".partial-2026-12-17_180000").exists());
    }

    #[test]
    fn default_pick_across_machines() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        make(root, "1-a-full", "2026-12-01T10:00:00+00:00", "aaaa", false);
        make(root, "2-b-full", "2026-12-02T10:00:00+00:00", "bbbb", false);
        make(
            root,
            "3-b-partial",
            "2026-12-03T10:00:00+00:00",
            "bbbb",
            true,
        );
        make(
            root,
            "4-a-partial",
            "2026-12-04T10:00:00+00:00",
            "aaaa",
            true,
        );
        let snaps = list(root);
        // New Mac (no id): newest full snapshot overall, from Mac B.
        let p = default_pick(&snaps, None, None).unwrap();
        assert_eq!(snaps[p.chosen].name, "2-b-full");
        assert_eq!(
            p.newer_partial.map(|i| snaps[i].name.as_str()),
            Some("3-b-partial")
        );
        assert_eq!(p.own_newest, None);
        assert_eq!(p.machines, 2);
        // On Mac A: still B's full snapshot, but A's own newest is reported.
        let p = default_pick(&snaps, None, Some("aaaa")).unwrap();
        assert_eq!(snaps[p.chosen].name, "2-b-full");
        assert_eq!(
            p.own_newest.map(|i| snaps[i].name.as_str()),
            Some("4-a-partial")
        );
        // Restricted to Mac A.
        let p = default_pick(&snaps, Some("aaaa"), Some("aaaa")).unwrap();
        assert_eq!(snaps[p.chosen].name, "1-a-full");
        assert_eq!(
            p.newer_partial.map(|i| snaps[i].name.as_str()),
            Some("4-a-partial")
        );
        assert_eq!(p.own_newest, None);
        assert_eq!(machine_ids(&snaps), ["aaaa", "bbbb"]);
    }
}
