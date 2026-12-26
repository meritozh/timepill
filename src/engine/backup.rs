//! `timepill backup`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::commands::PartialFailure;
use crate::config::Config;
use crate::context::{BackupCx, Env};
use crate::fsutil;
use crate::manifest::{FORMAT_VERSION, HostInfo, ItemRecord, ItemStatus, Manifest};
use crate::modules::{Group, Item};
use crate::runner::Cmd;
use crate::snapshot::{self, Snapshot};
use crate::ui;

pub struct BackupOptions {
    /// Only these groups (default: the configured ones).
    pub groups: Option<Vec<Group>>,
    /// Override the backup root.
    pub output: Option<PathBuf>,
    pub message: Option<String>,
}

/// Whether `item` takes part in this backup run.
pub fn is_active(cfg: &Config, item: &dyn Item, groups: Option<&[Group]>) -> bool {
    match groups {
        None => cfg.item_enabled(item),
        Some(gs) => {
            gs.contains(&item.group())
                && if cfg.groups.contains(&item.group()) {
                    cfg.item_enabled(item)
                } else {
                    item.default_enabled()
                }
        }
    }
}

/// A `--groups` run that leaves out some of the configured groups.
pub fn is_partial(cfg: &Config, groups: Option<&[Group]>) -> bool {
    groups.is_some_and(|gs| cfg.groups.iter().any(|g| !gs.contains(g)))
}

pub fn run(
    env: &Env,
    cfg: &Config,
    items: &[Box<dyn Item>],
    opts: &BackupOptions,
) -> Result<PathBuf> {
    let root = opts
        .output
        .clone()
        .unwrap_or_else(|| cfg.backup_root(&env.home));
    let selected: Vec<&dyn Item> = items
        .iter()
        .map(|b| b.as_ref())
        .filter(|i| is_active(cfg, *i, opts.groups.as_deref()))
        .collect();
    if selected.is_empty() {
        bail!("No items selected for backup. Run `timepill init` to choose groups and items");
    }

    let machine_id = cfg.machine_id.trim();
    snapshot::cleanup_partials(&root, machine_id);
    let (name, partial) = snapshot::begin(&root, machine_id)?;
    ui::title(&format!("⏳ Backing up → {}", env.display(&root.join(&name))));

    let mut records = Vec::new();
    let mut current_group = None;
    for item in &selected {
        if current_group != Some(item.group()) {
            current_group = Some(item.group());
            ui::section(item.group().title());
        }
        let dir = partial
            .join(item.group().key())
            .join(super::item_dir_name(item.id()));
        let record = ItemRecord::new(item.id(), item.group(), item.name());
        let mut cx = BackupCx::new(env, dir.clone(), record);
        let result = item.backup(&mut cx);
        let mut record = cx.record;
        match result {
            Ok(()) if record.has_content() => record.status = ItemStatus::Ok,
            Ok(()) => record.status = ItemStatus::Empty,
            Err(e) => {
                record.status = ItemStatus::Failed;
                record.error = Some(format!("{e:#}"));
            }
        }
        print_record(&record);
        if !record.has_content() {
            let _ = fs::remove_dir_all(&dir);
        }
        records.push(record);
    }

    let mut groups: Vec<Group> = selected.iter().map(|i| i.group()).collect();
    groups.sort();
    groups.dedup();
    let manifest = Manifest {
        format: FORMAT_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: chrono::Local::now().to_rfc3339(),
        host: host_info(env, cfg),
        groups,
        items: records,
        message: opts.message.clone(),
        partial: is_partial(cfg, opts.groups.as_deref()),
    };
    manifest.save(&partial)?;
    let path = snapshot::commit(&root, &name, &partial)?;
    install_portable_copy(&root);
    print_summary(env, &manifest, &path);

    if cfg.keep > 0 && opts.output.is_none() {
        // An empty id (identity could not be saved) still only matches
        // snapshots without an id: other Macs' snapshots are never counted.
        let scope = PruneScope {
            machine_id: Some(machine_id),
            include_legacy: false,
        };
        prune(&root, cfg.keep, &scope, true)?;
    }
    let failed = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemStatus::Failed)
        .count();
    if failed > 0 {
        let word = if failed == 1 { "item" } else { "items" };
        return Err(PartialFailure {
            message: format!(
                "{failed} {word} failed to back up (see above); the rest was saved to {}",
                env.display(&path)
            ),
        }
        .into());
    }
    Ok(path)
}

fn print_record(record: &ItemRecord) {
    match record.status {
        ItemStatus::Ok => {
            let mut extra = Vec::new();
            let red = record.redaction_count();
            if red > 0 {
                extra.push(format!("{red} redacted"));
            }
            if !record.excluded.is_empty() {
                let n = record.excluded.len();
                extra.push(format!(
                    "{n} {} excluded",
                    if n == 1 { "file" } else { "files" }
                ));
            }
            let dropped: usize = record.defaults.iter().map(|d| d.dropped.len()).sum();
            if dropped > 0 {
                extra.push(format!(
                    "{dropped} private {} filtered",
                    if dropped == 1 { "key" } else { "keys" }
                ));
            }
            let extra = if extra.is_empty() {
                String::new()
            } else {
                format!("  [{}]", extra.join(", "))
            };
            ui::ok(&format!("{} — {}{extra}", record.name, record.describe()));
        }
        ItemStatus::Empty => ui::dim(&format!("· {} — not detected, skipped", record.name)),
        ItemStatus::Failed => ui::error(&format!(
            "{} — failed: {}",
            record.name,
            record.error.as_deref().unwrap_or("unknown error")
        )),
    }
    for w in &record.warnings {
        ui::warn(w);
    }
}

fn print_summary(env: &Env, manifest: &Manifest, path: &Path) {
    let ok = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemStatus::Ok)
        .count();
    let empty = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemStatus::Empty)
        .count();
    let failed = manifest
        .items
        .iter()
        .filter(|i| i.status == ItemStatus::Failed)
        .count();
    let redactions: usize = manifest.items.iter().map(|i| i.redaction_count()).sum();
    let excluded: usize = manifest.items.iter().map(|i| i.excluded.len()).sum();
    let dropped: usize = manifest
        .items
        .iter()
        .flat_map(|i| &i.defaults)
        .map(|d| d.dropped.len())
        .sum();
    let (size, files) = fsutil::dir_size(path);
    let file_word = if files == 1 { "file" } else { "files" };
    ui::title("Backup complete");
    ui::ok(&format!(
        "Snapshot: {} ({}, {files} {file_word})",
        env.display(path),
        fsutil::human_size(size)
    ));
    ui::info(&format!(
        "{ok} backed up, {empty} not detected, {failed} failed"
    ));
    if manifest.partial {
        let groups: Vec<&str> = manifest.groups.iter().map(|g| g.title()).collect();
        ui::info(&format!(
            "Partial backup (only {}): default restore will still pick the latest full snapshot",
            groups.join(", ")
        ));
    }
    if redactions + excluded + dropped > 0 {
        let redacted = if redactions > 0 {
            format!(
                ", redacted {redactions} potential {}",
                if redactions == 1 { "secret" } else { "secrets" }
            )
        } else {
            String::new()
        };
        ui::info(&format!(
            "Privacy: excluded {excluded} private/credential {}{redacted}, filtered {dropped} private preference {} (`timepill show` for details)",
            if excluded == 1 { "file" } else { "files" },
            if dropped == 1 { "key" } else { "keys" },
        ));
    }
    if !env.privacy.redacts() {
        ui::dim("Secrets in config files are stored verbatim (privacy.redact_secrets = false) — keep backups in a private repository");
    }
    ui::dim("Restore: timepill restore    Dry run: timepill restore --dry-run");
}

/// Hardware model identifier, e.g. `Mac15,9` (empty when unavailable).
pub fn hardware_model(env: &Env) -> String {
    env.query_stdout(Cmd::new("sysctl").args(["-n", "hw.model"]))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn host_info(env: &Env, cfg: &Config) -> HostInfo {
    let q = |cmd: Cmd| {
        env.query_stdout(cmd)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let machine = hardware_model(env);
    let label = cfg.machine_label.trim();
    HostInfo {
        label: if label.is_empty() {
            machine.clone()
        } else {
            label.to_string()
        },
        machine,
        home: env.home.to_string_lossy().to_string(),
        macos_version: q(Cmd::new("sw_vers").arg("-productVersion")),
        arch: std::env::consts::ARCH.to_string(),
        machine_id: cfg.machine_id.trim().to_string(),
    }
}

/// First line of the README timepill writes; a README.md without it belongs
/// to the user and is never overwritten.
const README_MARKER: &str = "# timepill backup directory";
/// Legacy marker from earlier versions so existing generated READMEs are refreshed.
const LEGACY_README_MARKER: &str = "# timepill 备份目录";

const README: &str = "\
# timepill backup directory

This directory stores Mac environment snapshots created by timepill (each subdirectory is one snapshot containing `manifest.json`).

## Restore on a new Mac

    # 1. Get this directory: clone your private repo (authenticate first, e.g. `gh auth login`), or copy it over
    git clone <private-repo-url> ~/timepill-backups && chmod 700 ~/timepill-backups && cd ~/timepill-backups
    # 2. Run the bundled timepill binary (if macOS blocks it, clear the quarantine attribute first)
    xattr -dr com.apple.quarantine ./bin/timepill
    ./bin/timepill restore --from .              # interactively choose what to restore
    ./bin/timepill restore --from . --dry-run    # preview changes without modifying anything
    ./bin/timepill restore --from . --yes        # restore everything without prompting

If timepill is already installed, you can also run: `timepill restore --repo <private-repo-url>`

Files and system settings overwritten during restore are saved in `~/.local/state/timepill/rollback/`
and can be reverted with `timepill undo`.

## Privacy & Secrets

Snapshots exclude shell/editor histories, sessions and chat logs, browser/mail/messages data,
caches, databases, and login credential files for tools like `gh`, AWS, and Docker.
API keys/tokens in config files are stored verbatim and the SSH item includes private keys
under `~/.ssh`, so this directory (and any Git repository it syncs with) must remain private.
";

/// Copy the running binary and a README into the backup root so that a new
/// Mac can restore without installing anything first.
fn install_portable_copy(root: &Path) {
    write_readme(root);
    if cfg!(test) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let dest = root.join("bin/timepill");
    if exe == dest {
        return;
    }
    if let Ok(bytes) = fs::read(&exe) {
        let unchanged = fs::read(&dest).map(|d| d == bytes).unwrap_or(false);
        if !unchanged {
            let _ = fsutil::write_file(&dest, &bytes, Some(0o755));
        }
    }
}

/// Write the README as `README.md`, or as `README-timepill.md` when the
/// folder already has a README.md of its own. Only files that are missing or
/// start with [`README_MARKER`] are (re)written.
fn write_readme(root: &Path) {
    for name in ["README.md", "README-timepill.md"] {
        let path = root.join(name);
        match fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(bytes)
                if bytes.starts_with(README_MARKER.as_bytes())
                    || bytes.starts_with(LEGACY_README_MARKER.as_bytes()) =>
            {
                if bytes == README.as_bytes() {
                    return;
                }
            }
            // The user's own file (or unreadable): never touch it.
            _ => continue,
        }
        let _ = fsutil::write_file(&path, README.as_bytes(), Some(0o644));
        return;
    }
}

/// Which snapshots a prune may delete.
pub struct PruneScope<'a> {
    /// This Mac's id. Only its snapshots are counted and deleted; snapshots of
    /// other Macs sharing the root are never touched. `None` (no config):
    /// every snapshot counts.
    pub machine_id: Option<&'a str>,
    /// Also count snapshots without a machine id (made by older versions).
    /// Off for the automatic prune after a backup: such a snapshot may be the
    /// only backup of another Mac.
    pub include_legacy: bool,
}

/// What [`prune`] would do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PrunePlan {
    /// Indices (into the sorted snapshot list) to delete, oldest first.
    pub delete: Vec<usize>,
    /// Snapshots of other Macs (never deleted).
    pub foreign: usize,
    /// Snapshots without a machine id that were left alone.
    pub legacy: usize,
}

/// Plan a prune: keep this Mac's newest `keep` full snapshots, and at most
/// `keep` partial (`--groups`) snapshots that are newer than every kept full
/// snapshot covering their groups. A partial snapshot therefore never pushes a
/// full one out. `snaps` must be sorted oldest first ([`snapshot::list`]).
pub fn prune_plan(snaps: &[Snapshot], keep: usize, scope: &PruneScope) -> PrunePlan {
    let mut plan = PrunePlan::default();
    let mut own = Vec::new();
    for (i, s) in snaps.iter().enumerate() {
        match scope.machine_id {
            None => own.push(i),
            Some(id) if s.machine_id() == id => own.push(i),
            Some(_) if s.machine_id().is_empty() => {
                if scope.include_legacy {
                    own.push(i)
                } else {
                    plan.legacy += 1
                }
            }
            Some(_) => plan.foreign += 1,
        }
    }
    let full: Vec<usize> = own
        .iter()
        .copied()
        .filter(|&i| snaps[i].is_full())
        .collect();
    let split = full.len().saturating_sub(keep);
    let (old_full, kept_full) = full.split_at(split);
    plan.delete.extend_from_slice(old_full);
    let mut kept_partial = 0;
    for &i in own.iter().rev().filter(|&&i| !snaps[i].is_full()) {
        let groups = &snaps[i].manifest.groups;
        let superseded = kept_full
            .iter()
            .any(|&f| f > i && groups.iter().all(|g| snaps[f].manifest.groups.contains(g)));
        if superseded || kept_partial >= keep {
            plan.delete.push(i);
        } else {
            kept_partial += 1;
        }
    }
    plan.delete.sort_unstable();
    plan
}

/// Delete old snapshots according to [`prune_plan`]. Returns how many were deleted.
pub fn prune(root: &Path, keep: usize, scope: &PruneScope, quiet_if_none: bool) -> Result<usize> {
    let snaps = snapshot::list(root);
    let plan = prune_plan(&snaps, keep, scope);
    if plan.delete.is_empty() && !quiet_if_none {
        let word = if snaps.len() == 1 {
            "snapshot"
        } else {
            "snapshots"
        };
        ui::ok(&format!("{} {word} total; nothing to prune", snaps.len()));
    }
    for &i in &plan.delete {
        fs::remove_dir_all(&snaps[i].path)?;
        ui::dim(&format!("Removed old snapshot {}", snaps[i].name));
    }
    if plan.foreign > 0 && !quiet_if_none {
        let word = if plan.foreign == 1 {
            "snapshot"
        } else {
            "snapshots"
        };
        ui::dim(&format!(
            "{} {word} from other Macs untouched",
            plan.foreign
        ));
    }
    if plan.legacy > 0 && !plan.delete.is_empty() {
        let word = if plan.legacy == 1 {
            "snapshot"
        } else {
            "snapshots"
        };
        ui::dim(&format!(
            "{} older {word} without a recorded machine ID were skipped; run `timepill prune` to clean them up manually",
            plan.legacy
        ));
    }
    Ok(plan.delete.len())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::context::{RestoreCx, testing};
    use crate::modules::Detection;
    use crate::runner::mock::MockRunner;
    use crate::snapshot::tests::make;
    use std::sync::Arc;

    /// A minimal item: backs up one artifact, optionally fails.
    pub struct Fake {
        pub id: &'static str,
        pub group: Group,
        pub fail_backup: bool,
        pub fail_restore: bool,
    }

    impl Fake {
        pub fn boxed(id: &'static str, group: Group) -> Box<dyn Item> {
            Box::new(Fake {
                id,
                group,
                fail_backup: false,
                fail_restore: false,
            })
        }
    }

    impl Item for Fake {
        fn id(&self) -> &str {
            self.id
        }
        fn group(&self) -> Group {
            self.group
        }
        fn name(&self) -> &str {
            self.id
        }
        fn detect(&self, _: &Env) -> Detection {
            Detection::found("fake")
        }
        fn backup(&self, cx: &mut BackupCx) -> Result<()> {
            if self.fail_backup {
                bail!("boom");
            }
            cx.write_artifact("data.txt", "hello\n")
        }
        fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
            if self.fail_restore {
                bail!("restore boom");
            }
            cx.planned("nothing");
            Ok(())
        }
    }

    fn cfg(root: &Path, machine_id: &str, keep: usize) -> Config {
        Config {
            backup_dir: root.to_string_lossy().to_string(),
            groups: vec![Group::Shell, Group::Terminals],
            keep,
            machine_id: machine_id.into(),
            ..Default::default()
        }
    }

    fn items() -> Vec<Box<dyn Item>> {
        vec![
            Fake::boxed("shell.a", Group::Shell),
            Fake::boxed("terminals.b", Group::Terminals),
        ]
    }

    fn opts(groups: Option<Vec<Group>>, message: &str) -> BackupOptions {
        BackupOptions {
            groups,
            output: None,
            message: Some(message.into()),
        }
    }

    fn messages(root: &Path) -> Vec<String> {
        snapshot::list(root)
            .into_iter()
            .map(|s| s.manifest.message.unwrap_or_default())
            .collect()
    }

    fn scope(id: &str) -> PruneScope<'_> {
        PruneScope {
            machine_id: Some(id),
            include_legacy: false,
        }
    }

    fn deleted(root: &Path, keep: usize, scope: &PruneScope) -> Vec<String> {
        let snaps = snapshot::list(root);
        prune_plan(&snaps, keep, scope)
            .delete
            .into_iter()
            .map(|i| snaps[i].name.clone())
            .collect()
    }

    #[test]
    fn partial_snapshots_never_push_out_full_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        make(root, "1-full", "2026-12-01T10:00:00+00:00", "aaaa", false);
        make(root, "2-partial", "2026-12-02T10:00:00+00:00", "aaaa", true);
        make(root, "3-partial", "2026-12-03T10:00:00+00:00", "aaaa", true);
        // keep=1: the only full snapshot stays, plus the newest partial one.
        assert_eq!(deleted(root, 1, &scope("aaaa")), ["2-partial"]);
        // A newer full snapshot covering the partial's groups supersedes it.
        make(root, "4-full", "2026-12-04T10:00:00+00:00", "aaaa", false);
        assert_eq!(
            deleted(root, 1, &scope("aaaa")),
            ["1-full", "2-partial", "3-partial"]
        );
        assert_eq!(deleted(root, 2, &scope("aaaa")), ["2-partial", "3-partial"]);
    }

    #[test]
    fn prune_never_touches_other_macs_or_unknown_snapshots_automatically() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        make(root, "0-legacy", "2026-11-30T10:00:00+00:00", "", false);
        make(root, "1-b", "2026-12-01T10:00:00+00:00", "bbbb", false);
        make(root, "2-a", "2026-12-02T10:00:00+00:00", "aaaa", false);
        make(root, "3-a", "2026-12-03T10:00:00+00:00", "aaaa", false);
        let snaps = snapshot::list(root);
        let plan = prune_plan(&snaps, 1, &scope("aaaa"));
        assert_eq!(
            plan.delete
                .iter()
                .map(|&i| snaps[i].name.as_str())
                .collect::<Vec<_>>(),
            ["2-a"]
        );
        assert_eq!((plan.foreign, plan.legacy), (1, 1));
        // Manual prune also counts snapshots of older versions (no machine id).
        let manual = PruneScope {
            machine_id: Some("aaaa"),
            include_legacy: true,
        };
        assert_eq!(deleted(root, 1, &manual), ["0-legacy", "2-a"]);
        // No config at all: every snapshot counts (old behaviour).
        let all = PruneScope {
            machine_id: None,
            include_legacy: true,
        };
        assert_eq!(deleted(root, 1, &all), ["0-legacy", "1-b", "2-a"]);
        assert_eq!(prune(root, 1, &scope("aaaa"), true).unwrap(), 1);
        assert_eq!(snapshot::list(root).len(), 3);
    }

    #[test]
    fn auto_prune_keeps_the_full_backup_after_partial_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("backups");
        let env = testing::env(tmp.path(), Arc::new(MockRunner::new()));
        let cfg = cfg(&root, "aaaa", 1);
        run(&env, &cfg, &items(), &opts(None, "full")).unwrap();
        run(
            &env,
            &cfg,
            &items(),
            &opts(Some(vec![Group::Shell]), "partial 1"),
        )
        .unwrap();
        run(
            &env,
            &cfg,
            &items(),
            &opts(Some(vec![Group::Shell]), "partial 2"),
        )
        .unwrap();
        assert_eq!(messages(&root), ["full", "partial 2"]);
        let snaps = snapshot::list(&root);
        assert!(snaps[0].is_full() && !snaps[1].is_full());
        assert_eq!(snaps[1].manifest.groups, [Group::Shell]);
        assert_eq!(snaps[0].manifest.host.machine_id, "aaaa");
        // Restore's default is still the full snapshot.
        assert_eq!(
            snapshot::resolve(&root, None)
                .unwrap()
                .manifest
                .message
                .as_deref(),
            Some("full")
        );
        // --groups naming every configured group is a full backup.
        run(
            &env,
            &cfg,
            &items(),
            &opts(
                Some(vec![Group::Shell, Group::Terminals, Group::Cli]),
                "full 2",
            ),
        )
        .unwrap();
        assert_eq!(messages(&root), ["full 2"]);
    }

    #[test]
    fn auto_prune_spares_other_macs_sharing_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("shared");
        let env = testing::env(tmp.path(), Arc::new(MockRunner::new()));
        let mac_a = Config {
            machine_label: "MacBook".into(),
            ..cfg(&root, "aaaa", 1)
        };
        let mac_b = Config {
            machine_label: "iMac".into(),
            ..cfg(&root, "bbbb", 1)
        };
        run(&env, &mac_b, &items(), &opts(None, "from B")).unwrap();
        run(&env, &mac_a, &items(), &opts(None, "from A 1")).unwrap();
        run(&env, &mac_a, &items(), &opts(None, "from A 2")).unwrap();
        assert_eq!(messages(&root), ["from B", "from A 2"]);
        let labels: Vec<String> = snapshot::list(&root)
            .iter()
            .map(|s| s.manifest.host.label.clone())
            .collect();
        assert_eq!(labels, ["iMac", "MacBook"]);
    }

    #[test]
    fn mac_without_machine_id_never_prunes_other_macs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("shared");
        make(&root, "1-b", "2026-12-01T10:00:00+00:00", "bbbb", false);
        make(&root, "2-c", "2026-12-02T10:00:00+00:00", "cccc", false);
        let env = testing::env(tmp.path(), Arc::new(MockRunner::new()));
        let no_id = cfg(&root, "", 1);
        run(&env, &no_id, &items(), &opts(None, "no id 1")).unwrap();
        run(&env, &no_id, &items(), &opts(None, "no id 2")).unwrap();
        assert_eq!(messages(&root), ["1-b", "2-c", "no id 2"]);
    }

    #[test]
    fn failed_items_make_backup_report_a_partial_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("backups");
        let env = testing::env(tmp.path(), Arc::new(MockRunner::new()));
        let items: Vec<Box<dyn Item>> = vec![
            Fake::boxed("shell.a", Group::Shell),
            Box::new(Fake {
                id: "terminals.b",
                group: Group::Terminals,
                fail_backup: true,
                fail_restore: false,
            }),
        ];
        let err = run(&env, &cfg(&root, "aaaa", 0), &items, &opts(None, "x")).unwrap_err();
        assert!(err.downcast_ref::<PartialFailure>().is_some(), "{err:#}");
        assert_eq!(
            crate::commands::exit_code(&err),
            crate::commands::EXIT_PARTIAL
        );
        // The snapshot with the successful items is kept.
        let snaps = snapshot::list(&root);
        assert_eq!(snaps.len(), 1);
        assert_eq!(
            snaps[0]
                .manifest
                .items
                .iter()
                .filter(|i| i.status == ItemStatus::Failed)
                .count(),
            1
        );
    }

    #[test]
    fn existing_folder_keeps_its_readme_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let userdir = tmp.path().join("userdir");
        fs::create_dir_all(&userdir).unwrap();
        fs::write(
            userdir.join("README.md"),
            "MY OWN README - important notes\n",
        )
        .unwrap();
        fs::set_permissions(&userdir, fs::Permissions::from_mode(0o755)).unwrap();
        let env = testing::env(tmp.path(), Arc::new(MockRunner::new()));
        let o = BackupOptions {
            groups: None,
            output: Some(userdir.clone()),
            message: None,
        };
        run(&env, &cfg(&userdir, "aaaa", 0), &items(), &o).unwrap();
        assert_eq!(
            fs::read_to_string(userdir.join("README.md")).unwrap(),
            "MY OWN README - important notes\n"
        );
        assert!(
            fs::read_to_string(userdir.join("README-timepill.md"))
                .unwrap()
                .starts_with(README_MARKER)
        );
        assert_eq!(
            fs::metadata(&userdir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // timepill's own README is refreshed.
        let ours = tmp.path().join("ours");
        fs::create_dir_all(&ours).unwrap();
        fs::write(
            ours.join("README.md"),
            format!("{README_MARKER}\nold text\n"),
        )
        .unwrap();
        write_readme(&ours);
        assert_eq!(fs::read_to_string(ours.join("README.md")).unwrap(), README);
        assert!(!ours.join("README-timepill.md").exists());
        // A README.md that is not UTF-8 / not ours is never replaced.
        fs::write(ours.join("README.md"), [0xff, 0xfe, 0x00]).unwrap();
        write_readme(&ours);
        assert_eq!(
            fs::read(ours.join("README.md")).unwrap(),
            [0xff, 0xfe, 0x00]
        );
    }

    fn catalog_item(id: &str) -> crate::catalog::ConfigItem {
        let spec = crate::catalog::builtin_specs()
            .unwrap()
            .into_iter()
            .find(|s| s.id == id)
            .unwrap();
        crate::catalog::ConfigItem::new(spec)
    }

    #[test]
    fn catalog_covers_alternative_terminal_and_editor_locations() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let put = |rel: &str| {
            let p = h.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "font_size 13\n").unwrap();
        };
        put("Library/Preferences/kitty/kitty.conf");
        put(".config/alacritty.toml");
        put("Library/Application Support/Code - Insiders/User/settings.json");
        let env = testing::env(h, Arc::new(MockRunner::new()));
        for (id, rel) in [
            ("terminals.kitty", "Library/Preferences/kitty/kitty.conf"),
            ("terminals.alacritty", ".config/alacritty.toml"),
            (
                "editors.vscode-insiders",
                "Library/Application Support/Code - Insiders/User/settings.json",
            ),
        ] {
            let item = catalog_item(id);
            assert!(item.detect(&env).present, "{id} not detected");
            let snap = tempfile::tempdir().unwrap();
            let record = testing::backup(&item, &env, snap.path()).unwrap();
            let rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
            assert_eq!(rels, [rel], "{id}");
        }
    }

    #[test]
    fn menubar_spacing_is_also_read_from_the_current_host_domain() {
        let spec = crate::catalog::builtin_specs()
            .unwrap()
            .into_iter()
            .find(|s| s.id == "macos.menubar")
            .unwrap();
        let by_host: Vec<&String> = spec
            .defaults
            .iter()
            .filter(|d| d.domain == "NSGlobalDomain" && d.current_host)
            .flat_map(|d| &d.keys)
            .collect();
        assert_eq!(
            by_host,
            ["NSStatusItemSpacing", "NSStatusItemSelectionPadding"]
        );
        // The any-host block stays.
        assert!(spec.defaults.iter().any(|d| d.domain == "NSGlobalDomain"
            && !d.current_host
            && d.keys.iter().any(|k| k == "NSStatusItemSpacing")));
    }
}
