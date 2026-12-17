//! `timepill restore`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::commands::PartialFailure;
use crate::config::{Config, DEFAULT_BACKUP_DIR, ICLOUD_BACKUP_DIR};
use crate::context::{Env, ItemReport, RestoreCx};
use crate::engine::rollback::Rollback;
use crate::manifest::{ItemRecord, ItemStatus};
use crate::modules::{Group, Item};
use crate::runner::{Cmd, shell_quote};
use crate::snapshot::{self, Snapshot};
use crate::ui;

pub struct RestoreOptions {
    pub snapshot: Option<String>,
    pub from: Option<PathBuf>,
    pub groups: Option<Vec<Group>>,
    pub items: Option<Vec<String>>,
    pub dry_run: bool,
    pub yes: bool,
}

/// Where the backup root came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootSource {
    /// `--from`.
    From,
    /// `backup_dir` of the config.
    Config,
    /// No config: `~/timepill-backups`.
    Default,
    /// No config, nothing in `~/timepill-backups`: found in iCloud Drive.
    ICloud,
}

/// Where to look for snapshots.
pub struct BackupRoot {
    pub path: PathBuf,
    pub source: RootSource,
}

/// `--from`, else the configured backup directory. On a Mac without a config
/// (the new-Mac case): `~/timepill-backups`, or the wizard's iCloud Drive
/// folder when the former holds no snapshots.
pub fn find_root(env: &Env, cfg: Option<&Config>, from: Option<&Path>) -> BackupRoot {
    if let Some(p) = from {
        return BackupRoot {
            path: p.to_path_buf(),
            source: RootSource::From,
        };
    }
    if let Some(c) = cfg {
        return BackupRoot {
            path: c.backup_root(&env.home),
            source: RootSource::Config,
        };
    }
    let local = env.expand(DEFAULT_BACKUP_DIR);
    let icloud = env.expand(ICLOUD_BACKUP_DIR);
    if snapshot::list(&local).is_empty() && !snapshot::list(&icloud).is_empty() {
        return BackupRoot {
            path: icloud,
            source: RootSource::ICloud,
        };
    }
    BackupRoot {
        path: local,
        source: RootSource::Default,
    }
}

/// Error for "no snapshot anywhere", naming every searched directory.
fn not_found(env: &Env, root: &BackupRoot) -> anyhow::Error {
    if root.source != RootSource::Default {
        return snapshot::no_snapshots(&root.path);
    }
    let dirs = [
        env.display(&env.expand(DEFAULT_BACKUP_DIR)),
        env.display(&env.expand(ICLOUD_BACKUP_DIR)),
    ];
    anyhow::anyhow!(
        "找不到快照：{} 中都没有快照。请用 --from <备份目录> 指定备份位置（例如 U 盘上的备份目录；\
         iCloud 云盘中的文件可能仍在下载），或先用 `timepill list --from <备份目录>` 查看",
        dirs.join(" 与 ")
    )
}

/// Resolve the snapshot to restore / show.
///
/// An explicit reference (name or path) or a root that is itself a snapshot
/// directory is used as is. Otherwise the default is the newest *full*
/// snapshot overall (so a new Mac picks up the old Mac's backup); with
/// `interactive` and snapshots of several Macs in the root, the user picks the
/// Mac first. The choice is explained when it may be surprising.
pub fn select_snapshot(
    env: &Env,
    root: &BackupRoot,
    reference: Option<&str>,
    this_machine: Option<&str>,
    interactive: bool,
) -> Result<Snapshot> {
    let mut dir = root.path.clone();
    if let Some(r) = reference.filter(|r| *r != "latest") {
        let p = PathBuf::from(r);
        if snapshot::at(&p)?.is_some() || snapshot::at(&dir.join(r))?.is_some() || !p.is_dir() {
            return snapshot::resolve(&dir, Some(r));
        }
        // A backup root given positionally.
        dir = p;
    }
    if let Some(s) = snapshot::at(&dir)? {
        return Ok(s);
    }
    let mut snaps = snapshot::list(&dir);
    if snaps.is_empty() {
        return Err(if dir == root.path {
            not_found(env, root)
        } else {
            snapshot::no_snapshots(&dir)
        });
    }
    if root.source == RootSource::ICloud {
        ui::info(&format!("在 iCloud 云盘中找到备份: {}", env.display(&dir)));
    }
    let this_machine = this_machine.filter(|id| !id.is_empty());
    let ids = snapshot::machine_ids(&snaps);
    let mut prompted = false;
    let mut machine = None;
    if interactive && ids.len() > 1 {
        machine = Some(choose_machine(&snaps, &ids, this_machine)?);
        prompted = true;
    }
    let Some(pick) = snapshot::default_pick(&snaps, machine.as_deref(), this_machine) else {
        return Err(snapshot::no_snapshots(&dir));
    };
    let hint = |s: &Snapshot| {
        let implied = matches!(root.source, RootSource::Config | RootSource::Default);
        let from = if dir == root.path && implied {
            String::new()
        } else {
            format!(" --from {}", shell_quote(&dir.to_string_lossy()))
        };
        format!("timepill restore {}{from}", shell_quote(&s.name))
    };
    let chosen = &snaps[pick.chosen];
    if !prompted {
        if let Some(own) = pick.own_newest.map(|i| &snaps[i]) {
            ui::warn(&format!(
                "默认选择了另一台 Mac（{}）最新的完整快照 {}；本机最新的快照是 {}，如需恢复它: {}",
                chosen.manifest.host.display_name(),
                chosen.name,
                own.name,
                hint(own)
            ));
        } else if pick.machines > 1 && this_machine != Some(chosen.machine_id()) {
            ui::info(&format!(
                "备份目录中有 {} 台 Mac 的快照，默认选择最新的完整快照（来自 {}）；`timepill list` 可查看全部",
                pick.machines,
                chosen.manifest.host.display_name()
            ));
        }
    }
    if let Some(newer) = pick.newer_partial.map(|i| &snaps[i]) {
        ui::info(&format!(
            "更新的快照 {} 只包含部分分组（{}），默认选择了最近的完整快照；如需恢复它: {}",
            newer.name,
            group_titles(&newer.manifest.groups),
            hint(newer)
        ));
    }
    if !chosen.is_full() {
        ui::warn(&format!(
            "这是一个部分备份，只包含: {}",
            group_titles(&chosen.manifest.groups)
        ));
    }
    Ok(snaps.swap_remove(pick.chosen))
}

fn group_titles(groups: &[Group]) -> String {
    groups
        .iter()
        .map(|g| g.title())
        .collect::<Vec<_>>()
        .join("、")
}

/// Ask which Mac's snapshots to restore. Returns the machine id (`""` for
/// snapshots made by older versions without one).
fn choose_machine(
    snaps: &[Snapshot],
    ids: &[String],
    this_machine: Option<&str>,
) -> Result<String> {
    let mut keys: Vec<String> = ids.to_vec();
    if snaps.iter().any(|s| s.machine_id().is_empty()) {
        keys.push(String::new());
    }
    let labels: Vec<String> = keys
        .iter()
        .map(|id| {
            let Some(i) = snapshot::latest_index(snaps, |s| s.machine_id() == id) else {
                return id.clone();
            };
            let s = &snaps[i];
            let who = if id.is_empty() {
                "未记录来源的旧快照".to_string()
            } else {
                let name = s.manifest.host.display_name();
                let dup = snaps
                    .iter()
                    .any(|o| o.machine_id() != id && o.manifest.host.display_name() == name);
                let mut who = if dup {
                    format!("{name} [{}]", s.manifest.host.short_id())
                } else {
                    name.to_string()
                };
                if this_machine == Some(id.as_str()) {
                    who.push_str("（本机）");
                }
                who
            };
            let kind = if s.is_full() {
                "最新完整快照"
            } else {
                "最新快照（部分备份）"
            };
            format!("{who} — {kind} {}（{}）", s.name, created_display(s))
        })
        .collect();
    let newest = snapshot::default_pick(snaps, None, this_machine)
        .map(|p| snaps[p.chosen].machine_id().to_string());
    let default = newest
        .and_then(|id| keys.iter().position(|k| *k == id))
        .unwrap_or(0);
    let idx = ui::select(
        "备份目录中有多台 Mac 的快照，要恢复哪一台的?",
        &labels,
        default,
    )?;
    Ok(keys[idx].clone())
}

/// `YYYY-MM-DD HH:MM:SS` of the snapshot's creation (local time of the Mac that made it).
pub fn created_display(s: &Snapshot) -> String {
    let c = &s.manifest.created_at;
    c.get(..19).unwrap_or(c).replace('T', " ")
}

pub fn run(
    env: &Env,
    cfg: Option<&Config>,
    items: &[Box<dyn Item>],
    opts: &RestoreOptions,
) -> Result<()> {
    let root = find_root(env, cfg, opts.from.as_deref());
    let this_machine = cfg.map(|c| c.machine_id.trim());
    let interactive = !opts.yes && ui::is_interactive();
    let snap = select_snapshot(
        env,
        &root,
        opts.snapshot.as_deref(),
        this_machine,
        interactive,
    )?;
    let manifest = &snap.manifest;

    ui::title(&format!("⏳ 从快照恢复: {}", snap.path.display()));
    ui::info(&format!(
        "创建于 {} · macOS {} · {}",
        created_display(&snap),
        manifest.host.macos_version,
        manifest.host.display_name()
    ));
    if let Some(m) = &manifest.message {
        ui::info(&format!("备注: {m}"));
    }

    let mut candidates: Vec<&ItemRecord> = manifest
        .items
        .iter()
        .filter(|r| r.status == ItemStatus::Ok && r.has_content())
        .filter(|r| opts.groups.as_ref().is_none_or(|g| g.contains(&r.group)))
        .filter(|r| {
            opts.items
                .as_ref()
                .is_none_or(|ids| ids.iter().any(|i| i == &r.id))
        })
        .collect();
    if let Some(ids) = &opts.items {
        for id in ids {
            if !manifest.items.iter().any(|r| &r.id == id) {
                ui::warn(&format!("快照中没有项目 {id}"));
            }
        }
    }
    if candidates.is_empty() {
        bail!("快照中没有可恢复的内容（或筛选条件没有匹配任何项目）");
    }

    // Interactive selection when no explicit filter was given.
    let filtered = opts.groups.is_some() || opts.items.is_some();
    if !opts.yes && !filtered && ui::is_interactive() {
        candidates = choose(candidates)?;
        if candidates.is_empty() {
            ui::warn("没有选择任何内容，已退出");
            return Ok(());
        }
    }

    // Restore order: group order, then registry order inside a group.
    let order: BTreeMap<&str, usize> = items
        .iter()
        .enumerate()
        .map(|(i, it)| (it.id(), i))
        .collect();
    candidates.sort_by_key(|r| {
        (
            r.group,
            order.get(r.id.as_str()).copied().unwrap_or(usize::MAX),
        )
    });

    ui::title("恢复计划");
    let mut current = None;
    for r in &candidates {
        if current != Some(r.group) {
            current = Some(r.group);
            ui::section(r.group.title());
        }
        ui::info(&format!("{} — {}", r.name, r.describe()));
    }
    if opts.dry_run {
        ui::warn("预演模式（--dry-run）：只显示将要执行的操作，不做任何修改");
    }
    if env.sandbox {
        ui::warn(&format!(
            "沙盒模式：文件写入 {}，不会执行安装命令或修改系统设置",
            env.home.display()
        ));
    }
    if !opts.yes && !opts.dry_run {
        if !ui::is_interactive() {
            bail!("恢复需要确认：请在交互式终端运行，或加上 --yes");
        }
        if !ui::confirm("开始恢复?", true)? {
            ui::warn("已取消");
            return Ok(());
        }
    }

    let mut rollback = if opts.dry_run {
        Rollback::disabled()
    } else {
        Rollback::new(&env.home, &snap.name)
    };
    let source_home = manifest.host.home.clone();
    let mut reports: Vec<ItemReport> = Vec::new();
    let mut current = None;
    for record in candidates {
        if current != Some(record.group) {
            current = Some(record.group);
            ui::title(record.group.title());
        }
        ui::section(&record.name);
        let dir = snap
            .path
            .join(record.group.key())
            .join(super::item_dir_name(&record.id));
        let mut cx = RestoreCx::new(
            env,
            dir,
            record,
            source_home.clone(),
            opts.dry_run,
            opts.yes,
            &mut rollback,
        );
        let result = match items.iter().find(|i| i.id() == record.id) {
            Some(item) => item.restore(&mut cx),
            None => generic_restore(&mut cx),
        };
        if let Err(e) = result {
            cx.failed(format!("{e:#}"));
        }
        if cx.report.done.is_empty()
            && cx.report.planned.is_empty()
            && cx.report.failed.is_empty()
            && cx.report.manual.is_empty()
        {
            ui::dim("无需更改");
        }
        reports.push(cx.report);
    }

    // Restart processes whose preferences changed (Dock, Finder, …).
    let mut restarts: Vec<String> = Vec::new();
    for r in &reports {
        if r.done.is_empty() && r.planned.is_empty() {
            continue;
        }
        for p in &r.restarts {
            if !restarts.contains(p) {
                restarts.push(p.clone());
            }
        }
    }
    if !restarts.is_empty() {
        let list = restarts.join("、");
        if opts.dry_run || env.sandbox {
            ui::plan(&format!("重启 {list} 使设置生效"));
        } else {
            for p in &restarts {
                let _ = env.query(Cmd::new("killall").arg(p));
            }
            ui::ok(&format!("已重启 {list} 使设置生效"));
        }
    }

    let snap_path = std::path::absolute(&snap.path).unwrap_or_else(|_| snap.path.clone());
    print_summary(
        &reports,
        &rollback,
        opts.dry_run,
        &snap_path,
        env.sandbox.then_some(env.home.as_path()),
    );
    let failed: usize = reports.iter().map(|r| r.failed.len()).sum();
    if failed > 0 {
        let message = if opts.dry_run {
            format!("预演发现 {failed} 项无法完成（见上方「失败」列表）")
        } else {
            format!("恢复过程中有 {failed} 项失败（见上方「失败」列表），其余项目已处理")
        };
        return Err(PartialFailure { message }.into());
    }
    Ok(())
}

/// Items without a registered implementation (e.g. a custom item removed from
/// the config): restore whatever files / preferences were recorded.
fn generic_restore(cx: &mut RestoreCx) -> Result<()> {
    if !cx.record.artifacts.is_empty() {
        cx.manual(format!(
            "未知项目 {}（可能来自其他版本的 timepill），其清单文件需手动处理: {}",
            cx.record.id,
            cx.dir.display()
        ));
    }
    cx.restore_files()?;
    cx.restore_defaults()
}

fn choose(candidates: Vec<&ItemRecord>) -> Result<Vec<&ItemRecord>> {
    let mut groups: Vec<Group> = candidates.iter().map(|r| r.group).collect();
    groups.sort();
    groups.dedup();
    let labels: Vec<String> = groups
        .iter()
        .map(|g| {
            let names: Vec<&str> = candidates
                .iter()
                .filter(|r| r.group == *g)
                .map(|r| r.name.as_str())
                .collect();
            format!("{} — {}", g.title(), abbreviate(&names, 6))
        })
        .collect();
    let picked = ui::multi_select(
        "选择要恢复的分组（空格切换，回车确认）",
        &labels,
        &vec![true; labels.len()],
    )?
    .unwrap_or_default();
    let chosen: Vec<Group> = picked.into_iter().map(|i| groups[i]).collect();
    let mut selected: Vec<&ItemRecord> = candidates
        .into_iter()
        .filter(|r| chosen.contains(&r.group))
        .collect();
    if !selected.is_empty() && ui::confirm("是否逐项调整?", false)? {
        let labels: Vec<String> = selected
            .iter()
            .map(|r| format!("[{}] {} — {}", r.group.title(), r.name, r.describe()))
            .collect();
        let picked = ui::multi_select("选择要恢复的项目", &labels, &vec![true; labels.len()])?
            .unwrap_or_default();
        selected = picked.into_iter().map(|i| selected[i]).collect();
    }
    Ok(selected)
}

pub fn abbreviate(names: &[&str], max: usize) -> String {
    let mut s = names
        .iter()
        .take(max)
        .copied()
        .collect::<Vec<_>>()
        .join("、");
    if names.len() > max {
        s.push_str(&format!(" 等 {} 项", names.len()));
    }
    s
}

/// Command that retries `ids` from exactly this snapshot (by absolute path,
/// so neither the config, the current directory nor a newer snapshot of
/// another Mac changes what gets restored), with the same `--home` and
/// `--dry-run`, run the way timepill was started (`./bin/timepill` on a new
/// Mac without timepill on the PATH).
pub fn retry_command(snapshot: &Path, ids: &[&str], dry_run: bool, home: Option<&Path>) -> String {
    let program = std::env::args()
        .next()
        .filter(|a| a.contains('/'))
        .and_then(|a| std::path::absolute(a).ok())
        .map(|p| p.to_string_lossy().to_string())
        .filter(|p| p.ends_with("/timepill"))
        .unwrap_or_else(|| "timepill".to_string());
    retry_command_with(&program, snapshot, ids, dry_run, home)
}

fn retry_command_with(program: &str, snapshot: &Path, ids: &[&str], dry_run: bool, home: Option<&Path>) -> String {
    let q = |p: &Path| crate::runner::shell_quote(&p.to_string_lossy());
    let mut cmd = crate::runner::shell_quote(program);
    if let Some(h) = home {
        cmd.push_str(&format!(" --home {}", q(h)));
    }
    cmd.push_str(&format!(" restore {} --items {}", q(snapshot), ids.join(",")));
    if dry_run {
        cmd.push_str(" --dry-run");
    }
    cmd
}

fn print_summary(
    reports: &[ItemReport],
    rollback: &Rollback,
    dry_run: bool,
    snapshot: &Path,
    home: Option<&Path>,
) {
    let done: usize = reports.iter().map(|r| r.done.len()).sum();
    let planned: usize = reports.iter().map(|r| r.planned.len()).sum();
    let failed: Vec<(&str, &String)> = reports
        .iter()
        .flat_map(|r| r.failed.iter().map(move |f| (r.name.as_str(), f)))
        .collect();
    let manual: Vec<(&str, &String)> = reports
        .iter()
        .flat_map(|r| r.manual.iter().map(move |m| (r.name.as_str(), m)))
        .collect();
    let notes: Vec<(&str, &String)> = reports
        .iter()
        .flat_map(|r| r.notes.iter().map(move |m| (r.name.as_str(), m)))
        .collect();
    let warnings: Vec<(&str, &String)> = reports
        .iter()
        .flat_map(|r| r.warnings.iter().map(move |m| (r.name.as_str(), m)))
        .collect();

    ui::title(if dry_run {
        "预演结束"
    } else {
        "恢复完成"
    });
    if dry_run {
        ui::info(&format!("将执行 {planned} 项操作（未做任何修改）"));
    } else {
        ui::info(&format!(
            "已完成 {done} 项操作{}",
            if planned > 0 {
                format!("，{planned} 项仅预演")
            } else {
                String::new()
            }
        ));
    }
    if !manual.is_empty() {
        ui::section("需要你手动完成");
        for (name, m) in &manual {
            ui::todo(&format!("[{name}] {m}"));
        }
    }
    if !warnings.is_empty() {
        ui::section("注意");
        for (name, w) in &warnings {
            ui::warn(&format!("[{name}] {w}"));
        }
    }
    if !notes.is_empty() {
        ui::section("提示");
        for (name, n) in &notes {
            ui::info(&format!("[{name}] {n}"));
        }
    }
    if !failed.is_empty() {
        ui::section(&format!("失败 {} 项", failed.len()));
        for (name, f) in &failed {
            ui::error(&format!("[{name}] {f}"));
        }
        let ids: Vec<&str> = reports
            .iter()
            .filter(|r| !r.failed.is_empty())
            .map(|r| r.id.as_str())
            .collect();
        ui::dim(&format!("修复后可只重试失败的项目: {}", retry_command(snapshot, &ids, dry_run, home)));
    }
    if let Some(id) = rollback.id().filter(|_| !rollback.is_empty()) {
        ui::dim(&format!(
            "被覆盖的原文件/设置已保存（{id}），如需撤销: timepill undo"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_hint_names_the_snapshot() {
        let snap = Path::new("/Users/me/My Backups/2026-12-17_212301");
        let cmd = retry_command_with("timepill", snap, &["shell.zsh", "cli.git"], true, None);
        assert_eq!(
            cmd,
            "timepill restore '/Users/me/My Backups/2026-12-17_212301' --items shell.zsh,cli.git --dry-run"
        );
        let cmd = retry_command_with("/Volumes/USB/bin/timepill", snap, &["shell.zsh"], false, Some(Path::new("/tmp/fake home")));
        assert_eq!(
            cmd,
            "/Volumes/USB/bin/timepill --home '/tmp/fake home' restore '/Users/me/My Backups/2026-12-17_212301' --items shell.zsh"
        );
    }
    use crate::context::testing;
    use crate::engine::backup::tests::Fake;
    use crate::engine::backup::{self, BackupOptions};
    use crate::runner::mock::MockRunner;
    use crate::snapshot::tests::make;
    use std::sync::Arc;

    fn env(home: &Path) -> Env {
        testing::env(home, Arc::new(MockRunner::new()))
    }

    fn root(path: &Path, source: RootSource) -> BackupRoot {
        BackupRoot {
            path: path.to_path_buf(),
            source,
        }
    }

    fn opts(from: &Path) -> RestoreOptions {
        RestoreOptions {
            snapshot: None,
            from: Some(from.to_path_buf()),
            groups: None,
            items: None,
            dry_run: false,
            yes: true,
        }
    }

    #[test]
    fn new_mac_without_config_finds_icloud_backups() {
        let home = tempfile::tempdir().unwrap();
        let env = env(home.path());
        // Nothing anywhere: the error names both places and suggests --from.
        let r = find_root(&env, None, None);
        assert_eq!(r.source, RootSource::Default);
        let err = select_snapshot(&env, &r, None, None, false)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("~/timepill-backups") && err.contains("com~apple~CloudDocs/timepill"),
            "{err}"
        );
        assert!(err.contains("--from"), "{err}");
        // A backup synced through iCloud Drive is found.
        let icloud = env.expand(ICLOUD_BACKUP_DIR);
        make(
            &icloud,
            "2026-12-17_185324",
            "2026-12-17T18:53:24+08:00",
            "aaaa",
            false,
        );
        let r = find_root(&env, None, None);
        assert_eq!(
            (r.path.clone(), r.source),
            (icloud.clone(), RootSource::ICloud)
        );
        assert_eq!(
            select_snapshot(&env, &r, None, None, false).unwrap().name,
            "2026-12-17_185324"
        );
        // ~/timepill-backups still wins when it has snapshots; a config always wins.
        let local = env.expand(DEFAULT_BACKUP_DIR);
        make(
            &local,
            "2026-12-01_100000",
            "2026-12-01T10:00:00+08:00",
            "aaaa",
            false,
        );
        assert_eq!(find_root(&env, None, None).path, local);
        let cfg = Config {
            backup_dir: "~/elsewhere".into(),
            ..Default::default()
        };
        assert_eq!(find_root(&env, Some(&cfg), None).source, RootSource::Config);
    }

    #[test]
    fn from_or_positional_may_name_a_snapshot_or_a_root() {
        let home = tempfile::tempdir().unwrap();
        let env = env(home.path());
        let out = home.path().join("out");
        let snap = make(
            &out,
            "2026-12-17_185324",
            "2026-12-17T18:53:24+08:00",
            "",
            false,
        );
        make(
            &out,
            "2026-12-16_100000",
            "2026-12-16T10:00:00+08:00",
            "",
            false,
        );
        // --from <snapshot dir>
        let s = select_snapshot(&env, &root(&snap, RootSource::From), None, None, false).unwrap();
        assert_eq!(s.path, snap);
        // positional backup root (with an unrelated configured root)
        let other = root(&home.path().join("configured"), RootSource::Config);
        let s = select_snapshot(&env, &other, Some(out.to_str().unwrap()), None, false).unwrap();
        assert_eq!(s.name, "2026-12-17_185324");
        // name under the root
        let s = select_snapshot(
            &env,
            &root(&out, RootSource::From),
            Some("2026-12-16_100000"),
            None,
            false,
        )
        .unwrap();
        assert_eq!(s.name, "2026-12-16_100000");
        assert!(
            select_snapshot(
                &env,
                &root(&out, RootSource::From),
                Some("nope"),
                None,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn default_snapshot_is_the_newest_full_one_of_any_mac_without_prompting() {
        let home = tempfile::tempdir().unwrap();
        let env = env(home.path());
        let out = home.path().join("shared");
        make(&out, "1-a", "2026-12-01T10:00:00+00:00", "aaaa", false);
        make(&out, "2-b", "2026-12-02T10:00:00+00:00", "bbbb", false);
        make(
            &out,
            "3-b-partial",
            "2026-12-03T10:00:00+00:00",
            "bbbb",
            true,
        );
        let r = root(&out, RootSource::From);
        // New Mac (no machine id), non-interactive / --yes.
        assert_eq!(
            select_snapshot(&env, &r, None, None, false).unwrap().name,
            "2-b"
        );
        // Mac A with its own snapshots: still the newest full one (a notice is printed).
        assert_eq!(
            select_snapshot(&env, &r, None, Some("aaaa"), false)
                .unwrap()
                .name,
            "2-b"
        );
        assert_eq!(
            select_snapshot(&env, &r, Some("latest"), Some("aaaa"), false)
                .unwrap()
                .name,
            "2-b"
        );
    }

    #[test]
    fn failed_restore_steps_make_the_run_a_partial_failure() {
        let home = tempfile::tempdir().unwrap();
        let env = env(home.path());
        let out = home.path().join("backups");
        let cfg = Config {
            groups: vec![Group::Shell, Group::Terminals],
            ..Default::default()
        };
        let items: Vec<Box<dyn Item>> = vec![
            Fake::boxed("shell.a", Group::Shell),
            Fake::boxed("terminals.b", Group::Terminals),
        ];
        let o = BackupOptions {
            groups: None,
            output: Some(out.clone()),
            message: None,
        };
        backup::run(&env, &cfg, &items, &o).unwrap();

        run(&env, None, &items, &opts(&out)).unwrap();
        let failing: Vec<Box<dyn Item>> = vec![
            Fake::boxed("shell.a", Group::Shell),
            Box::new(Fake {
                id: "terminals.b",
                group: Group::Terminals,
                fail_backup: false,
                fail_restore: true,
            }),
        ];
        let err = run(&env, None, &failing, &opts(&out)).unwrap_err();
        assert!(err.downcast_ref::<PartialFailure>().is_some(), "{err:#}");
        assert_eq!(
            crate::commands::exit_code(&err),
            crate::commands::EXIT_PARTIAL
        );
        let err = run(
            &env,
            None,
            &failing,
            &RestoreOptions {
                dry_run: true,
                ..opts(&out)
            },
        )
        .unwrap_err();
        assert_eq!(
            crate::commands::exit_code(&err),
            crate::commands::EXIT_PARTIAL
        );
        // Other errors keep exit code 1.
        let err = run(&env, None, &items, &opts(&home.path().join("missing"))).unwrap_err();
        assert_eq!(crate::commands::exit_code(&err), 1);
    }
}
