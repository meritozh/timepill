//! Command dispatch.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use console::style;

use crate::cli::{Cli, Command, InitArgs};
use crate::config::{self, Config, DEFAULT_BACKUP_DIR};
use crate::context::Env;
use crate::engine::backup::{self, BackupOptions, PruneScope};
use crate::engine::restore::{self, BackupRoot, RestoreOptions};
use crate::engine::rollback;
use crate::fsutil;
use crate::manifest::ItemStatus;
use crate::modules::{self, Group, Item};
use crate::privacy::PrivacyFilter;
use crate::runner::SystemRunner;
use crate::snapshot;
use crate::ui;
use crate::vault::Vault;
use crate::wizard;

/// Returned (wrapped in `anyhow::Error`) by `backup` / `restore` when some
/// items failed while the rest completed. `main` maps it to
/// [`EXIT_PARTIAL`] so that scripts (`timepill restore --yes && …`) notice.
#[derive(Debug)]
pub struct PartialFailure {
    pub message: String,
}

impl std::fmt::Display for PartialFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PartialFailure {}

/// Exit code when the command finished but some items failed. (2 is taken:
/// clap exits with 2 on invalid arguments.)
pub const EXIT_PARTIAL: i32 = 3;

/// Process exit code for an error: [`EXIT_PARTIAL`] = completed with failed
/// items, 1 = aborted.
pub fn exit_code(err: &anyhow::Error) -> i32 {
    if err.downcast_ref::<PartialFailure>().is_some() {
        EXIT_PARTIAL
    } else {
        1
    }
}

fn real_home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(std::env::home_dir)
        .context("无法确定 HOME 目录")
}

pub fn run(cli: Cli) -> Result<()> {
    let real_home = real_home()?;
    let (home, sandbox) = match &cli.home {
        Some(h) => {
            let abs = std::path::absolute(h)?;
            std::fs::create_dir_all(&abs).with_context(|| format!("无法创建 {}", abs.display()))?;
            (abs.canonicalize()?, true)
        }
        None => (real_home.clone(), false),
    };
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(|| Config::default_path(&home));
    let config = Config::load(&config_path)?;
    let extra = config
        .as_ref()
        .map(|c| c.privacy.exclude.clone())
        .unwrap_or_default();
    let env = Env {
        home,
        sandbox,
        runner: Arc::new(SystemRunner::new(&real_home)),
        privacy: PrivacyFilter::new(&extra)?
            .with_redaction(config.as_ref().is_some_and(|c| c.privacy.redact_secrets)),
        verbose: cli.verbose,
        planned_tools: Default::default(),
    };
    if sandbox {
        ui::warn(&format!(
            "沙盒模式: HOME = {}（不会执行安装命令或修改系统设置）",
            env.home.display()
        ));
    }
    let items = load_items(config.as_ref(), &config_path)?;

    match cli.command {
        None => match config {
            None => {
                let cfg = first_run(&env, &items, &config_path)?;
                if ui::confirm("现在就执行第一次备份?", true)? {
                    let items = modules::registry(Some(&cfg))?;
                    synced_backup(
                        &env,
                        &cfg,
                        &items,
                        &BackupOptions {
                            groups: None,
                            output: None,
                            message: None,
                        },
                    )?;
                }
                Ok(())
            }
            Some(cfg) => status(&env, &cfg, &config_path, &items),
        },
        Some(Command::Init(args)) => init(&env, &items, config.as_ref(), &config_path, args),
        Some(Command::Backup(args)) => {
            let mut cfg = match config {
                Some(mut c) => {
                    // Config written by an older version: give this Mac its id now.
                    if c.ensure_identity(|| backup::hardware_model(&env))
                        && let Err(e) = c.persist_identity(&config_path)
                    {
                        ui::warn(&format!(
                            "无法把 machine_id 写入 {}: {e:#}",
                            env.display(&config_path)
                        ));
                        c.machine_id.clear();
                    }
                    c
                }
                None => first_run(&env, &items, &config_path)?,
            };
            cfg.machine_id = cfg.machine_id.trim().to_string();
            let items = modules::registry(Some(&cfg))?;
            synced_backup(
                &env,
                &cfg,
                &items,
                &BackupOptions {
                    groups: args.groups,
                    output: args.output,
                    message: args.message,
                },
            )?;
            Ok(())
        }
        Some(Command::Restore(args)) => {
            // Sync the vault first: `--repo` clones it (a new Mac) or pulls;
            // the configured repo is pulled when restoring from its clone.
            // `--from <dir>` alone (a USB disk, a snapshot dir) is used as is.
            let mut from = args.from;
            let explicit = args.repo.is_some();
            let repo = match (&args.repo, &from) {
                (Some(url), _) => Some(url.clone()),
                (None, None) => config.as_ref().and_then(|c| c.repo.clone()),
                (None, Some(_)) => None,
            };
            if let Some(url) = repo
                && args.snapshot.as_deref().is_none_or(|s| !Path::new(s).is_absolute())
            {
                let dir = match &from {
                    Some(d) => d.clone(),
                    None => backup_root(&env, config.as_ref(), None),
                };
                let vault = Vault::new(&env, &dir, &url);
                if !dir.join(".git").exists() && !explicit {
                    ui::warn(&format!(
                        "{} 还不是仓库 {url} 的克隆；运行 `timepill restore --repo {url}` 先克隆",
                        env.display(&dir)
                    ));
                } else if args.dry_run && dir.join(".git").exists() {
                    ui::dim("预演模式：不拉取远程仓库，使用本地已有的快照");
                    vault.ensure_clone()?;
                } else {
                    vault.ensure_clone()?;
                    if let Err(e) = vault.pull() {
                        ui::warn(&format!("{e:#}（将使用本地已有的快照）"));
                    }
                }
                from = Some(dir);
            } else if let Some(dir) = &from
                && dir.join(".git").exists()
                && !args.dry_run
            {
                // A clone made by hand (`git clone …`) has 0644 files.
                let _ = fsutil::ensure_private_dir(dir);
            }
            restore::run(
                &env,
                config.as_ref(),
                &items,
                &RestoreOptions {
                    snapshot: args.snapshot,
                    from,
                    groups: args.groups,
                    items: args.items,
                    dry_run: args.dry_run,
                    yes: args.yes,
                },
            )
        }
        Some(Command::Sync) => {
            let cfg = config.context("尚未配置，运行 `timepill init --repo <私有仓库地址>` 开始")?;
            let url = cfg
                .repo
                .clone()
                .context("配置中没有 repo（私有 Git 仓库）。运行 `timepill init --repo <地址>` 设置")?;
            let vault = Vault::new(&env, &cfg.backup_root(&env.home), &url);
            vault.ensure_clone()?;
            if let Err(e) = vault.pull() {
                // Diverged: the push below rebases (snapshots never conflict).
                ui::warn(&format!("{e:#}"));
            }
            vault.commit_and_push(&format!("timepill: sync ({})", config_label(&cfg)))?;
            ui::ok("已与私有仓库同步");
            Ok(())
        }
        Some(Command::List(args)) => list(
            &env,
            &restore::find_root(&env, config.as_ref(), args.from.as_deref()),
            this_machine(config.as_ref()),
        ),
        Some(Command::Show(args)) => show(
            &env,
            &restore::find_root(&env, config.as_ref(), args.from.as_deref()),
            args.snapshot.as_deref(),
            this_machine(config.as_ref()),
        ),
        Some(Command::Status) => match config {
            Some(cfg) => status(&env, &cfg, &config_path, &items),
            None => {
                ui::warn("尚未配置，运行 `timepill init` 开始");
                let cfg = Config {
                    groups: Group::ALL.to_vec(),
                    ..Default::default()
                };
                status(&env, &cfg, &config_path, &items)
            }
        },
        Some(Command::Undo(args)) => {
            rollback::undo(&env, args.id.as_deref(), args.dry_run, args.yes)
        }
        Some(Command::Prune(args)) => {
            let custom_root = args.from.is_some();
            let root = backup_root(&env, config.as_ref(), args.from);
            // Only this Mac's snapshots (plus old ones without a machine id);
            // other Macs sharing the directory are never pruned from here.
            // With a config but no id yet, `Some("")` counts only snapshots
            // without an id; `None` (no config at all) counts every snapshot.
            let scope = PruneScope {
                machine_id: config.as_ref().map(|c| c.machine_id.trim()),
                include_legacy: true,
            };
            let count = backup::prune_plan(&snapshot::list(&root), args.keep, &scope)
                .delete
                .len();
            let whose = if scope.machine_id.is_some_and(|id| !id.is_empty()) {
                "本机"
            } else {
                ""
            };
            if count > 0
                && !args.yes
                && !ui::confirm(
                    &format!(
                        "删除 {count} 个旧快照，只保留{whose}最近 {} 个完整快照?",
                        args.keep
                    ),
                    false,
                )?
            {
                return Ok(());
            }
            let removed = backup::prune(&root, args.keep, &scope, false)?;
            if removed > 0
                && !custom_root
                && let Some(cfg) = config.as_ref()
                && let Some(url) = &cfg.repo
            {
                let vault = Vault::new(&env, &root, url);
                vault.ensure_clone()?;
                vault.commit_and_push(&format!("timepill: prune ({})", config_label(cfg)))?;
            }
            Ok(())
        }
    }
}

/// `backup::run`, synced with the private repository when one is configured:
/// clone / pull before (other Macs' snapshots are pruned correctly and the
/// push won't conflict), commit + push after — also when some items failed.
fn synced_backup(
    env: &Env,
    cfg: &Config,
    items: &[Box<dyn Item>],
    opts: &BackupOptions,
) -> Result<()> {
    let vault = match (&cfg.repo, &opts.output) {
        (Some(url), None) => Some(Vault::new(env, &cfg.backup_root(&env.home), url)),
        _ => None,
    };
    if let Some(v) = &vault {
        v.ensure_clone()?;
        if let Err(e) = v.pull() {
            ui::warn(&format!("{e:#}（继续备份，推送时会再尝试合并）"));
        }
    }
    let result = backup::run(env, cfg, items, opts);
    let Some(v) = vault else {
        return result.map(|_| ());
    };
    let snapshot = match &result {
        Ok(path) => path.file_name().map(|n| n.to_string_lossy().to_string()),
        Err(e) if e.downcast_ref::<PartialFailure>().is_some() => None,
        Err(_) => return result.map(|_| ()),
    };
    let mut message = format!("timepill: {}", config_label(cfg));
    if let Some(name) = snapshot {
        message.push_str(&format!(" {name}"));
    }
    if let Some(m) = &opts.message {
        message.push_str(&format!(" — {m}"));
    }
    let pushed = v.commit_and_push(&message);
    result?;
    pushed
}

fn config_label(cfg: &Config) -> String {
    let label = cfg.machine_label.trim();
    if label.is_empty() { "Mac".to_string() } else { label.to_string() }
}

/// The item registry; errors from `[[custom]]` entries name the config file
/// and how to recover.
fn load_items(config: Option<&Config>, config_path: &Path) -> Result<Vec<Box<dyn Item>>> {
    modules::registry(config).with_context(|| match config {
        Some(c) if !c.custom.is_empty() => format!(
            "配置文件 {} 中的 [[custom]] 无效（修正后重试，或删除该文件后运行 `timepill init`）",
            config_path.display()
        ),
        _ => "内置项目目录无效".to_string(),
    })
}

/// This Mac's id from its config (`None` without config or id).
fn this_machine(cfg: Option<&Config>) -> Option<&str> {
    cfg.map(|c| c.machine_id.trim()).filter(|id| !id.is_empty())
}

fn backup_root(env: &Env, cfg: Option<&Config>, from: Option<PathBuf>) -> PathBuf {
    from.unwrap_or_else(|| match cfg {
        Some(c) => c.backup_root(&env.home),
        None => fsutil::expand_tilde(DEFAULT_BACKUP_DIR, &env.home),
    })
}

fn first_run(env: &Env, items: &[Box<dyn Item>], config_path: &Path) -> Result<Config> {
    if !ui::is_interactive() {
        bail!("尚未配置。请在交互式终端运行 `timepill init`，或使用 `timepill init --all --yes`");
    }
    let mut cfg = wizard::run(env, items, None)?;
    cfg.ensure_identity(|| backup::hardware_model(env));
    cfg.save(config_path)?;
    ui::ok(&format!("配置已保存到 {}", env.display(config_path)));
    Ok(cfg)
}

fn init(
    env: &Env,
    items: &[Box<dyn Item>],
    existing: Option<&Config>,
    path: &Path,
    args: InitArgs,
) -> Result<()> {
    let non_interactive = args.all || args.groups.is_some();
    // A relative `--backup-dir` means relative to the current directory (as
    // any other path argument), stored absolute so later runs from another
    // directory (or launchd) find the same snapshots.
    let backup_dir = match &args.backup_dir {
        Some(dir) => Some(config::normalize_backup_dir(
            dir,
            &std::env::current_dir()?,
            &env.home,
        )?),
        None => None,
    };
    let mut cfg = if non_interactive {
        let mut cfg = existing.cloned().unwrap_or_default();
        cfg.groups = if args.all {
            Group::ALL.to_vec()
        } else {
            args.groups.unwrap_or_default()
        };
        cfg
    } else {
        wizard::run(env, items, existing)?
    };
    if let Some(dir) = backup_dir {
        cfg.backup_dir = dir;
    }
    if let Some(url) = args.repo.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        cfg.repo = Some(url.to_string());
    }
    if let Some(url) = &cfg.repo {
        // Clone now, so access problems show up before the first backup.
        Vault::new(env, &cfg.backup_root(&env.home), url).ensure_clone()?;
    }
    cfg.ensure_identity(|| backup::hardware_model(env));
    if !args.yes && ui::is_interactive() && !ui::confirm("保存配置?", true)? {
        ui::warn("未保存");
        return Ok(());
    }
    cfg.save(path)?;
    ui::ok(&format!("配置已保存到 {}", env.display(path)));
    ui::dim("运行 `timepill backup` 开始备份，`timepill status` 查看将要备份的内容");
    Ok(())
}

fn status(env: &Env, cfg: &Config, config_path: &Path, items: &[Box<dyn Item>]) -> Result<()> {
    let root = cfg.backup_root(&env.home);
    let snaps = snapshot::list(&root);
    ui::title("⏳ timepill 状态");
    ui::info(&format!("配置文件: {}", env.display(config_path)));
    match &cfg.repo {
        Some(url) => ui::info(&format!("私有仓库: {url}（备份后自动 commit + push）")),
        None => ui::info("私有仓库: 未设置（`timepill init --repo <地址>` 开启同步）"),
    }
    ui::info(if cfg.privacy.redact_secrets {
        "配置中的密钥: 替换为占位符（privacy.redact_secrets = true）"
    } else {
        "配置中的密钥: 原样保存"
    });
    if !cfg.machine_label.trim().is_empty() {
        ui::info(&format!(
            "本机名称: {}（可在配置文件中修改 machine_label）",
            cfg.machine_label.trim()
        ));
    }
    ui::info(&format!(
        "备份位置: {}（{} 个快照{}）",
        env.display(&root),
        snaps.len(),
        snaps
            .last()
            .map(|s| format!("，最新 {}", s.name))
            .unwrap_or_default()
    ));
    println!("{}", style("正在检测本机环境…").dim());
    let detections = wizard::detect_all(env, items);
    let id_width = items.iter().map(|i| i.id().len()).max().unwrap_or(20) + 1;
    for g in Group::ALL {
        let on = cfg.groups.contains(&g);
        let mark = if on {
            style("[✓]").green().to_string()
        } else {
            style("[ ]").dim().to_string()
        };
        println!(
            "\n{mark} {}{}",
            style(g.title()).bold(),
            if on { "" } else { "（未启用）" }
        );
        for (item, det) in items
            .iter()
            .zip(&detections)
            .filter(|(i, _)| i.group() == g)
        {
            let enabled = on && cfg.item_enabled(item.as_ref());
            let icon = match (enabled, det.present) {
                (true, true) => style("●").green(),
                (true, false) => style("○").dim(),
                (false, _) => style("×").dim(),
            };
            let line = format!("{:<id_width$} {} — {}", item.id(), item.name(), det.summary);
            if enabled && det.present {
                println!("    {icon} {line}");
            } else {
                println!("    {icon} {}", style(line).dim());
            }
        }
    }
    println!();
    ui::dim("● 将备份  ○ 已启用但未检测到  × 未启用      调整: timepill init");
    Ok(())
}

fn list(env: &Env, root: &BackupRoot, this_machine: Option<&str>) -> Result<()> {
    // `--from` may point at a snapshot directory itself.
    let snaps = match snapshot::at(&root.path)? {
        Some(s) => vec![s],
        None => snapshot::list(&root.path),
    };
    ui::title(&format!("快照目录: {}", env.display(&root.path)));
    if snaps.is_empty() {
        if root.path.exists() {
            ui::info(
                "（还没有快照，运行 `timepill backup` 创建；其他位置的备份可用 `timepill list --from <目录>` 查看）",
            );
        } else {
            ui::info("（目录不存在；其他位置的备份可用 `timepill list --from <目录>` 查看）");
        }
        return Ok(());
    }
    let several = snapshot::machine_ids(&snaps).len() > 1;
    for s in &snaps {
        let ok = s
            .manifest
            .items
            .iter()
            .filter(|i| i.status == ItemStatus::Ok)
            .count();
        let (size, _) = fsutil::dir_size(&s.path);
        let msg = s
            .manifest
            .message
            .as_deref()
            .map(|m| format!("  「{m}」"))
            .unwrap_or_default();
        let partial = if s.is_full() {
            String::new()
        } else {
            let groups: Vec<&str> = s.manifest.groups.iter().map(|g| g.key()).collect();
            format!(" · 部分备份({})", groups.join(","))
        };
        println!(
            "  {}  macOS {} · {} · {ok} 项 · {}{partial}{msg}",
            style(&s.name).bold(),
            s.manifest.host.macos_version,
            machine_label(&snaps, s, several, this_machine),
            fsutil::human_size(size)
        );
    }
    if snaps.len() > 1
        && let Some(pick) = snapshot::default_pick(&snaps, None, this_machine)
    {
        ui::dim(&format!(
            "默认恢复: {}（最新的完整快照）",
            snaps[pick.chosen].name
        ));
    }
    Ok(())
}

/// Machine column for listings: label, short id when labels collide, and a
/// marker for this Mac's snapshots.
fn machine_label(
    snaps: &[snapshot::Snapshot],
    s: &snapshot::Snapshot,
    several: bool,
    this: Option<&str>,
) -> String {
    let host = &s.manifest.host;
    let name = host.display_name();
    let mut out = name.to_string();
    if several
        && !host.machine_id.is_empty()
        && snaps
            .iter()
            .any(|o| o.machine_id() != host.machine_id && o.manifest.host.display_name() == name)
    {
        out.push_str(&format!(" [{}]", host.short_id()));
    }
    if this.is_some_and(|id| id == host.machine_id) {
        out.push_str("（本机）");
    }
    out
}

fn show(
    env: &Env,
    root: &BackupRoot,
    reference: Option<&str>,
    this_machine: Option<&str>,
) -> Result<()> {
    let snap = restore::select_snapshot(env, root, reference, this_machine, false)?;
    let m = &snap.manifest;
    ui::title(&format!("快照 {}", snap.path.display()));
    ui::info(&format!(
        "创建于 {} · timepill {} · macOS {} · {} · {}",
        m.created_at, m.tool_version, m.host.macos_version, m.host.machine, m.host.arch
    ));
    if !m.host.machine_id.is_empty() {
        let own = if this_machine == Some(m.host.machine_id.as_str()) {
            "（本机）"
        } else {
            ""
        };
        ui::info(&format!(
            "来自: {}{own} · 机器标识 {}",
            m.host.display_name(),
            m.host.short_id()
        ));
    }
    if m.partial {
        let groups: Vec<&str> = m.groups.iter().map(|g| g.title()).collect();
        ui::info(&format!("部分备份: 只包含 {}", groups.join("、")));
    }
    if let Some(msg) = &m.message {
        ui::info(&format!("备注: {msg}"));
    }
    for g in Group::ALL {
        let records: Vec<_> = m.items.iter().filter(|r| r.group == g).collect();
        if records.is_empty() {
            continue;
        }
        println!();
        ui::section(g.title());
        for r in records {
            match r.status {
                ItemStatus::Ok => ui::ok(&format!("{} ({}) — {}", r.name, r.id, r.describe())),
                ItemStatus::Empty => ui::dim(&format!("· {} ({}) — 未检测到", r.name, r.id)),
                ItemStatus::Failed => ui::error(&format!(
                    "{} ({}) — {}",
                    r.name,
                    r.id,
                    r.error.as_deref().unwrap_or("")
                )),
            }
            if env.verbose {
                for f in &r.files {
                    ui::dim(&format!("~/{}", f.rel));
                }
                for d in &r.defaults {
                    ui::dim(&format!("defaults {}: {}", d.domain, d.keys.join(", ")));
                }
            }
            for f in r.files.iter().filter(|f| !f.redactions.is_empty()) {
                let lines: Vec<String> = f
                    .redactions
                    .iter()
                    .map(|x| format!("第{}行({})", x.line, x.kind))
                    .collect();
                ui::warn(&format!("脱敏 ~/{}: {}", f.rel, lines.join(", ")));
            }
            for x in &r.excluded {
                ui::dim(&format!("排除 ~/{} — {}", x.path, x.reason));
            }
            for d in r.defaults.iter().filter(|d| !d.dropped.is_empty()) {
                ui::dim(&format!(
                    "过滤 {} 的隐私键: {}",
                    d.domain,
                    d.dropped.join(", ")
                ));
            }
            for w in &r.warnings {
                ui::warn(w);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::runner::mock::MockRunner;

    #[test]
    fn exit_codes() {
        let partial: anyhow::Error = PartialFailure {
            message: "1 项失败".into(),
        }
        .into();
        assert_eq!(exit_code(&partial), 3);
        assert_eq!(exit_code(&partial.context("外层")), 3);
        assert_eq!(exit_code(&anyhow::anyhow!("其他错误")), 1);
    }

    #[test]
    fn invalid_custom_items_name_the_config_file() {
        let text = "backup_dir = \"~/x\"\ngroups = [\"shell\"]\n\n[[custom]]\nid = \"cli.x\"\ngroup = \"shell\"\nname = \"X\"\n\n[[custom.files]]\npath = \"~/.xrc\"\n";
        let cfg: Config = toml::from_str(text).unwrap();
        let path = Path::new("/Users/me/.config/timepill/config.toml");
        let err = format!("{:#}", load_items(Some(&cfg), path).err().unwrap());
        assert!(
            err.contains("/Users/me/.config/timepill/config.toml") && err.contains("timepill init"),
            "{err}"
        );
        assert!(err.contains("cli.x"), "{err}");
        assert!(load_items(None, path).is_ok());
    }

    #[test]
    fn init_stores_an_absolute_backup_dir_and_a_machine_id() {
        let home = tempfile::tempdir().unwrap();
        let env = testing::env(home.path(), std::sync::Arc::new(MockRunner::new()));
        let path = home.path().join(".config/timepill/config.toml");
        let args = InitArgs {
            all: false,
            groups: Some(vec![Group::Shell]),
            backup_dir: Some("rel-backups".into()),
            repo: None,
            yes: true,
        };
        init(&env, &[], None, &path, args).unwrap();
        let cfg = Config::load(&path).unwrap().unwrap();
        let expected = std::env::current_dir().unwrap().join("rel-backups");
        assert_eq!(cfg.backup_root(&env.home), expected);
        assert!(Path::new(&cfg.backup_dir).is_absolute() || cfg.backup_dir.starts_with("~/"));
        assert_eq!(cfg.machine_id.len(), 16);
        // Re-running init keeps the id.
        let args = InitArgs {
            all: true,
            groups: None,
            backup_dir: None,
            repo: None,
            yes: true,
        };
        init(&env, &[], Some(&cfg), &path, args).unwrap();
        assert_eq!(
            Config::load(&path).unwrap().unwrap().machine_id,
            cfg.machine_id
        );
    }
}
