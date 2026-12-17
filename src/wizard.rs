//! First-run wizard: choose the backup location and, group by group, what to back up.

use anyhow::{Result, bail};
use console::style;

use crate::config::{self, Config, DEFAULT_BACKUP_DIR, ICLOUD_BACKUP_DIR, ICLOUD_DRIVE};
use crate::context::Env;
use crate::engine::restore::abbreviate;
use crate::modules::{Detection, Group, Item};
use crate::ui;
use crate::vault::Vault;

/// Probe all items in parallel.
pub fn detect_all(env: &Env, items: &[Box<dyn Item>]) -> Vec<Detection> {
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .iter()
            .map(|item| s.spawn(move || item.detect(env)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

pub fn run(env: &Env, items: &[Box<dyn Item>], existing: Option<&Config>) -> Result<Config> {
    if !ui::is_interactive() {
        bail!(
            "配置向导需要交互式终端。也可以直接运行: timepill init --all --yes  或  timepill init --groups shell,terminals --yes"
        );
    }
    let mut cfg = existing.cloned().unwrap_or_default();

    println!();
    println!(
        "{}",
        style("⏳ timepill — 把你的 Mac 环境装进时间胶囊")
            .bold()
            .cyan()
    );
    println!("   备份应用清单、系统设置、工具链与终端配置，在新 Mac 上一键恢复。");
    println!(
        "   {} 不会备份：Shell/编辑器历史、会话与聊天记录、浏览器/邮件数据、文档、缓存与数据库，",
        style("隐私保护").green().bold()
    );
    println!("   以及 gh/AWS/Docker 等登录凭据；配置里的密钥与 SSH 密钥会原样备份，请使用私有仓库保存。");
    println!();

    // 1. Backup location: a private Git repository (like apple-ship's
    //    vault) or a plain directory.
    #[derive(Clone)]
    enum Choice {
        Keep,
        Repo,
        Dir(String),
        Custom,
    }
    let mut choices: Vec<(String, Choice)> = Vec::new();
    if let Some(c) = existing {
        let current = match &c.repo {
            Some(url) => format!("保持当前设置: 私有仓库 {url}（本地 {}）", c.backup_dir),
            None => format!("保持当前位置: {}", c.backup_dir),
        };
        choices.push((current, Choice::Keep));
    }
    choices.push((
        "私有 Git 仓库（推荐：像 apple-ship 的 vault，备份后自动 commit + push）".to_string(),
        Choice::Repo,
    ));
    if existing.is_none() || cfg.backup_dir != DEFAULT_BACKUP_DIR {
        choices.push((
            format!("{DEFAULT_BACKUP_DIR}（本地目录，不同步）"),
            Choice::Dir(DEFAULT_BACKUP_DIR.to_string()),
        ));
    }
    if env.expand(ICLOUD_DRIVE).is_dir() && cfg.backup_dir != ICLOUD_BACKUP_DIR {
        choices.push((
            "iCloud 云盘/timepill（自动同步，换新 Mac 后直接可用）".to_string(),
            Choice::Dir(ICLOUD_BACKUP_DIR.to_string()),
        ));
    }
    choices.push(("自定义路径…".to_string(), Choice::Custom));
    let labels: Vec<String> = choices.iter().map(|c| c.0.clone()).collect();
    let idx = ui::select("备份保存到哪里?", &labels, 0)?;
    match choices[idx].1.clone() {
        Choice::Keep => {}
        Choice::Repo => choose_repo(env, &mut cfg)?,
        Choice::Dir(dir) => {
            cfg.backup_dir = dir;
            cfg.repo = None;
        }
        Choice::Custom => {
            cfg.backup_dir = ask_dir(env, &cfg.backup_dir, "备份目录（可使用 ~/；相对路径以 HOME 为起点）")?;
            cfg.repo = None;
        }
    }

    // 2. Detect.
    println!("{}", style("正在检测本机环境…").dim());
    let detections = detect_all(env, items);

    // 3. Groups.
    let labels: Vec<String> = Group::ALL
        .iter()
        .map(|g| {
            let found: Vec<&str> = items
                .iter()
                .zip(&detections)
                .filter(|(i, d)| i.group() == *g && d.present)
                .map(|(i, _)| i.name())
                .collect();
            let detail = if found.is_empty() {
                style(format!("未检测到 · {}", g.description()))
                    .dim()
                    .to_string()
            } else {
                format!("检测到 {} 项: {}", found.len(), abbreviate(&found, 5))
            };
            format!("{} — {}", style(g.title()).bold(), detail)
        })
        .collect();
    let checked: Vec<bool> = Group::ALL
        .iter()
        .map(|g| {
            if existing.is_some() {
                cfg.groups.contains(g)
            } else {
                items
                    .iter()
                    .zip(&detections)
                    .any(|(i, d)| i.group() == *g && d.present)
            }
        })
        .collect();
    let picked = loop {
        let picked = ui::multi_select(
            "选择需要备份的分组（↑↓ 移动，空格切换，回车确认）",
            &labels,
            &checked,
        )?
        .unwrap_or_default();
        if !picked.is_empty() {
            break picked;
        }
        ui::warn("至少选择一个分组");
    };
    cfg.groups = picked.into_iter().map(|i| Group::ALL[i]).collect();

    // 4. Optional per-item fine tuning.
    if ui::confirm("是否逐项微调每个分组包含的内容?", false)? {
        for g in cfg.groups.clone() {
            let group_items: Vec<(&dyn Item, &Detection)> = items
                .iter()
                .zip(&detections)
                .filter(|(i, _)| i.group() == g)
                .map(|(i, d)| (i.as_ref(), d))
                .collect();
            if group_items.is_empty() {
                continue;
            }
            let labels: Vec<String> = group_items
                .iter()
                .map(|(i, d)| {
                    let detail = if d.present {
                        d.summary.clone()
                    } else {
                        style("未检测到").dim().to_string()
                    };
                    let desc = if i.description().is_empty() {
                        String::new()
                    } else {
                        format!("（{}）", i.description())
                    };
                    format!("{}{desc} — {detail}", i.name())
                })
                .collect();
            let checked: Vec<bool> = group_items
                .iter()
                .map(|(i, _)| cfg.item_enabled(*i))
                .collect();
            let picked = ui::multi_select(
                &format!("{}: 选择要备份的项目", g.title()),
                &labels,
                &checked,
            )?
            .unwrap_or_else(|| (0..labels.len()).filter(|&i| checked[i]).collect());
            for (idx, (item, _)) in group_items.iter().enumerate() {
                cfg.set_item(*item, picked.contains(&idx));
            }
        }
    }

    // 5. Summary.
    println!();
    ui::section("将会备份");
    for g in &cfg.groups {
        let names: Vec<&str> = items
            .iter()
            .zip(&detections)
            .filter(|(i, d)| i.group() == *g && d.present && cfg.item_enabled(i.as_ref()))
            .map(|(i, _)| i.name())
            .collect();
        let detail = if names.is_empty() {
            "（暂未检测到内容）".to_string()
        } else {
            abbreviate(&names, 8)
        };
        ui::info(&format!("{}: {detail}", g.title()));
    }
    Ok(cfg)
}

/// Ask for a directory (normalized to an absolute / `~/` path).
fn ask_dir(env: &Env, default: &str, prompt: &str) -> Result<String> {
    loop {
        let input = ui::input(prompt, default)?;
        if input.trim().is_empty() {
            return Ok(DEFAULT_BACKUP_DIR.to_string());
        }
        match config::normalize_backup_dir(&input, &env.home, &env.home) {
            Ok(dir) => {
                if dir != input.trim() {
                    ui::info(&format!("备份目录: {dir}"));
                }
                return Ok(dir);
            }
            Err(e) => ui::warn(&format!("{e:#}")),
        }
    }
}

/// Ask for the private repository and its local clone, and clone it now so
/// access problems show up right away.
fn choose_repo(env: &Env, cfg: &mut Config) -> Result<()> {
    loop {
        let url = ui::input(
            "私有仓库地址（例如 git@github.com:you/mac-backup.git；仓库需事先在 GitHub 上建好并设为私有）",
            cfg.repo.as_deref().unwrap_or(""),
        )?;
        let url = url.trim().to_string();
        if url.is_empty() {
            ui::warn("请输入仓库地址");
            continue;
        }
        let dir = ask_dir(env, &cfg.backup_dir, "本地克隆目录")?;
        let vault = Vault::new(env, &crate::fsutil::expand_tilde(&dir, &env.home), &url);
        match vault.ensure_clone().and_then(|_| vault.check_private()) {
            Ok(()) => {
                cfg.repo = Some(url);
                cfg.backup_dir = dir;
                return Ok(());
            }
            Err(e) => {
                ui::error(&format!("{e:#}"));
                if !ui::confirm("重新输入?", true)? {
                    bail!("没有设置备份位置");
                }
            }
        }
    }
}
