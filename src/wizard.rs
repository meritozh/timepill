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
            "The setup wizard requires an interactive terminal. You can also run: timepill init --all --yes  or  timepill init --groups shell,terminals --yes"
        );
    }
    let mut cfg = existing.cloned().unwrap_or_default();

    println!();
    println!(
        "{}",
        style("⏳ timepill — Pack your Mac setup into a time capsule")
            .bold()
            .cyan()
    );
    println!("   Back up your app inventory, system settings, toolchains, and terminal configs, then restore on a new Mac.");
    println!(
        "   {} Never backed up: shell/editor histories, sessions & chat logs, browser/mail data, documents, caches & databases,",
        style("Privacy").green().bold()
    );
    println!("   or login credentials (gh/AWS/Docker, etc.). Secrets in configs & SSH keys are stored verbatim — use a private repository.");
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
            Some(url) => format!("Keep current: private repo {url} (local {})", c.backup_dir),
            None => format!("Keep current location: {}", c.backup_dir),
        };
        choices.push((current, Choice::Keep));
    }
    choices.push((
        "Private Git repository (recommended: auto commit + push after backup)".to_string(),
        Choice::Repo,
    ));
    if existing.is_none() || cfg.backup_dir != DEFAULT_BACKUP_DIR {
        choices.push((
            format!("{DEFAULT_BACKUP_DIR} (local directory, no sync)"),
            Choice::Dir(DEFAULT_BACKUP_DIR.to_string()),
        ));
    }
    if env.expand(ICLOUD_DRIVE).is_dir() && cfg.backup_dir != ICLOUD_BACKUP_DIR {
        choices.push((
            "iCloud Drive/timepill (auto-synced, ready on a new Mac)".to_string(),
            Choice::Dir(ICLOUD_BACKUP_DIR.to_string()),
        ));
    }
    choices.push(("Custom path…".to_string(), Choice::Custom));
    let labels: Vec<String> = choices.iter().map(|c| c.0.clone()).collect();
    let idx = ui::select("Where should backups be stored?", &labels, 0)?;
    match choices[idx].1.clone() {
        Choice::Keep => {}
        Choice::Repo => choose_repo(env, &mut cfg)?,
        Choice::Dir(dir) => {
            cfg.backup_dir = dir;
            cfg.repo = None;
        }
        Choice::Custom => {
            cfg.backup_dir = ask_dir(
                env,
                &cfg.backup_dir,
                "Backup directory (~/ allowed; relative paths resolve from HOME)",
            )?;
            cfg.repo = None;
        }
    }

    // 2. Detect.
    println!("{}", style("Scanning this Mac…").dim());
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
                style(format!("not detected · {}", g.description()))
                    .dim()
                    .to_string()
            } else {
                format!("{} detected: {}", found.len(), abbreviate(&found, 5))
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
            "Select groups to back up (↑↓ move, Space toggle, Enter confirm)",
            &labels,
            &checked,
        )?
        .unwrap_or_default();
        if !picked.is_empty() {
            break picked;
        }
        ui::warn("Select at least one group");
    };
    cfg.groups = picked.into_iter().map(|i| Group::ALL[i]).collect();

    // 4. Optional per-item fine tuning.
    if ui::confirm("Fine-tune individual items within each group?", false)? {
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
                        style("not detected").dim().to_string()
                    };
                    let desc = if i.description().is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", i.description())
                    };
                    format!("{}{desc} — {detail}", i.name())
                })
                .collect();
            let checked: Vec<bool> = group_items
                .iter()
                .map(|(i, _)| cfg.item_enabled(*i))
                .collect();
            let picked = ui::multi_select(
                &format!("{}: select items to back up", g.title()),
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
    ui::section("Will back up");
    for g in &cfg.groups {
        let names: Vec<&str> = items
            .iter()
            .zip(&detections)
            .filter(|(i, d)| i.group() == *g && d.present && cfg.item_enabled(i.as_ref()))
            .map(|(i, _)| i.name())
            .collect();
        let detail = if names.is_empty() {
            "(nothing detected yet)".to_string()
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
                    ui::info(&format!("Backup directory: {dir}"));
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
            "Private repo URL (e.g. git@github.com:you/mac-backup.git; create it as private on GitHub first)",
            cfg.repo.as_deref().unwrap_or(""),
        )?;
        let url = url.trim().to_string();
        if url.is_empty() {
            ui::warn("Please enter a repository URL");
            continue;
        }
        let dir = ask_dir(env, &cfg.backup_dir, "Local clone directory")?;
        let vault = Vault::new(env, &crate::fsutil::expand_tilde(&dir, &env.home), &url);
        match vault.ensure_clone().and_then(|_| vault.check_private()) {
            Ok(()) => {
                cfg.repo = Some(url);
                cfg.backup_dir = dir;
                return Ok(());
            }
            Err(e) => {
                ui::error(&format!("{e:#}"));
                if !ui::confirm("Try again?", true)? {
                    bail!("No backup location configured");
                }
            }
        }
    }
}
