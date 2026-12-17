//! Backup items and the registry.
//!
//! An [`Item`] is the unit a user can enable/disable. Items belong to a
//! [`Group`], which is what the first-run wizard asks about.
//!
//! * Command based items (Homebrew, apps, toolchains) live in this directory.
//! * File / preference based items (shell, terminals, CLI tools, editors,
//!   macOS settings) are pure data in `assets/catalog/*.toml`, implemented by
//!   [`crate::catalog::ConfigItem`].

pub mod apps;
pub mod devtools;
pub mod editors;
pub mod homebrew;
pub mod ssh;

use std::collections::HashSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::catalog;
use crate::config::Config;
use crate::context::{BackupCx, Env, RestoreCx};

/// Top-level groups. **Declaration order is the restore order**: package
/// managers first, then apps and toolchains, then configuration files, and
/// macOS preferences last (they trigger Dock/Finder restarts).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum Group {
    /// Homebrew taps & formulae
    Homebrew,
    /// GUI applications (casks, App Store, manually installed)
    Apps,
    /// Language toolchains & global packages
    Devtools,
    /// Shell configuration
    Shell,
    /// Command line / TUI tool configuration
    Cli,
    /// Terminal emulators
    Terminals,
    /// Editors & IDEs
    Editors,
    /// macOS system settings
    Macos,
}

impl Group {
    pub const ALL: [Group; 8] = [
        Group::Homebrew,
        Group::Apps,
        Group::Devtools,
        Group::Shell,
        Group::Cli,
        Group::Terminals,
        Group::Editors,
        Group::Macos,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Group::Homebrew => "homebrew",
            Group::Apps => "apps",
            Group::Devtools => "devtools",
            Group::Shell => "shell",
            Group::Cli => "cli",
            Group::Terminals => "terminals",
            Group::Editors => "editors",
            Group::Macos => "macos",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Group::Homebrew => "Homebrew 软件包",
            Group::Apps => "应用程序列表",
            Group::Devtools => "开发工具链与全局包",
            Group::Shell => "Shell 配置",
            Group::Cli => "命令行 / TUI 工具配置",
            Group::Terminals => "终端模拟器配置",
            Group::Editors => "编辑器配置",
            Group::Macos => "macOS 系统设置",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Group::Homebrew => "taps 与命令行工具（formula），恢复时用 brew bundle 安装",
            Group::Apps => "/Applications 中的应用：Homebrew Cask、App Store 与手动安装的应用清单",
            Group::Devtools => "rustup、cargo、mise、npm/pnpm/bun、uv 等工具链和全局安装的包",
            Group::Shell => "zsh / bash / fish 配置、提示符（starship 等）",
            Group::Cli => "git、tmux、neovim、yazi、btop 等命令行与 TUI 工具的配置",
            Group::Terminals => "Ghostty、iTerm2、WezTerm、Kitty、Alacritty、Terminal.app 等",
            Group::Editors => "Zed、VS Code、Cursor 等编辑器的设置、快捷键与扩展列表",
            Group::Macos => "程序坞、访达、键盘、触控板、截屏等系统偏好设置",
        }
    }
}

impl std::fmt::Display for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}

/// Result of probing the current machine for an item.
#[derive(Debug, Clone, Default)]
pub struct Detection {
    pub present: bool,
    pub summary: String,
}

impl Detection {
    pub fn found(summary: impl Into<String>) -> Self {
        Detection { present: true, summary: summary.into() }
    }

    pub fn missing() -> Self {
        Detection { present: false, summary: "未检测到".to_string() }
    }

    pub fn missing_because(reason: impl Into<String>) -> Self {
        Detection { present: false, summary: reason.into() }
    }
}

/// A backup unit.
///
/// Contract for implementors:
/// * `detect` must be fast-ish (< 1 s) and side-effect free.
/// * `backup` must only *read* the system. Write output exclusively through
///   the [`BackupCx`] helpers so the privacy filter is applied.
/// * `restore` must perform every change through [`RestoreCx`] helpers
///   (`exec`, `restore_files`, `restore_defaults`, …) so that dry-run, sandbox
///   mode and the rollback journal work. Never call `std::process::Command`
///   or write into `$HOME` directly.
pub trait Item: Send + Sync {
    /// Stable id, `<group>.<name>`, e.g. `homebrew.bundle`.
    fn id(&self) -> &str;
    fn group(&self) -> Group;
    /// Display name, e.g. "Ghostty".
    fn name(&self) -> &str;
    /// One-line description shown in the wizard.
    fn description(&self) -> &str {
        ""
    }
    /// Whether the item is selected by default when its group is selected.
    fn default_enabled(&self) -> bool {
        true
    }
    fn detect(&self, env: &Env) -> Detection;
    fn backup(&self, cx: &mut BackupCx) -> Result<()>;
    fn restore(&self, cx: &mut RestoreCx) -> Result<()>;
}

/// All known items, in restore order (group order, then declaration order).
pub fn registry(config: Option<&Config>) -> Result<Vec<Box<dyn Item>>> {
    let mut items: Vec<Box<dyn Item>> = Vec::new();
    items.extend(homebrew::items());
    items.extend(apps::items());
    items.extend(devtools::items());
    items.extend(editors::items());
    items.extend(ssh::items());
    for spec in catalog::builtin_specs()? {
        items.push(Box::new(catalog::ConfigItem::new(spec)));
    }
    if let Some(cfg) = config {
        for spec in &cfg.custom {
            catalog::validate(spec)?;
            items.push(Box::new(catalog::ConfigItem::new(spec.clone())));
        }
    }
    let mut seen = HashSet::new();
    for item in &items {
        if !seen.insert(item.id().to_string()) {
            bail!("重复的项目 id: {}", item.id());
        }
    }
    items.sort_by_key(|i| i.group());
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_are_unique_and_prefixed() {
        let items = registry(None).unwrap();
        for item in &items {
            let prefix = format!("{}.", item.group().key());
            assert!(item.id().starts_with(&prefix), "{} should start with {prefix}", item.id());
            assert!(!item.name().is_empty());
        }
    }

    #[test]
    fn group_keys_are_unique() {
        let keys: std::collections::HashSet<_> = Group::ALL.iter().map(|g| g.key()).collect();
        assert_eq!(keys.len(), Group::ALL.len());
    }
}
