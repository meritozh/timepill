//! Command line interface.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::modules::Group;

#[derive(Parser, Debug)]
#[command(
    name = "timepill",
    version,
    about = "⏳ Back up and restore your Mac setup in one command: apps, system settings, toolchains, and terminal configs (without private data)",
    long_about = None,
    after_help = "Running `timepill` for the first time launches the setup wizard to choose what to back up by group.\nCommon commands: timepill backup | timepill restore | timepill restore --dry-run | timepill list\nExit codes: 0 success; 1 error; 2 invalid arguments; 3 completed with some failed items"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Treat DIR as HOME (sandbox/testing): all file reads/writes stay under DIR, and no install commands or system setting changes are executed
    #[arg(long, global = true, env = "TIMEPILL_HOME", value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Path to config file (default: ~/.config/timepill/config.toml)
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Show more details
    #[arg(short, long, global = true)]
    pub verbose: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Setup wizard: choose backup location and select groups to back up
    Init(InitArgs),
    /// Create a backup now (runs the setup wizard first if not configured)
    Backup(BackupArgs),
    /// Restore your Mac setup from a snapshot
    Restore(RestoreArgs),
    /// List all snapshots
    List(ListArgs),
    /// Show snapshot details (including privacy filter records)
    Show(ShowArgs),
    /// Show detection results and enabled status for each group and item on this Mac
    Status,
    /// Undo the most recent restore (reverts overwritten files and system settings)
    Undo(UndoArgs),
    /// Remove old snapshots from this Mac, keeping only the latest N full snapshots
    Prune(PruneArgs),
    /// Sync with the private Git repository (pull other Macs' snapshots, push unpushed snapshots)
    Sync,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Non-interactive: select all groups
    #[arg(long, conflicts_with = "groups")]
    pub all: bool,
    /// Non-interactive: select these groups (comma-separated)
    #[arg(long, value_delimiter = ',', value_enum)]
    pub groups: Option<Vec<Group>>,
    /// Backup directory (local clone path when --repo is set)
    #[arg(long, value_name = "DIR")]
    pub backup_dir: Option<String>,
    /// Private Git repository URL (auto commit + push on backup, auto pull on restore)
    #[arg(long, value_name = "URL")]
    pub repo: Option<String>,
    /// Save without prompting (use with --all / --groups)
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct BackupArgs {
    /// Back up only these groups (comma-separated)
    #[arg(long, value_delimiter = ',', value_enum)]
    pub groups: Option<Vec<Group>>,
    /// Save to a specific directory (overrides backup_dir in config)
    #[arg(short, long, value_name = "DIR")]
    pub output: Option<PathBuf>,
    /// Add a note/message to this snapshot
    #[arg(short, long)]
    pub message: Option<String>,
}

#[derive(Args, Debug)]
pub struct RestoreArgs {
    /// Snapshot name or path (defaults to the latest full snapshot)
    pub snapshot: Option<String>,
    /// Backup directory or a specific snapshot directory (e.g. from a USB drive or iCloud)
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
    /// Restore from a private Git repository: clone (or pull) into the local backup directory (--from sets the clone path)
    #[arg(long, value_name = "URL")]
    pub repo: Option<String>,
    /// Restore only these groups (comma-separated)
    #[arg(long, value_delimiter = ',', value_enum)]
    pub groups: Option<Vec<Group>>,
    /// Restore only these item IDs (comma-separated; see `timepill show`)
    #[arg(long, value_delimiter = ',')]
    pub items: Option<Vec<String>>,
    /// Dry run: show what would be done without making any changes
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Skip all prompts and confirm everything
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    /// Backup directory or a specific snapshot directory (defaults to configured location)
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ShowArgs {
    /// Snapshot name or path (defaults to the latest full snapshot)
    pub snapshot: Option<String>,
    /// Backup directory or a specific snapshot directory
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct UndoArgs {
    /// Rollback journal ID (defaults to the most recent restore)
    pub id: Option<String>,
    /// Only show what would be reverted
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Confirm without prompting
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct PruneArgs {
    /// Keep the latest N full snapshots for this Mac (other Macs' snapshots are untouched)
    #[arg(long, default_value_t = 5)]
    pub keep: usize,
    /// Backup directory (defaults to configured location)
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
    /// Confirm without prompting
    #[arg(short, long)]
    pub yes: bool,
}
