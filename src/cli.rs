//! Command line interface.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::modules::Group;

#[derive(Parser, Debug)]
#[command(
    name = "timepill",
    version,
    about = "⏳ 备份并一键恢复你的 Mac 环境：应用清单、系统设置、工具链与终端配置（不含隐私数据）",
    long_about = None,
    after_help = "首次运行 `timepill` 会进入配置向导，按分组选择需要备份的内容。\n常用: timepill backup | timepill restore | timepill restore --dry-run | timepill list\n退出码: 0 成功；1 出错中止；2 参数错误；3 已完成但有项目失败"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// 把 DIR 当作 HOME（沙盒/测试用）：文件读写都在 DIR 下，且不会执行任何安装命令或修改系统设置
    #[arg(long, global = true, env = "TIMEPILL_HOME", value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// 配置文件路径（默认 ~/.config/timepill/config.toml）
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// 显示更多细节
    #[arg(short, long, global = true)]
    pub verbose: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 配置向导：选择备份位置，并按分组选择需要备份的内容
    Init(InitArgs),
    /// 立即备份（尚未配置时会先进入向导）
    Backup(BackupArgs),
    /// 从快照一键恢复
    Restore(RestoreArgs),
    /// 列出所有快照
    List(ListArgs),
    /// 查看快照详情（包含隐私过滤记录）
    Show(ShowArgs),
    /// 查看各分组与项目在本机的检测结果与启用状态
    Status,
    /// 撤销最近一次恢复（还原被覆盖的文件与系统设置）
    Undo(UndoArgs),
    /// 删除本机的旧快照，只保留最近 N 个完整快照
    Prune(PruneArgs),
    /// 与私有 Git 仓库同步（拉取其他 Mac 的快照，推送未推送的快照）
    Sync,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// 非交互：选择所有分组
    #[arg(long, conflicts_with = "groups")]
    pub all: bool,
    /// 非交互：选择这些分组（逗号分隔）
    #[arg(long, value_delimiter = ',', value_enum)]
    pub groups: Option<Vec<Group>>,
    /// 备份保存位置（设置 --repo 时是仓库的本地克隆目录）
    #[arg(long, value_name = "DIR")]
    pub backup_dir: Option<String>,
    /// 私有 Git 仓库地址（备份后自动 commit + push，恢复前自动 pull）
    #[arg(long, value_name = "URL")]
    pub repo: Option<String>,
    /// 不询问，直接保存（配合 --all / --groups）
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct BackupArgs {
    /// 只备份这些分组（逗号分隔）
    #[arg(long, value_delimiter = ',', value_enum)]
    pub groups: Option<Vec<Group>>,
    /// 保存到指定目录（覆盖配置中的 backup_dir）
    #[arg(short, long, value_name = "DIR")]
    pub output: Option<PathBuf>,
    /// 为这次快照添加备注
    #[arg(short, long)]
    pub message: Option<String>,
}

#[derive(Args, Debug)]
pub struct RestoreArgs {
    /// 快照名称或路径（默认最新的完整快照）
    pub snapshot: Option<String>,
    /// 备份目录或某个快照目录（例如从 U 盘或 iCloud 恢复时）
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
    /// 从私有 Git 仓库恢复：先克隆（或拉取）到本地备份目录（--from 可指定克隆位置）
    #[arg(long, value_name = "URL")]
    pub repo: Option<String>,
    /// 只恢复这些分组（逗号分隔）
    #[arg(long, value_delimiter = ',', value_enum)]
    pub groups: Option<Vec<Group>>,
    /// 只恢复这些项目 id（逗号分隔，见 `timepill show`）
    #[arg(long, value_delimiter = ',')]
    pub items: Option<Vec<String>>,
    /// 预演：只显示将要做什么，不做任何修改
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// 不询问，全部确认（一键恢复）
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    /// 备份目录或某个快照目录（默认使用配置中的位置）
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ShowArgs {
    /// 快照名称或路径（默认最新的完整快照）
    pub snapshot: Option<String>,
    /// 备份目录或某个快照目录
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct UndoArgs {
    /// 回滚记录 id（默认最近一次）
    pub id: Option<String>,
    /// 只显示将要还原的内容
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct PruneArgs {
    /// 保留本机最近 N 个完整快照（其他 Mac 的快照不受影响）
    #[arg(long, default_value_t = 5)]
    pub keep: usize,
    #[arg(long, value_name = "DIR")]
    pub from: Option<PathBuf>,
    #[arg(short, long)]
    pub yes: bool,
}
