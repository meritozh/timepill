<p align="center">
  <img src="assets/logo.png" alt="timepill" width="720" />
</p>

<p align="center">
  把你的 Mac 环境装进"时间胶囊"：备份应用清单、系统设置、工具链与终端配置，在新 Mac 上一键恢复。
</p>

备份同步到你自己的**私有 Git 仓库**（像 apple-ship 的 vault）：配置里的密钥与 SSH 密钥原样保存，换新 Mac 后直接可用；**历史、会话、聊天、浏览器等隐私数据不备份**。

```
timepill            # 首次运行：配置向导（按分组选择要备份的内容）
timepill backup     # 备份，并 commit + push 到私有仓库
timepill restore    # 一键恢复（交互选择）；加 --yes 全部恢复，加 --dry-run 只预演
timepill restore --repo git@github.com:you/mac-backup.git   # 新 Mac：克隆私有仓库后恢复
```

## 安装

```bash
cargo install --path .
```

每次备份时，timepill 会把自身二进制复制到备份目录的 `bin/timepill`，并写入一份说明
（`README.md`；如果目录里已有你自己的 `README.md`，则写成 `README-timepill.md`），
新 Mac 上无需先装 Rust 就能直接运行它来恢复。

## 首次使用

运行 `timepill`（或 `timepill init`）进入向导：

1. 选择备份保存位置：**私有 Git 仓库**（推荐，输入仓库地址与本地克隆目录，默认 `~/timepill-backups`，会立即克隆）、
   本地目录、iCloud 云盘或自定义路径；
2. timepill 检测本机环境，按**分组**列出检测到的内容，勾选需要备份的分组；
3. 可选：逐项微调每个分组包含的项目；
4. 配置保存在 `~/.config/timepill/config.toml`，之后 `timepill backup` 直接按配置备份。

非交互方式：`timepill init --all --repo git@github.com:you/mac-backup.git --yes`
或 `timepill init --groups shell,cli,terminals --yes`（不同步）。

## 私有仓库同步

像 apple-ship 的 vault 一样，备份目录是一个私有 Git 仓库的本地克隆：

- 先在 GitHub（或其他 Git 服务）上建一个**私有**仓库，`timepill init` 时填入地址；
- `timepill backup`：先 `git pull` 拿到其他 Mac 的快照，备份后 `git commit` + `git push`；
  快照目录名带有本机 id 后缀，多台 Mac 同时推送时自动 rebase；`bin/timepill`、README 等共享文件冲突时以本机版本为准，
  rebase 失败会立即中止（不会让仓库停在 rebase 中途），快照留在本地提交里，下次 `timepill sync` 再推送；
- 提交时会强制加入快照中的所有文件，不受全局或子目录 `.gitignore`（如 `*.pem`）影响；
- `timepill restore`：先拉取最新快照（`--dry-run` 时不拉取；仓库无法访问时会提示并使用本地已有的快照）；
  新 Mac 上用 `timepill restore --repo <地址>` 先克隆再恢复（需要能访问该仓库，例如先 `gh auth login` 并使用 HTTPS 地址）；
  `--from <目录>`（U 盘、单个快照目录）不会触发同步；
- `timepill sync`：手动同步（例如上次推送时离线）；
- 推送前会用 `gh` 检查仓库可见性，**公开仓库会拒绝推送**；无法确认时给出警告；
- 本地克隆目录权限为 0700（备份中有密钥）；手动 `git clone` 的目录会在下一次 timepill 操作时收紧为 0700；
- 沙盒模式（`--home`）不会克隆或推送远程仓库（本地路径的仓库除外，便于演练）。

## 分组

| 分组 (`--groups`) | 内容 | 恢复方式 |
|---|---|---|
| `homebrew` | taps 与主动安装的 formula（命令行工具） | 缺少 Homebrew 时询问后安装，再只安装缺失的 formula |
| `apps` | /Applications 中的应用：Homebrew Cask / App Store / 手动安装 | Cask 自动安装；App Store 应用用 `mas`（需登录）或给出链接清单；手动安装的应用尽量匹配到 Cask，否则列入待办 |
| `devtools` | rustup 工具链、cargo 全局工具、mise 运行时、npm/pnpm/bun 全局包、uv 工具等 | 按依赖顺序安装缺失的部分 |
| `shell` | zsh / bash / fish / nushell 配置、starship 等提示符 | 写回配置文件 |
| `cli` | git、tmux、neovim、vim、yazi、btop、lazygit、gh、AI 编程 CLI 等的配置，以及 **SSH 密钥与配置**（`~/.ssh`，不含 `authorized_keys`） | 写回配置文件；`~/.ssh` 恢复为 0700，私钥 0600 |
| `terminals` | Ghostty、iTerm2、WezTerm、Kitty、Alacritty、Warp、Terminal.app、Kaku 等 | 写回配置文件 / 合并偏好设置 |
| `editors` | Zed、VS Code（含 Insiders）、Cursor、Windsurf、VSCodium、Antigravity、Sublime 的设置、快捷键、代码片段与扩展列表 | 写回配置并安装缺失扩展 |
| `macos` | 程序坞、触发角、访达、键盘与快捷键、触控板、鼠标、外观、菜单栏、截屏、台前调度、语言与地区等 | 只合并备份的键（不会清空其他设置），并重启 Dock/Finder 等使其生效 |

列出的是 timepill 支持的工具，本机没有安装的会显示"未检测到"并跳过；`timepill status` 查看每个项目在本机的检测结果与启用状态。

## 命令

| 命令 | 说明 |
|---|---|
| `timepill init [--repo URL]` | 配置向导（重新选择分组 / 项目 / 备份位置 / 私有仓库） |
| `timepill backup [--groups a,b] [-o DIR] [-m 备注]` | 备份（设置了仓库时自动 commit + push；`-o` 写到其他目录时不同步） |
| `timepill restore [快照] [--repo URL] [--from DIR] [--groups ..] [--items ..] [--dry-run] [--yes]` | 恢复（默认最新的完整快照；`--from` 可以是备份目录或单个快照目录） |
| `timepill sync` | 与私有仓库同步 |
| `timepill list` / `timepill show [快照]` | 列出快照 / 查看详情（含脱敏、排除记录） |
| `timepill status` | 检测结果与启用状态 |
| `timepill undo [ID]` | 撤销最近一次恢复对文件和系统设置的修改 |
| `timepill prune --keep N` | 只保留本机最近 N 个完整快照 |

退出码：`0` 成功；`1` 出错；`3` 部分项目失败（详见输出末尾的汇总）。

## 隐私与密钥

timepill 采用**白名单**：只读取目录中明确列出的配置文件与偏好设置键。

**会备份**（备份目录必须是私有的）：

- 配置文件里的 API Key、令牌、密码等**原样保存**，新 Mac 上恢复后直接可用；
- `~/.ssh` 中的私钥、公钥、`config` 与 `known_hosts`（「SSH 密钥与配置」项，可在向导中取消）；
  `authorized_keys` 不备份——它决定谁能登录这台 Mac，应在每台机器上单独设置；`~/.ssh` 中指向其他位置的符号链接
  （如 `~/.aws/credentials`）按普通规则处理，不会被带进来。恢复后 `~/.ssh` 为 0700，私钥为 0600。

**永不备份**：

- **隐私数据**：所有 shell / 编辑器历史、会话、`fish_variables`、AI 工具的对话记录、
  `~/Library` 下的邮件 / 信息 / Safari / 容器数据、数据库（`*.sqlite` `*.db`）、日志、缓存等，任何项目都不能覆盖；
- **其他登录凭据文件**：`~/.gnupg`、`~/.aws`、`~/.kube`、`~/.docker`、`gh/hosts.yml`、`.netrc`、`.git-credentials`、
  钥匙串、各类 credentials / token / secret 文件、AI 工具的登录状态等（换新 Mac 后重新登录即可）；
- 二进制文件、超过 1 MB 的文件；指向隐私路径或目录之外的符号链接不会被跟随；
- **系统偏好设置**只保存白名单中的键，最近使用项、历史、窗口位置、账户、许可证等键会被过滤；
- 不记录电脑名称（常包含真实姓名）与硬件序列号，只记录机型、系统版本，以及首次配置时随机生成的
  本机 id（`machine_id`）和可自行修改的标签（`machine_label`，默认是机型），用于区分多台 Mac 的快照。

如果备份要放在不完全可信的位置，可以打开脱敏（此时 SSH 私钥也不再备份，只保留 config / known_hosts / 公钥）：
配置文件中的疑似密钥会被替换为 `<timepill:redacted>`
（覆盖 API Key / 令牌格式、`KEY=` 赋值、`--api-key` 参数、`.npmrc` 认证、URL 中的密码、Webhook 地址等，
基于规则与启发式，尽力而为）。恢复时若本机文件中已有对应的值会按上下文自动填回，否则列入"需要你手动完成"；
Shell 配置中无法填回的值写成占位符 `TIMEPILL_REDACTED_PLEASE_FILL_IN`，不会让 `.zshrc` 出现语法错误。

```toml
[privacy]
redact_secrets = true            # 默认 false：原样保存到私有仓库
exclude = [".config/work/**"]    # 额外的排除规则（相对 HOME 的 glob）
```

`timepill show` 可查看每个快照排除了哪些文件。

## 恢复

```bash
timepill restore --dry-run     # 先预演，看看会做什么
timepill restore               # 交互选择分组/项目，确认后执行
timepill restore --yes         # 一键全部恢复
timepill restore --from /Volumes/U盘/timepill-backups   # 从其他位置恢复
```

- 顺序：Homebrew → 应用 → 工具链与全局包 → Shell → 命令行工具 → 终端 → 编辑器 → 系统设置；
- 幂等：已安装 / 已一致的内容会跳过，可以反复运行；只安装缺失的软件，不升级、不卸载任何已有软件
  （Homebrew 使用 `brew tap` / `brew install` 逐项安装，不使用 `brew bundle`，因此 `brew.env` 中的清理设置不会生效）；
- 配置文件中的绝对路径（如 `/Users/旧用户名/...`）会自动改写为新机器的 HOME；
- 目标文件**或其上级目录**是符号链接（例如由 dotfiles 仓库或 GNU stow 管理）时不会覆盖；
- 已存在的文件不会因恢复而放宽权限；
- 某些项目失败时，结尾会给出只重试这些项目的命令（指向同一个快照）；
- 被覆盖的文件和偏好设置会先保存到 `~/.local/state/timepill/rollback/`，可用 `timepill undo` 撤销。
  撤销只还原 timepill 改动过的文件和偏好设置键；恢复之后你又修改过的文件 / 键会被跳过并保留当前内容；
- 多台 Mac 共用一个备份目录（如 iCloud 云盘）时，默认恢复最新的完整快照，并提示它来自哪台 Mac；
  交互模式下会询问要恢复哪台 Mac 的快照。`--groups` 生成的部分快照不会被当作默认快照；
- 新 Mac 上没有配置文件时，会依次在 `~/timepill-backups` 和 iCloud 云盘的 `timepill` 目录中查找快照；
- `--dry-run` 在全新的 Mac 上也会给出完整计划（例如先安装 Homebrew，再安装 Cask 与 App Store 应用）；
- 无法自动完成的步骤（App Store 登录、手动下载的应用等）会在最后汇总列出。

## 自定义备份项

在 `config.toml` 中添加 `[[custom]]`，格式与内置目录（`assets/catalog/*.toml`）相同：

```toml
[[custom]]
id = "cli.mytool"
group = "cli"
name = "My Tool"

[[custom.files]]
path = "~/.config/mytool"
include = ["*.toml", "themes/**"]   # 目录必须给出白名单

[[custom.defaults]]
domain = "com.example.MyApp"
keys = ["Theme", "FontSize"]
```

## 测试 / 沙盒

- `--dry-run`：只显示计划，不做任何修改；
- `--home DIR`（或环境变量 `TIMEPILL_HOME`）：把 DIR 当作 HOME，文件读写都在其中，并且**不会执行**任何安装命令或系统设置修改。

```bash
cargo test
timepill --home /tmp/fake-home restore --from ~/timepill-backups --yes   # 安全的恢复演练
```

## 限制

- 仅支持 macOS；
- 备份包含密钥与 SSH 私钥：仓库必须保持私有，本地克隆也请勿放在共享目录中；
- 仓库可见性检查依赖 `gh`（仅 GitHub）；其他 Git 服务需要自己确认仓库是私有的；
- App Store 应用的自动安装依赖 `mas` 与 App Store 登录状态；
- 需要 sudo 的设置（电源管理、主机名等）、登录项等不在备份范围内；
- 部分系统设置需要注销或重启后才能完全生效；
- 写入辅助功能等受保护的偏好设置可能需要为终端开启「完全磁盘访问权限」，被拒绝时会列入手动步骤；
- Zed 扩展无法通过命令行安装，恢复时会给出可直接粘贴到 settings.json 的 `auto_install_extensions` 配置。
