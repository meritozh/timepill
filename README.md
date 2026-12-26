<p align="center">
  <img src="assets/logo.png" alt="timepill" width="720" />
</p>

<p align="center">
  Pack your Mac setup into a time capsule: back up your apps, system settings, toolchains, and terminal configs, then restore them on a new Mac in one command.
</p>

Backups sync to your own **private Git repository** (like apple-ship's vault): secrets inside config files and SSH keys are preserved verbatim so everything works immediately on a new Mac, while **histories, sessions, chats, browser data, and other private data are never backed up**.

```
timepill            # First run: setup wizard (select groups to back up)
timepill backup     # Create a snapshot, then commit + push to your private repo
timepill restore    # Interactive restore; pass --yes to restore all, --dry-run to preview
timepill restore --repo git@github.com:you/mac-backup.git   # New Mac: clone private repo and restore
```

## Installation

```bash
cargo install --path .
```

On every backup, timepill copies its own binary to `bin/timepill` inside the backup directory and writes a short guide (`README.md`, or `README-timepill.md` if you already have your own `README.md`), so you can restore on a brand-new Mac without installing Rust first.

## Getting Started

Run `timepill` (or `timepill init`) to launch the setup wizard:

1. Choose a backup destination: **private Git repository** (recommended — enter the repo URL and local clone path, default `~/timepill-backups`, cloned right away), a local directory, iCloud Drive, or a custom path;
2. timepill scans your Mac and lists detected items by **group** so you can toggle what to back up;
3. Optional: fine-tune individual items within each group;
4. Configuration is saved to `~/.config/timepill/config.toml`; future `timepill backup` runs use it automatically.

Non-interactive setup: `timepill init --all --repo git@github.com:you/mac-backup.git --yes`
or `timepill init --groups shell,cli,terminals --yes` (local only).

## Private Repository Sync

Like apple-ship's vault, the backup directory is a local clone of a private Git repository:

- Create a **private** repository on GitHub (or another Git host) and enter its URL during `timepill init`;
- `timepill backup`: runs `git pull` first to fetch snapshots from other Macs, then commits and pushes the new snapshot. Each snapshot directory includes a machine ID suffix, and concurrent pushes from multiple Macs rebase automatically (resolving shared files like `bin/timepill` and `README.md` in favor of the local copy). If a rebase fails, it is immediately aborted so the repo is never left mid-rebase; the snapshot stays committed locally for the next `timepill sync`;
- All snapshot files are force-staged so global or nested `.gitignore` rules (e.g. `*.pem`) never silently drop backed-up files;
- `timepill restore`: pulls the latest snapshots first (skipped on `--dry-run`; if the remote is unreachable, warns and uses existing local snapshots). On a new Mac, run `timepill restore --repo <url>` to clone and restore (requires repo access, e.g. `gh auth login` with an HTTPS URL). Passing `--from <dir>` alone (such as a USB drive or a single snapshot directory) does not trigger Git sync;
- `timepill sync`: manually sync with the remote repository (e.g. after being offline);
- Before pushing, timepill checks repository visibility via `gh` and **refuses to push to public repositories** (warns if visibility cannot be verified);
- The local clone directory uses mode `0700` (since backups contain secrets); a manually cloned repo is tightened to `0700` on the next timepill operation;
- Sandbox mode (`--home`) never clones from or pushes to remote repositories (local-path repositories are still allowed for rehearsals).

## Groups

| Group (`--groups`) | Contents | How it restores |
|---|---|---|
| `homebrew` | Taps and explicitly installed formulae (CLI tools) | Prompts to install Homebrew if missing, then installs only missing formulae |
| `apps` | Apps in `/Applications`: Homebrew Casks, App Store, and manually installed apps | Installs missing Casks automatically; installs App Store apps via `mas` (requires sign-in) or lists App Store links; matches manual apps to Casks where possible and lists the rest |
| `devtools` | rustup toolchains, cargo global tools, mise runtimes, npm/pnpm/bun global packages, uv tools | Installs missing components in dependency order |
| `shell` | zsh / bash / fish / nushell configs, prompts (Starship, etc.) | Writes config files back |
| `cli` | Configs for git, tmux, neovim, vim, yazi, btop, lazygit, gh, AI coding CLIs, plus **SSH keys & config** (`~/.ssh`, excluding `authorized_keys`) | Writes config files back; restores `~/.ssh` as `0700` and private keys as `0600` |
| `terminals` | Ghostty, iTerm2, WezTerm, Kitty, Alacritty, Warp, Terminal.app, Kaku, etc. | Writes config files / merges preferences |
| `editors` | Settings, keybindings, snippets, and extension lists for Zed, VS Code (incl. Insiders), Cursor, Windsurf, VSCodium, Antigravity, Sublime Text | Writes configs and installs missing extensions |
| `macos` | Dock, Hot Corners, Finder, keyboard & shortcuts, trackpad, mouse, appearance, menu bar, screenshots, Stage Manager, language & region, etc. | Merges only backed-up keys (never wipes other settings) and restarts Dock/Finder as needed |

Items not installed on your Mac show as "not detected" and are skipped. Run `timepill status` to see detection results and enabled status for every item.

## Commands

| Command | Description |
|---|---|
| `timepill init [--repo URL]` | Setup wizard (groups, items, backup location, private repo) |
| `timepill backup [--groups a,b] [-o DIR] [-m MSG]` | Create a backup (auto commit + push when `repo` is set; `-o` skips sync) |
| `timepill restore [SNAPSHOT] [--repo URL] [--from DIR] [--groups ..] [--items ..] [--dry-run] [--yes]` | Restore from a snapshot (defaults to latest full snapshot; `--from` accepts a backup root or snapshot dir) |
| `timepill sync` | Sync with the private Git repository |
| `timepill list` / `timepill show [SNAPSHOT]` | List snapshots / inspect snapshot details (including redactions and exclusions) |
| `timepill status` | Show detection results and enabled items |
| `timepill undo [ID]` | Revert files and system settings changed by the most recent restore |
| `timepill prune --keep N` | Keep only the latest N full snapshots for this Mac |

Exit codes: `0` success; `1` error; `2` invalid arguments; `3` partial failure (some items failed; see summary at the end).

## Privacy & Secrets

timepill uses an **allowlist**: only explicitly listed config files and preference keys are ever read.

**Backed up** (keep your backup directory private):

- API keys, tokens, and passwords inside config files are **stored verbatim** so restored tools work immediately on a new Mac;
- Private keys, public keys, `config`, and `known_hosts` under `~/.ssh` (the "SSH Keys & Config" item, which can be deselected in the wizard). `authorized_keys` is never backed up — it controls inbound access to a specific Mac and should be configured per machine. Symlinks inside `~/.ssh` pointing elsewhere (e.g. `~/.aws/credentials`) are checked under normal privacy rules and excluded. On restore, `~/.ssh` is set to `0700` and private keys to `0600`.

**Never backed up**:

- **Private data**: shell and editor histories, sessions, `fish_variables`, AI chat transcripts, Mail / Messages / Safari / Containers under `~/Library`, databases (`*.sqlite`, `*.db`), logs, caches, etc. No item can override these rules;
- **Other login credentials**: `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `gh/hosts.yml`, `.netrc`, `.git-credentials`, Keychains, credential/token/secret files, AI CLI login states (just sign in again on the new Mac);
- Binary files and files larger than 1 MB; symlinks pointing to private paths or outside the target directory are not followed;
- **System preferences** only export allowlisted keys; recent items, histories, window frames, accounts, and licenses are filtered out;
- Computer names (which often contain your real name) and hardware serial numbers are never recorded — only hardware model, macOS version, a random per-install `machine_id`, and an editable `machine_label` (defaulting to the hardware model) to distinguish multiple Macs.

If you store backups in a less-trusted location, you can enable secret redaction (which also skips SSH private keys, keeping only `config`, `known_hosts`, and public keys). Suspected secrets are replaced with `<timepill:redacted>` (covering API keys/tokens, `KEY=` assignments, `--api-key` flags, `.npmrc` auth, URL passwords, webhook URLs, etc., on a best-effort heuristic basis). On restore, matching live secrets already present on disk are merged back automatically by context; unresolved values are listed under manual steps (and written as `TIMEPILL_REDACTED_PLEASE_FILL_IN` in shell startup files so `.zshrc` stays syntactically valid).

```toml
[privacy]
redact_secrets = true            # default: false (store verbatim in private repo)
exclude = [".config/work/**"]    # extra deny globs relative to HOME
```

Run `timepill show` to inspect excluded files and redactions for any snapshot.

## Restoring

```bash
timepill restore --dry-run     # Preview what would happen
timepill restore               # Interactively pick groups/items and confirm
timepill restore --yes         # Restore everything without prompting
timepill restore --from /Volumes/USB/timepill-backups   # Restore from another location
```

- Order: Homebrew → Applications → Dev Toolchains → Shell → CLI Tools → Terminals → Editors → macOS Settings;
- Idempotent: already-installed packages and up-to-date files are skipped, so you can re-run safely. Only missing packages are installed — existing software is never upgraded or uninstalled (Homebrew installs explicitly with `brew tap` / `brew install` rather than `brew bundle`, so cleanup flags in `brew.env` are never triggered);
- Absolute home paths in config files (e.g. `/Users/oldname/...`) are automatically rewritten to the new Mac's `HOME`;
- Target files **or parent directories** that are symlinks (e.g. managed by a dotfiles repo or GNU Stow) are never overwritten;
- Overwriting an existing file never widens its permissions;
- If any items fail, the summary prints an exact retry command scoped to just those items and that snapshot;
- Overwritten files and preference keys are journaled in `~/.local/state/timepill/rollback/` so you can run `timepill undo`. Undo only reverts files and preference keys that timepill modified and leaves any edits you made after restoring intact;
- When multiple Macs share a backup directory (such as iCloud Drive), restore defaults to the latest full snapshot and notes which Mac it came from; in interactive mode it prompts you to pick the Mac. Partial snapshots created with `--groups` are never chosen as the default when a full snapshot exists;
- On a new Mac with no config file yet, timepill checks `~/timepill-backups` and then `iCloud Drive/timepill`;
- `--dry-run` produces a complete plan even on a fresh Mac (e.g. planning Homebrew first, then Casks and App Store apps);
- Steps that cannot be automated (App Store sign-in, manually downloaded apps, etc.) are summarized at the end.

## Custom Items

Add `[[custom]]` entries to `config.toml` using the same schema as the built-in catalog (`assets/catalog/*.toml`):

```toml
[[custom]]
id = "cli.mytool"
group = "cli"
name = "My Tool"

[[custom.files]]
path = "~/.config/mytool"
include = ["*.toml", "themes/**"]   # directories require an include allowlist

[[custom.defaults]]
domain = "com.example.MyApp"
keys = ["Theme", "FontSize"]
```

## Testing / Sandbox

- `--dry-run`: show the plan without modifying anything;
- `--home DIR` (or `TIMEPILL_HOME`): treat `DIR` as `HOME` — all file reads/writes stay under `DIR`, and no install commands or system preference changes are executed.

```bash
cargo test
timepill --home /tmp/fake-home restore --from ~/timepill-backups --yes   # safe restore rehearsal
```

## Limitations

- macOS only;
- Backups include config secrets and SSH private keys: keep your repository private and do not place the local clone in a shared folder;
- Repository visibility checks require `gh` (GitHub only); for other Git hosts, verify repository privacy yourself;
- Automatic App Store installs require `mas` and an active App Store sign-in;
- Settings requiring `sudo` (power management, hostname, etc.) and Login Items are out of scope;
- Some macOS settings require logging out or restarting to fully take effect;
- Writing protected preference domains (such as Accessibility) may require granting Full Disk Access to your terminal; denied domains are listed as manual steps;
- Zed has no CLI for installing extensions, so restore prints an `auto_install_extensions` snippet you can paste into `settings.json`.
