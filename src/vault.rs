//! Private Git repository sync, like apple-ship's vault: the backup directory
//! is a clone of a private repository. `backup` commits and pushes each new
//! snapshot, `restore` pulls first (or clones on a new Mac).
//!
//! Backups keep secrets and SSH keys, so pushing to a repository that GitHub
//! reports as public is refused, and the clone is kept at mode 0700.
//!
//! Every snapshot is its own directory (named with a machine id suffix), so
//! concurrent pushes from several Macs only ever touch shared root files
//! (`bin/timepill`, README): rebases resolve those in favour of the local
//! version, and a rebase that still fails is aborted at once so the clone is
//! never left in the middle of one.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::commands::PartialFailure;
use crate::context::Env;
use crate::runner::Cmd;
use crate::ui;

/// Kept out of commits (written to `.git/info/exclude`, which timepill owns,
/// so a repository `.gitignore` from a template doesn't matter).
const EXCLUDE: &str = "# timepill\n.partial-*/\n*.timepill-tmp-*\n.DS_Store\n";

/// Root files timepill writes next to the snapshots.
const ROOT_FILES: &[&str] = &["bin", "README.md", "README-timepill.md"];

pub struct Vault<'a> {
    env: &'a Env,
    dir: PathBuf,
    url: String,
}

impl<'a> Vault<'a> {
    pub fn new(env: &'a Env, dir: &Path, url: &str) -> Self {
        Vault { env, dir: dir.to_path_buf(), url: url.trim().to_string() }
    }

    /// `git -C <dir>`, with a fallback identity when none is configured
    /// (commits and rebases need one; a fresh Mac may not have it).
    fn git(&self) -> Cmd {
        Cmd::new("git").arg("-C").arg(self.dir.to_string_lossy().to_string())
    }

    fn git_ident(&self) -> Cmd {
        let configured = self
            .query(self.git().args(["config", "user.email"]))
            .is_some_and(|e| !e.is_empty());
        if configured {
            self.git()
        } else {
            self.git().args(["-c", "user.name=timepill", "-c", "user.email=timepill@localhost"])
        }
    }

    /// `/usr/bin/git` always exists on macOS (a shim that needs the Command
    /// Line Tools), so check that git actually runs.
    fn require_git(&self) -> Result<()> {
        let works = self
            .env
            .query(Cmd::new("git").arg("--version"))
            .map(|o| o.success())
            .unwrap_or(false);
        if !works {
            bail!(
                "git is required to sync with a private repository: install Command Line Tools with `xcode-select --install` and retry"
            );
        }
        Ok(())
    }

    /// Network operations (clone / pull / push) to a remote repository are
    /// skipped in sandbox mode (`--home`); local-path repositories (tests,
    /// rehearsals) are allowed.
    fn network_allowed(&self) -> bool {
        !self.env.sandbox || is_local_url(&self.url)
    }

    /// Run a git command attached to the terminal (credential prompts work).
    fn run(&self, cmd: Cmd) -> Result<bool> {
        ui::command(&cmd.display());
        Ok(self.env.runner.interactive(&cmd.timeout(None))? == 0)
    }

    /// Run a git command quietly; `Some(stdout)` on success.
    fn query(&self, cmd: Cmd) -> Option<String> {
        self.env.query_stdout(cmd).map(|s| s.trim().to_string())
    }

    /// Make sure the backup directory is a clone of the repository: clone it
    /// when the directory is missing or empty, verify it otherwise.
    pub fn ensure_clone(&self) -> Result<()> {
        self.require_git()?;
        if self.dir.join(".git").exists() {
            self.verify()?;
            crate::fsutil::ensure_private_dir(&self.dir)?;
            self.write_exclude()?;
            return Ok(());
        }
        if self.dir.exists() && !is_empty_dir(&self.dir)? {
            bail!(
                "{} already exists and is not a Git repository. Choose an empty directory for the local clone or move its files aside",
                self.env.display(&self.dir)
            );
        }
        if !self.network_allowed() {
            bail!("Sandbox mode (--home) does not clone remote repository {}", self.url);
        }
        if let Some(parent) = self.dir.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(self.dir.join(".DS_Store"));
        let clone = Cmd::new("git").args([
            "clone",
            self.url.as_str(),
            self.dir.to_string_lossy().as_ref(),
        ]);
        if !self.run(clone)? {
            bail!(
                "Failed to clone {}. Check that the URL is correct, the repository is private, and this Mac has access (HTTPS: `gh auth login`; SSH: configure your keys)",
                self.url
            );
        }
        // The clone holds secrets and SSH keys; git checks files out with
        // the umask (0644), so lock the whole directory.
        crate::fsutil::ensure_private_dir(&self.dir)?;
        self.write_exclude()?;
        ui::ok(&format!(
            "Cloned private repository to {}",
            self.env.display(&self.dir)
        ));
        Ok(())
    }

    /// The directory must be the top of its own work tree (not a folder
    /// inside another repository) and `origin` must be the configured URL.
    fn verify(&self) -> Result<()> {
        let top = self.query(self.git().args(["rev-parse", "--show-toplevel"]));
        let same_dir = top.as_deref().is_some_and(|t| {
            fs::canonicalize(t).ok() == fs::canonicalize(&self.dir).ok()
        });
        if !same_dir {
            bail!(
                "{} is not a standalone Git repository (it is inside {}); choose a different backup directory",
                self.env.display(&self.dir),
                top.unwrap_or_default()
            );
        }
        match self.query(self.git().args(["remote", "get-url", "origin"])) {
            Some(o) if same_remote(&o, &self.url) => Ok(()),
            Some(o) => bail!(
                "{} is already a clone of a different repository ({o}); choose another backup directory or update `repo`",
                self.env.display(&self.dir)
            ),
            None => {
                // A local repository without origin: connect it.
                let add = self.git().args(["remote", "add", "origin", self.url.as_str()]);
                if self.env.query(add)?.success() {
                    Ok(())
                } else {
                    bail!("Failed to set origin remote for {}", self.env.display(&self.dir))
                }
            }
        }
    }

    fn write_exclude(&self) -> Result<()> {
        let path = self.dir.join(".git/info/exclude");
        let current = fs::read_to_string(&path).unwrap_or_default();
        if !current.contains("# timepill") {
            let mut text = current;
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(EXCLUDE);
            crate::fsutil::write_file(&path, text.as_bytes(), Some(0o644))?;
        }
        Ok(())
    }

    /// The clone must be on a branch and not in the middle of a rebase or
    /// merge (left behind by an older timepill or by hand).
    fn require_clean_state(&self) -> Result<()> {
        let git_dir = self.dir.join(".git");
        let busy = ["rebase-merge", "rebase-apply", "MERGE_HEAD"]
            .iter()
            .any(|p| git_dir.join(p).exists());
        let on_branch = self.query(self.git().args(["symbolic-ref", "-q", "HEAD"])).is_some();
        if busy || !on_branch {
            bail!(
                "{} has an unfinished rebase/merge or is in detached HEAD state. Resolve it there (`git status`; `git rebase --continue` or `--abort`), then run `timepill sync`",
                self.env.display(&self.dir)
            );
        }
        Ok(())
    }

    /// Whether `origin` has any branch. `Err` when it can't be reached.
    fn remote_has_branch(&self) -> Result<bool> {
        let out = self.env.query(self.git().args(["ls-remote", "--heads", "origin"]))?;
        if !out.success() {
            bail!(
                "Cannot reach private repository {} (network or permission error): {}",
                self.url,
                out.stderr.lines().last().unwrap_or("").trim()
            );
        }
        Ok(!out.stdout.trim().is_empty())
    }

    /// `git pull` (other Macs' snapshots). An empty repository is fine; an
    /// unreachable one is an error (callers decide whether to continue).
    pub fn pull(&self) -> Result<()> {
        self.require_git()?;
        if !self.network_allowed() {
            ui::dim("Sandbox mode: skipping remote pull");
            return Ok(());
        }
        self.require_clean_state()?;
        if !self.remote_has_branch()? {
            return Ok(());
        }
        let has_head = self.query(self.git().args(["rev-parse", "--verify", "HEAD"])).is_some();
        let ok = if has_head {
            self.rebase_onto_remote()?
        } else {
            self.run(self.git().args(["pull", "--ff-only", "--quiet"]))?
        };
        if !ok {
            bail!(
                "Failed to pull from {}. Check {} (`git status`) and run `timepill sync`",
                self.url,
                self.env.display(&self.dir)
            );
        }
        crate::fsutil::ensure_private_dir(&self.dir)?;
        Ok(())
    }

    /// `git pull --rebase` keeping local versions of conflicting shared files
    /// (`-X theirs` = the commits being replayed); aborted on failure so the
    /// branch is never left mid-rebase.
    fn rebase_onto_remote(&self) -> Result<bool> {
        let pull = self
            .git_ident()
            .args(["pull", "--rebase", "--autostash", "-X", "theirs", "--quiet"]);
        if self.run(pull)? {
            return Ok(true);
        }
        if self.dir.join(".git/rebase-merge").exists() || self.dir.join(".git/rebase-apply").exists() {
            let _ = self.env.query(self.git().args(["rebase", "--abort"]));
        }
        Ok(false)
    }

    /// Commit the snapshots and timepill's root files, and push.
    pub fn commit_and_push(&self, message: &str) -> Result<()> {
        self.require_git()?;
        self.verify()?;
        self.require_clean_state()?;
        self.write_exclude()?;
        self.stage()?;
        let staged = self.env.query(self.git().args(["diff", "--cached", "--quiet"]))?;
        if staged.code == 1 {
            let out = self
                .env
                .query(self.git_ident().args(["commit", "--quiet", "-m", message]))?;
            if !out.success() {
                bail!("git commit failed: {}", out.stderr.trim());
            }
        }
        if self.query(self.git().args(["rev-parse", "--verify", "HEAD"])).is_none() {
            return Ok(()); // nothing committed yet
        }
        if !self.network_allowed() {
            ui::dim("Sandbox mode: committed locally, skipping push to remote repository");
            return Ok(());
        }
        if !self.ahead_of_remote() {
            ui::dim("Private repository is up to date");
            return Ok(());
        }
        self.check_private()?;
        let push = || self.run(self.git().args(["push", "--quiet", "-u", "origin", "HEAD"]));
        if push()? || (self.rebase_onto_remote()? && push()?) {
            ui::ok(&format!("Pushed to private repository {}", self.url));
            return Ok(());
        }
        Err(PartialFailure {
            message: format!(
                "Snapshot committed locally, but failed to push to {}. Run `timepill sync` once back online",
                self.url
            ),
        }
        .into())
    }

    /// Stage changes to tracked files (including deleted snapshots), then
    /// every snapshot directory and root file with `--force`: a global or
    /// nested `.gitignore` (`*.pem`, a config dir's own `.gitignore`) must not
    /// silently drop backed-up files from the pushed snapshot.
    fn stage(&self) -> Result<()> {
        let update = self.env.query(self.git().args(["add", "-u"]))?;
        if !update.success() {
            bail!("git add failed: {}", update.stderr.trim());
        }
        let mut paths: Vec<String> = Vec::new();
        for e in fs::read_dir(&self.dir)?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let snapshot = !name.starts_with('.') && e.path().join(crate::manifest::MANIFEST_FILE).is_file();
            if snapshot || ROOT_FILES.contains(&name.as_str()) {
                paths.push(name);
            }
        }
        if paths.is_empty() {
            return Ok(());
        }
        paths.sort();
        let add = self
            .git()
            .args(["-c", "core.excludesFile=/dev/null", "add", "--force", "--"])
            .args(paths);
        let out = self.env.query(add)?;
        if !out.success() {
            bail!("git add failed: {}", out.stderr.trim());
        }
        Ok(())
    }

    /// Commits not on the remote yet (or no upstream at all).
    fn ahead_of_remote(&self) -> bool {
        match self.query(self.git().args(["rev-list", "--count", "@{upstream}..HEAD"])) {
            Some(n) => n != "0",
            None => true,
        }
    }

    /// Refuse to push secrets to a repository GitHub reports as public.
    pub fn check_private(&self) -> Result<()> {
        let resolve = |alias: &str| ssh_hostname(self.env, alias);
        let Some(slug) = github_slug_with(&self.url, &resolve) else {
            ui::warn("Cannot verify repository visibility (not a GitHub repo). Backups contain secrets and SSH private keys — make sure it is private");
            return Ok(());
        };
        if !self.env.has("gh") {
            ui::warn(&format!(
                "`gh` is not installed; cannot verify that {slug} is private. Backups contain secrets and SSH private keys — make sure it is private"
            ));
            return Ok(());
        }
        let visibility = self.query(Cmd::new("gh").args([
            "repo",
            "view",
            slug.as_str(),
            "--json",
            "visibility",
            "-q",
            ".visibility",
        ]));
        match visibility.as_deref().map(str::to_ascii_uppercase).as_deref() {
            Some("PUBLIC") => bail!(
                "Repository {slug} is PUBLIC! Backups contain secrets and SSH private keys; refusing to push. Make it private first (`gh repo edit {slug} --visibility private --accept-visibility-change-consequences`)"
            ),
            Some(_) => Ok(()),
            None => {
                ui::warn(&format!(
                    "Could not verify visibility of {slug} via `gh` (not logged in?). Backups contain secrets and SSH private keys — make sure it is private"
                ));
                Ok(())
            }
        }
    }
}

fn is_empty_dir(dir: &Path) -> Result<bool> {
    Ok(fs::read_dir(dir)
        .with_context(|| format!("Failed to read {}", dir.display()))?
        .flatten()
        .all(|e| e.file_name() == ".DS_Store"))
}

/// A repository on this machine (`/srv/git/x.git`, `file:///…`, `~/…`).
fn is_local_url(url: &str) -> bool {
    let u = url.trim();
    u.starts_with('/') || u.starts_with("file://") || u.starts_with("~/") || u.starts_with("./")
}

/// `HostName` of an SSH host alias (`git@github-work:me/repo.git`).
fn ssh_hostname(env: &Env, alias: &str) -> Option<String> {
    let out = env.query_stdout(Cmd::new("ssh").args(["-G", alias]))?;
    out.lines()
        .find_map(|l| l.strip_prefix("hostname "))
        .map(|h| h.trim().to_string())
}

/// Split a Git remote into (host, path) for HTTPS, `ssh://`, `git+ssh://`
/// and scp-like `user@host:path` forms.
fn host_and_path(url: &str) -> Option<(String, String)> {
    let u = url.trim();
    if let Some((scheme, rest)) = u.split_once("://") {
        if !matches!(scheme, "https" | "http" | "ssh" | "git" | "git+ssh" | "ssh+git") {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next()?;
        let host = host.split(':').next()?; // drop a port
        return Some((host.to_string(), path.to_string()));
    }
    // scp-like: [user@]host:path (not a Windows / local path)
    let (left, path) = u.split_once(':')?;
    if left.contains('/') || path.starts_with("//") {
        return None;
    }
    let host = left.rsplit('@').next()?;
    Some((host.to_string(), path.to_string()))
}

/// `owner/repo` when `url` points at GitHub. `resolve` maps an SSH host
/// alias to its real host name.
pub fn github_slug_with(url: &str, resolve: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let (host, path) = host_and_path(url)?;
    let mut host = host.to_ascii_lowercase();
    if !host.contains('.') {
        host = resolve(&host)?.to_ascii_lowercase();
    }
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if host != "github.com" && host != "ssh.github.com" {
        return None;
    }
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.split('/');
    let (owner, repo) = (parts.next()?, parts.next()?);
    (!owner.is_empty() && !repo.is_empty() && parts.next().is_none()).then(|| format!("{owner}/{repo}"))
}

/// [`github_slug_with`] without alias resolution.
pub fn github_slug(url: &str) -> Option<String> {
    github_slug_with(url, &|_| None)
}

/// Whether two remote URLs name the same repository (`git@github.com:a/b.git`
/// and `https://github.com/a/b` do).
pub fn same_remote(a: &str, b: &str) -> bool {
    match (github_slug(a), github_slug(b)) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(&y),
        _ => {
            let norm = |s: &str| s.trim().trim_end_matches('/').trim_end_matches(".git").to_string();
            norm(a) == norm(b)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::runner::Output;
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    #[test]
    fn github_urls() {
        for u in [
            "git@github.com:me/mac-backup.git",
            "git@github.com:/me/mac-backup.git",
            "https://github.com/me/mac-backup",
            "https://GitHub.com/me/mac-backup",
            "https://www.github.com/me/mac-backup",
            "https://github.com/me/mac-backup.git/",
            "ssh://git@github.com/me/mac-backup.git",
            "ssh://git@github.com:22/me/mac-backup.git",
            "ssh://git@ssh.github.com:443/me/mac-backup.git",
            "git+ssh://git@github.com/me/mac-backup.git",
            "https://me@github.com/me/mac-backup.git",
        ] {
            assert_eq!(github_slug(u).as_deref(), Some("me/mac-backup"), "{u}");
        }
        assert_eq!(github_slug("https://gitlab.com/me/x"), None);
        assert_eq!(github_slug("/srv/git/x.git"), None);
        // SSH host aliases resolve through ssh -G.
        let resolve = |a: &str| (a == "github-work").then(|| "github.com".to_string());
        assert_eq!(
            github_slug_with("git@github-work:me/mac-backup.git", &resolve).as_deref(),
            Some("me/mac-backup")
        );
        assert!(same_remote("git@github.com:Me/mac-backup.git", "https://github.com/me/mac-backup"));
        assert!(!same_remote("git@github.com:me/a.git", "git@github.com:me/b.git"));
        assert!(same_remote("/srv/git/backup.git", "/srv/git/backup"));
    }

    #[test]
    fn public_repository_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(
            MockRunner::new()
                .with_program("gh")
                .respond("gh repo view me/mac-backup", Output::ok("PUBLIC\n")),
        );
        let env = testing::env(home.path(), runner);
        let v = Vault::new(&env, home.path(), "git@github.com:me/mac-backup.git");
        let err = v.check_private().unwrap_err().to_string();
        assert!(err.contains("PUBLIC"), "{err}");

        let runner = Arc::new(
            MockRunner::new()
                .with_program("gh")
                .respond("gh repo view me/mac-backup", Output::ok("PRIVATE\n")),
        );
        let env = testing::env(home.path(), runner);
        let v = Vault::new(&env, home.path(), "https://github.com/me/mac-backup");
        assert!(v.check_private().is_ok());
    }

    #[test]
    fn existing_non_repo_directory_is_not_cloned_into() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("backups");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        let runner = Arc::new(MockRunner::new().respond("git --version", Output::ok("git version 2")));
        let env = testing::live_env(home.path(), runner.clone());
        let v = Vault::new(&env, &dir, "git@github.com:me/mac-backup.git");
        assert!(v.ensure_clone().is_err());
        assert!(runner.interactive_calls().is_empty());
        // An empty directory is cloned into.
        fs::remove_file(dir.join("notes.txt")).unwrap();
        v.ensure_clone().unwrap();
        assert_eq!(runner.interactive_calls().len(), 1);
        assert!(runner.interactive_calls()[0].starts_with("git clone git@github.com:me/mac-backup.git"));
    }

    #[test]
    fn missing_git_is_reported() {
        let home = tempfile::tempdir().unwrap();
        let env = testing::env(home.path(), Arc::new(MockRunner::new()));
        let v = Vault::new(&env, home.path(), "/srv/x.git");
        let err = v.ensure_clone().unwrap_err().to_string();
        assert!(err.contains("xcode-select"), "{err}");
    }
}
