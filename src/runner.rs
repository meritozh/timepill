//! External command execution.
//!
//! Every external program timepill touches (brew, defaults, mise, npm, …) goes
//! through the [`Runner`] trait so that tests can substitute a mock and so that
//! mutating commands can be centrally suppressed in dry-run / sandbox mode.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

/// Default timeout for captured (query) commands.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// A command line to execute.
#[derive(Clone, Debug)]
pub struct Cmd {
    pub program: String,
    pub args: Vec<String>,
    pub envs: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    /// Only applies to [`Runner::capture`]. `None` = wait forever.
    pub timeout: Option<Duration>,
    /// Directories put in front of the runner's PATH for this command (e.g.
    /// the bin directory of a specific Node.js, so `#!/usr/bin/env node`
    /// scripts run with the matching `node`).
    pub path_prepend: Vec<PathBuf>,
}

impl Cmd {
    pub fn new(program: impl Into<String>) -> Self {
        Cmd {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
            cwd: None,
            timeout: Some(DEFAULT_TIMEOUT),
            path_prepend: Vec::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.envs.push((key.into(), value.into()));
        self
    }

    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Put `dir` in front of the PATH the command runs with.
    pub fn path_prepend(mut self, dir: impl Into<PathBuf>) -> Self {
        self.path_prepend.push(dir.into());
        self
    }

    /// Human readable, shell-quoted rendering (used for logs, dry-run output
    /// and as the lookup key of the mock runner).
    pub fn display(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(shell_quote(&self.program));
        parts.extend(self.args.iter().map(|a| shell_quote(a)));
        parts.join(" ")
    }
}

/// Quote a string for display in a POSIX shell.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,^~".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Result of a captured command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == 0
    }

    /// Convenience constructor (mostly for tests): exit code 0 with stdout.
    #[allow(dead_code)]
    pub fn ok(stdout: impl Into<String>) -> Self {
        Output {
            code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Convenience constructor (mostly for tests): non-zero exit with stderr.
    #[allow(dead_code)]
    pub fn fail(code: i32, stderr: impl Into<String>) -> Self {
        Output {
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

pub trait Runner: Send + Sync {
    /// Run a command with stdin closed, capturing stdout/stderr. Never prompts.
    /// Returns `Err` only when the program can't be started or times out; a
    /// non-zero exit is reported through [`Output::code`].
    fn capture(&self, cmd: &Cmd) -> Result<Output>;

    /// Run a command attached to the user's terminal (installers, long running
    /// package managers). Returns the exit code.
    fn interactive(&self, cmd: &Cmd) -> Result<i32>;

    /// Locate an executable on the (augmented) PATH.
    fn which(&self, program: &str) -> Option<PathBuf>;
}

/// Directories searched for programs, in order: the process PATH, then the
/// standard install locations, so tools installed earlier in the same
/// restore are found even when timepill was started from a minimal shell.
fn search_dirs(real_home: &Path, path: Option<&OsStr>, pnpm_home: Option<&OsStr>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |p: PathBuf, dirs: &mut Vec<PathBuf>| {
        if seen.insert(p.clone()) {
            dirs.push(p);
        }
    };
    if let Some(path) = path {
        for p in std::env::split_paths(path) {
            if !p.as_os_str().is_empty() {
                push(p, &mut dirs);
            }
        }
    }
    for d in [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        // keg-only Homebrew rustup
        "/opt/homebrew/opt/rustup/bin",
        "/usr/local/opt/rustup/bin",
    ] {
        push(PathBuf::from(d), &mut dirs);
    }
    for rel in [
        ".cargo/bin",
        ".local/bin",
        ".local/share/mise/shims",
        ".bun/bin",
        ".deno/bin",
        "go/bin",
    ] {
        push(real_home.join(rel), &mut dirs);
    }
    // pnpm's global bin directory: pnpm ≥ 11 refuses `pnpm add -g` unless it
    // is on PATH (it only checks PATH membership, the directory may not exist
    // yet). Older pnpm used `$PNPM_HOME` itself.
    if let Some(pnpm_home) = pnpm_home.filter(|p| !p.is_empty()) {
        let pnpm_home = PathBuf::from(pnpm_home);
        push(pnpm_home.join("bin"), &mut dirs);
        push(pnpm_home, &mut dirs);
    }
    push(real_home.join("Library/pnpm/bin"), &mut dirs);
    for d in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        push(PathBuf::from(d), &mut dirs);
    }
    dirs
}

/// The real runner. Uses an augmented PATH so that tools installed in the
/// standard locations (Homebrew, cargo, mise shims, bun, …) are found even when
/// timepill is started from a minimal shell on a freshly set up Mac.
pub struct SystemRunner {
    path: OsString,
    dirs: Vec<PathBuf>,
}

impl SystemRunner {
    pub fn new(real_home: &Path) -> Self {
        let dirs = search_dirs(
            real_home,
            std::env::var_os("PATH").as_deref(),
            std::env::var_os("PNPM_HOME").as_deref(),
        );
        let path = std::env::join_paths(&dirs).unwrap_or_else(|_| OsString::from("/usr/bin:/bin"));
        SystemRunner { path, dirs }
    }

    fn resolve(&self, program: &str) -> Result<PathBuf> {
        if program.contains('/') {
            return Ok(PathBuf::from(program));
        }
        self.which(program)
            .ok_or_else(|| anyhow!("Command not found: {program}"))
    }

    /// PATH for `cmd`: its extra directories first, then the augmented PATH.
    fn path_for(&self, cmd: &Cmd) -> OsString {
        if cmd.path_prepend.is_empty() {
            return self.path.clone();
        }
        let dirs = cmd.path_prepend.iter().chain(&self.dirs);
        std::env::join_paths(dirs).unwrap_or_else(|_| self.path.clone())
    }

    fn command(&self, cmd: &Cmd) -> Result<Command> {
        let program = self.resolve(&cmd.program)?;
        let mut c = Command::new(program);
        c.args(&cmd.args)
            .env("PATH", self.path_for(cmd))
            .env("HOMEBREW_NO_ENV_HINTS", "1")
            .env("HOMEBREW_NO_ANALYTICS", "1");
        for (k, v) in &cmd.envs {
            c.env(k, v);
        }
        if let Some(dir) = &cmd.cwd {
            c.current_dir(dir);
        }
        Ok(c)
    }
}

impl Runner for SystemRunner {
    fn capture(&self, cmd: &Cmd) -> Result<Output> {
        let mut c = self.command(cmd)?;
        c.env("HOMEBREW_NO_AUTO_UPDATE", "1")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c
            .spawn()
            .with_context(|| format!("Failed to launch: {}", cmd.display()))?;
        let mut out = child.stdout.take().expect("piped stdout");
        let mut err = child.stderr.take().expect("piped stderr");
        let t_out = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        });
        let t_err = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        });
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if let Some(limit) = cmd.timeout
                && start.elapsed() > limit
            {
                let _ = child.kill();
                let _ = child.wait();
                // Reader threads may stay blocked if grandchildren inherited the
                // pipes; detach them instead of joining.
                bail!(
                    "Command timed out ({}s): {}",
                    limit.as_secs(),
                    cmd.display()
                );
            }
            std::thread::sleep(Duration::from_millis(15));
        };
        let stdout = t_out.join().unwrap_or_default();
        let stderr = t_err.join().unwrap_or_default();
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    fn interactive(&self, cmd: &Cmd) -> Result<i32> {
        let mut c = self.command(cmd)?;
        c.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = c
            .status()
            .with_context(|| format!("Failed to launch: {}", cmd.display()))?;
        Ok(status.code().unwrap_or(-1))
    }

    fn which(&self, program: &str) -> Option<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        if program.contains('/') {
            let p = PathBuf::from(program);
            return p.is_file().then_some(p);
        }
        self.dirs.iter().map(|d| d.join(program)).find(|p| {
            std::fs::metadata(p)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        })
    }
}

/// A scriptable runner for unit tests.
#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;

    /// Responses are matched by *prefix* of [`Cmd::display`]; the first
    /// registered match wins. Unmatched captures return exit code 127.
    #[derive(Default)]
    pub struct MockRunner {
        responses: Mutex<Vec<(String, Output)>>,
        calls: Mutex<Vec<String>>,
        interactive_calls: Mutex<Vec<String>>,
        interactive_cmds: Mutex<Vec<Cmd>>,
        interactive_codes: Mutex<Vec<(String, i32)>>,
        programs: Mutex<Vec<String>>,
    }

    impl MockRunner {
        pub fn new() -> Self {
            Self::default()
        }

        /// Make `which(name)` succeed.
        pub fn with_program(self, name: &str) -> Self {
            self.programs.lock().unwrap().push(name.to_string());
            self
        }

        /// Register a canned response for commands whose display starts with `prefix`.
        pub fn respond(self, prefix: &str, output: Output) -> Self {
            self.responses
                .lock()
                .unwrap()
                .push((prefix.to_string(), output));
            self
        }

        /// Make interactive commands starting with `prefix` exit with `code` (default 0).
        #[allow(dead_code)]
        pub fn respond_interactive(self, prefix: &str, code: i32) -> Self {
            self.interactive_codes
                .lock()
                .unwrap()
                .push((prefix.to_string(), code));
            self
        }

        /// All captured command lines, in order.
        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        /// All interactive command lines, in order.
        pub fn interactive_calls(&self) -> Vec<String> {
            self.interactive_calls.lock().unwrap().clone()
        }

        /// All interactive commands (with their environment), in order.
        #[allow(dead_code)]
        pub fn interactive_commands(&self) -> Vec<Cmd> {
            self.interactive_cmds.lock().unwrap().clone()
        }
    }

    impl Runner for MockRunner {
        fn capture(&self, cmd: &Cmd) -> Result<Output> {
            let line = cmd.display();
            self.calls.lock().unwrap().push(line.clone());
            let responses = self.responses.lock().unwrap();
            Ok(responses
                .iter()
                .find(|(prefix, _)| line.starts_with(prefix.as_str()))
                .map(|(_, out)| out.clone())
                .unwrap_or_else(|| Output::fail(127, format!("mock: no response for `{line}`"))))
        }

        fn interactive(&self, cmd: &Cmd) -> Result<i32> {
            let line = cmd.display();
            self.interactive_calls.lock().unwrap().push(line.clone());
            self.interactive_cmds.lock().unwrap().push(cmd.clone());
            let codes = self.interactive_codes.lock().unwrap();
            Ok(codes
                .iter()
                .find(|(p, _)| line.starts_with(p.as_str()))
                .map(|(_, c)| *c)
                .unwrap_or(0))
        }

        fn which(&self, program: &str) -> Option<PathBuf> {
            self.programs
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == program)
                .then(|| PathBuf::from(format!("/mock/bin/{program}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("brew"), "brew");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
        let cmd = Cmd::new("brew").args(["bundle", "--file", "/tmp/My Brewfile"]);
        assert_eq!(cmd.display(), "brew bundle --file '/tmp/My Brewfile'");
    }

    #[test]
    fn system_runner_captures_and_times_out() {
        let runner = SystemRunner::new(Path::new("/nonexistent-home"));
        let out = runner.capture(&Cmd::new("echo").arg("hi")).unwrap();
        assert!(out.success());
        assert_eq!(out.stdout.trim(), "hi");
        let slow = Cmd::new("sleep")
            .arg("5")
            .timeout(Some(Duration::from_millis(200)));
        assert!(runner.capture(&slow).is_err());
        assert!(runner.which("sh").is_some());
        assert!(runner.which("definitely-not-a-real-program-xyz").is_none());
    }

    /// Regression: pnpm ≥ 11 refuses `pnpm add -g` unless its global bin
    /// directory is on PATH, so it is part of the runner's PATH (it does not
    /// have to exist yet).
    #[test]
    fn pnpm_global_bin_dir_is_on_the_path() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join("Library/pnpm/bin");
        let runner = SystemRunner::new(home.path());
        let out = runner
            .capture(&Cmd::new("sh").args(["-c", "echo \"$PATH\""]))
            .unwrap();
        assert!(
            std::env::split_paths(out.stdout.trim()).any(|p| p == bin),
            "{}",
            out.stdout
        );
        std::fs::create_dir_all(&bin).unwrap();
        let probe = bin.join("timepill-pnpm-probe");
        std::fs::write(&probe, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(runner.which("timepill-pnpm-probe"), Some(probe));
    }

    #[test]
    fn search_dirs_order() {
        let home = Path::new("/home/someone");
        let dirs = search_dirs(
            home,
            Some(OsStr::new("/first:/usr/bin")),
            Some(OsStr::new("/pnpm-home")),
        );
        let pos = |p: &str| dirs.iter().position(|d| d == Path::new(p)).unwrap();
        // Process PATH first, then the standard locations, system dirs last.
        assert_eq!(pos("/first"), 0);
        assert_eq!(pos("/usr/bin"), 1);
        assert!(pos("/opt/homebrew/bin") < pos("/home/someone/.local/share/mise/shims"));
        assert!(pos("/pnpm-home/bin") < pos("/pnpm-home"));
        assert!(pos("/pnpm-home") < pos("/home/someone/Library/pnpm/bin"));
        assert!(pos("/home/someone/Library/pnpm/bin") < pos("/sbin"));
        assert_eq!(
            dirs.iter().filter(|d| *d == Path::new("/usr/bin")).count(),
            1
        );
        // An empty PNPM_HOME adds nothing.
        let dirs = search_dirs(home, None, Some(OsStr::new("")));
        assert!(
            !dirs
                .iter()
                .any(|d| d == Path::new("bin") || d.as_os_str().is_empty())
        );
        assert!(
            dirs.iter()
                .any(|d| d == Path::new("/home/someone/Library/pnpm/bin"))
        );
    }

    #[test]
    fn path_prepend_comes_first() {
        let runner = SystemRunner::new(Path::new("/nonexistent-home"));
        let cmd = Cmd::new("sh")
            .args(["-c", "echo \"$PATH\""])
            .path_prepend("/opt/timepill-node/bin");
        let out = runner.capture(&cmd).unwrap();
        let path = out.stdout.trim();
        assert!(path.starts_with("/opt/timepill-node/bin:"), "{path}");
        assert!(path.contains("/opt/homebrew/bin"), "{path}");
        // Other commands keep the plain augmented PATH.
        let out = runner
            .capture(&Cmd::new("sh").args(["-c", "echo \"$PATH\""]))
            .unwrap();
        assert!(!out.stdout.contains("timepill-node"));
    }
}
