//! Small filesystem helpers.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Heuristic: binary if the first 8 KiB contain a NUL byte or the whole buffer
/// isn't valid UTF-8.
pub fn is_binary(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(8192)];
    head.contains(&0) || std::str::from_utf8(bytes).is_err()
}

/// Create a directory (and parents) readable only by the current user.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("Failed to create directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))?;
    Ok(())
}

/// Atomically write `bytes` to `path` (write temp file + rename), creating
/// parent directories. `mode` sets the permission bits when given.
pub fn write_file(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().context("Path has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    let file_name = path
        .file_name()
        .context("Path has no file name")?
        .to_string_lossy();
    let tmp = parent.join(format!(".{file_name}.timepill-tmp-{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)
            .with_context(|| format!("Failed to write {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all().ok();
    }
    if let Some(mode) = mode {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode & 0o7777))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("Failed to write {}", path.display()))?;
    Ok(())
}

/// Permission bits of a file.
pub fn mode_of(meta: &fs::Metadata) -> u32 {
    meta.permissions().mode() & 0o777
}

/// A file found by [`walk_files`].
#[derive(Debug, Clone)]
pub struct Found {
    /// Absolute path (through any followed symlinks, as visited).
    pub abs: PathBuf,
    /// Path relative to the walk root.
    pub rel: PathBuf,
}

/// Result of [`walk_files`].
#[derive(Debug, Default)]
pub struct Walk {
    pub files: Vec<Found>,
    /// Stopped early because `limit` kept files (or the visit budget) was reached.
    pub truncated: bool,
    /// Directory symlinks below the root that point outside of it (not followed).
    pub foreign_links: Vec<PathBuf>,
}

/// Upper bound on directory entries visited by one walk.
const VISIT_BUDGET: usize = 200_000;

/// Recursively list regular files below `root`.
///
/// * `descend(rel_dir)` decides whether a sub directory is entered at all;
/// * `keep(rel_file)` filters files — only kept files count towards `limit`;
/// * file symlinks are followed (stow-style dotfiles), directory symlinks are
///   followed only when their target stays inside `root` (loop-protected);
///   others are reported in [`Walk::foreign_links`].
pub fn walk_files(
    root: &Path,
    descend: &dyn Fn(&Path) -> bool,
    keep: &dyn Fn(&Path) -> bool,
    limit: usize,
) -> Result<Walk> {
    let mut walk = Walk::default();
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut visited = HashSet::new();
    visited.insert(canon_root.clone());
    let mut budget = VISIT_BUDGET;
    let mut stack: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        let abs_dir = root.join(&rel_dir);
        let mut entries: Vec<_> = match fs::read_dir(&abs_dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
            Err(_) => continue,
        };
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if budget == 0 {
                walk.truncated = true;
                return Ok(finish(walk));
            }
            budget -= 1;
            let rel = rel_dir.join(entry.file_name());
            let abs = root.join(&rel);
            let is_link = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            // `metadata` follows symlinks; broken links are skipped.
            let Ok(meta) = fs::metadata(&abs) else {
                continue;
            };
            if meta.is_dir() {
                if !descend(&rel) {
                    continue;
                }
                let canon = fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
                if is_link && !canon.starts_with(&canon_root) {
                    walk.foreign_links.push(rel);
                    continue;
                }
                if visited.insert(canon) {
                    stack.push(rel);
                }
            } else if meta.is_file() && keep(&rel) {
                if walk.files.len() >= limit {
                    walk.truncated = true;
                    return Ok(finish(walk));
                }
                walk.files.push(Found { abs, rel });
            }
        }
    }
    Ok(finish(walk))
}

fn finish(mut walk: Walk) -> Walk {
    walk.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    walk.foreign_links.sort();
    walk
}

/// Replace occurrences of the absolute home path `from` with `to`, only where
/// `from` is the whole home directory: it starts a path (start of text, a
/// non-name character, `file://`, or the `/System/Volumes/Data` firmlink) and
/// ends at a path boundary (`/`, a quote, whitespace, end of text or another
/// non-name character). E.g. `/Users/a` matches in `/Users/a/.config` and
/// `cd /Users/a && …` but not in `/Users/ab`, `/Users/a b/x`, `/Users/a%20b`
/// or `/Volumes/Backup/Users/a`.
pub fn replace_home(text: &str, from: &str, to: &str) -> String {
    if from.is_empty() || from == to || !text.contains(from) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (pos, _) in text.match_indices(from) {
        let before = &text[..pos];
        let after = &text[pos + from.len()..];
        // A lone value (plist string, recorded path) is one path even with spaces.
        let whole_value = pos == 0 && !text.contains('\n');
        let rewrite = home_starts_here(before) && home_ends_here(before, after, whole_value);
        out.push_str(&text[last..pos]);
        out.push_str(if rewrite { to } else { from });
        last = pos + from.len();
    }
    out.push_str(&text[last..]);
    out
}

/// Characters that continue a file name.
fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+')
}

/// Left boundary for [`replace_home`]: the match is not the tail of another
/// path (`/srv/x/Users/a`, `/Volumes/Backup/Users/a` on another disk, a URL
/// path `https://host/Users/a`). Option or expansion prefixes glued to it
/// (`-I/Users/a`, `${X:-/Users/a}`) and `file://localhost/Users/a` are fine.
fn home_starts_here(before: &str) -> bool {
    if before.ends_with("/System/Volumes/Data") {
        return true;
    }
    let outside = before.trim_end_matches(is_name_char);
    if outside.len() < before.len() {
        // Name characters glued to the match: an option or expansion prefix
        // (`-I/Users/a`, `${X:-/Users/a}`) or a `file` URL host
        // (`file://localhost/Users/a`, `vscode://file/Users/a`). Anything else
        // is the tail of another path (`backup/Users/a`, `$BK/Users/a`,
        // `/Volumes/My Backup/Users/a`).
        let glued = &before[outside.len()..];
        return glued.starts_with('-')
            // `${X:+/Users/a/bin}`, `${X+/Users/a}`
            || (glued == "+" && outside.rfind("${").is_some_and(|i| !outside[i..].contains('}')))
            || (glued == "file" && outside.ends_with("://"))
            || outside.ends_with("file://");
    }
    // `/Volumes/Backup (1)/Users/a`: still a path on another disk.
    !before.rfind("/Volumes/").is_some_and(|i| {
        let disk = &before[i + "/Volumes/".len()..];
        !disk.is_empty()
            && !disk.ends_with(char::is_whitespace)
            && !disk.contains(['/', '"', '\'', '\n', '\t', '=', ':', ',', ';'])
    })
}

/// Right boundary for [`replace_home`]: the match is not the start of a longer
/// name (`/Users/ab`, `/Users/a+old`, URL-encoded `/Users/a%20b`) nor of a
/// directory whose name has a space (`/Users/a b/x`, `"/Users/a b"`).
fn home_ends_here(before: &str, after: &str, whole_value: bool) -> bool {
    let mut chars = after.chars();
    match chars.next() {
        None => true,
        Some(c) if is_name_char(c) => false,
        Some('%') => {
            !(chars.next().is_some_and(|c| c.is_ascii_hexdigit())
                && chars.next().is_some_and(|c| c.is_ascii_hexdigit()))
        }
        Some(' ') => {
            let rest = &after[1..];
            if !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                return true;
            }
            let word_end = rest.find(|c: char| !is_name_char(c)).unwrap_or(rest.len());
            let next = rest[word_end..].chars().next();
            let quote = before
                .chars()
                .next_back()
                .filter(|c| matches!(c, '"' | '\''));
            // A directory whose name has a space: only in a lone value
            // (`/Users/a b` or `/Users/a b/x` as a whole plist string) or
            // inside quotes (`"/Users/a b/x"`). Unquoted shell text separates
            // words: `rsync -a /Users/a backup/` is the home directory.
            let other_dir = (whole_value && (next.is_none() || next == Some('/')))
                || (quote.is_some() && (next == quote || next == Some('/')));
            !other_dir
        }
        Some(_) => true,
    }
}

/// Render `path` with `~` substituted for `home` (for display).
pub fn tilde(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rel) if rel.as_os_str().is_empty() => "~".to_string(),
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => path.display().to_string(),
    }
}

/// Expand a leading `~` / `~/` against `home`. Other paths are returned as-is.
pub fn expand_tilde(path: &str, home: &Path) -> PathBuf {
    if path == "~" {
        home.to_path_buf()
    } else if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(path)
    }
}

/// Total size (bytes) and file count of a directory tree (no symlink follow).
pub fn dir_size(path: &Path) -> (u64, usize) {
    let mut total = 0;
    let mut count = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() {
                stack.push(e.path());
            } else {
                total += meta.len();
                count += 1;
            }
        }
    }
    (total, count)
}

/// Human readable byte size.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_detection() {
        assert!(!is_binary(b"hello\nworld"));
        assert!(is_binary(b"he\0llo"));
        assert!(is_binary(&[0xff, 0xfe, 0x41]));
        assert!(!is_binary("中文配置".as_bytes()));
    }

    #[test]
    fn home_replacement_respects_boundaries() {
        let t = "a=/Users/old/.config b=/Users/older/x c=\"/Users/old\" d=/Users/old";
        assert_eq!(
            replace_home(t, "/Users/old", "/Users/new"),
            "a=/Users/new/.config b=/Users/older/x c=\"/Users/new\" d=/Users/new"
        );
        assert_eq!(replace_home("x", "/Users/old", "/Users/new"), "x");
    }

    #[test]
    fn home_replacement_follow_ups() {
        let r = |t: &str| replace_home(t, "/Users/a", "/Users/zed");
        // Rewritten: the home directory itself.
        assert_eq!(r("alias bk='rsync -a /Users/a backup/'"), "alias bk='rsync -a /Users/zed backup/'");
        assert_eq!(r("du -sh /Users/a Library/Caches"), "du -sh /Users/zed Library/Caches");
        assert_eq!(r("open vscode://file/Users/a/notes.md"), "open vscode://file/Users/zed/notes.md");
        assert_eq!(r("zed://file/Users/a/project"), "zed://file/Users/zed/project");
        assert_eq!(r("-I/Users/a/include"), "-I/Users/zed/include");
        assert_eq!(r("${X:-/Users/a}"), "${X:-/Users/zed}");
        assert_eq!(
            r("export PATH=\"${PYENV_ROOT:+/Users/a/.pyenv/bin:}$PATH\""),
            "export PATH=\"${PYENV_ROOT:+/Users/zed/.pyenv/bin:}$PATH\""
        );
        // Kept: other paths that merely contain `/Users/a`.
        for t in [
            "/Volumes/My Backup/Users/a/notes.txt",
            "\"/Volumes/Time Machine/Users/a/x\"",
            "$BK/Users/a/x",
            "backup/Users/a/x",
            "\"/Users/a b/x\"",
            "https://host/Users/a",
        ] {
            assert_eq!(r(t), t, "{t}");
        }
        assert_eq!(r("/Users/a b/x"), "/Users/a b/x", "lone value with a space");
    }

    #[test]
    fn walk_follows_links_without_loops() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("o.txt"), "o").unwrap();
        fs::write(root.join("a/b/f.txt"), "x").unwrap();
        fs::write(root.join("top.txt"), "y").unwrap();
        fs::write(root.join("skip.me"), "n").unwrap();
        std::os::unix::fs::symlink(&root, root.join("a/loop")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("foreign")).unwrap();
        std::os::unix::fs::symlink(outside.join("o.txt"), root.join("linked.txt")).unwrap();
        fs::create_dir_all(root.join("skip")).unwrap();
        fs::write(root.join("skip/z"), "z").unwrap();
        let walk = walk_files(
            &root,
            &|rel: &Path| !rel.ends_with("skip"),
            &|rel: &Path| rel.extension().is_some_and(|e| e == "txt"),
            100,
        )
        .unwrap();
        let rels: Vec<_> = walk
            .files
            .iter()
            .map(|f| f.rel.to_string_lossy().to_string())
            .collect();
        assert_eq!(rels, vec!["a/b/f.txt", "linked.txt", "top.txt"]);
        assert_eq!(walk.foreign_links, vec![PathBuf::from("foreign")]);
        assert!(!walk.truncated);
        // The limit counts kept files only.
        let walk = walk_files(
            &root,
            &|_: &Path| true,
            &|rel: &Path| rel.ends_with("top.txt"),
            1,
        )
        .unwrap();
        assert_eq!(walk.files.len(), 1);
        assert!(!walk.truncated);
        let walk = walk_files(&root, &|_: &Path| true, &|_: &Path| true, 1).unwrap();
        assert!(walk.truncated);
    }

    #[test]
    fn atomic_write_creates_parents_and_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("x/y/z.sh");
        write_file(&p, b"#!/bin/sh\n", Some(0o755)).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"#!/bin/sh\n");
        assert_eq!(mode_of(&fs::metadata(&p).unwrap()), 0o755);
    }

    #[test]
    fn tilde_roundtrip() {
        let home = Path::new("/Users/me");
        assert_eq!(
            expand_tilde("~/.zshrc", home),
            PathBuf::from("/Users/me/.zshrc")
        );
        assert_eq!(tilde(Path::new("/Users/me/.zshrc"), home), "~/.zshrc");
        assert_eq!(tilde(Path::new("/etc/hosts"), home), "/etc/hosts");
    }

    #[test]
    fn home_replacement_left_and_right_boundaries() {
        let r = |t: &str| replace_home(t, "/Users/a", "/Users/zed");
        for (input, expected) in [
            // rewritten
            ("/Users/a", "/Users/zed"),
            ("/Users/a/x", "/Users/zed/x"),
            ("\"/Users/a\"", "\"/Users/zed\""),
            ("'/Users/a'", "'/Users/zed'"),
            ("=/Users/a\n", "=/Users/zed\n"),
            ("X=/Users/a\nexport Y=1\n", "X=/Users/zed\nexport Y=1\n"),
            ("file:///Users/a/x", "file:///Users/zed/x"),
            (
                "/System/Volumes/Data/Users/a/x",
                "/System/Volumes/Data/Users/zed/x",
            ),
            (
                "PATH=/opt/bin:/Users/a/bin:$PATH",
                "PATH=/opt/bin:/Users/zed/bin:$PATH",
            ),
            ("cd /Users/a && make", "cd /Users/zed && make"),
            ("cd /Users/a || exit", "cd /Users/zed || exit"),
            ("A=/Users/a B=1", "A=/Users/zed B=1"),
            (
                "for d in /Users/a /Users/a/src; do",
                "for d in /Users/zed /Users/zed/src; do",
            ),
            ("[ -d /Users/a ] && echo", "[ -d /Users/zed ] && echo"),
            ("ls /Users/a # home", "ls /Users/zed # home"),
            ("(/Users/a)", "(/Users/zed)"),
            ("/Users/a\t1", "/Users/zed\t1"),
            (
                "${XDG_CONFIG_HOME:-/Users/a/.config}",
                "${XDG_CONFIG_HOME:-/Users/zed/.config}",
            ),
            (
                "-I/Users/a/include -L/Users/a/lib",
                "-I/Users/zed/include -L/Users/zed/lib",
            ),
            ("file://localhost/Users/a/x", "file://localhost/Users/zed/x"),
            (
                "PATH=/Volumes/Tools:/Users/a/bin",
                "PATH=/Volumes/Tools:/Users/zed/bin",
            ),
            ("a=/Volumes/T, b=/Users/a/x", "a=/Volumes/T, b=/Users/zed/x"),
            // kept: a different directory
            (
                "/Volumes/Backup/Users/a/notes.txt",
                "/Volumes/Backup/Users/a/notes.txt",
            ),
            (
                "/Volumes/Backup (1)/Users/a/notes.txt",
                "/Volumes/Backup (1)/Users/a/notes.txt",
            ),
            ("/srv/old/Users/a/x", "/srv/old/Users/a/x"),
            (
                "https://example.com/Users/a/x",
                "https://example.com/Users/a/x",
            ),
            ("/Users/ab/x", "/Users/ab/x"),
            ("/Users/a.bak/x", "/Users/a.bak/x"),
            ("/Users/a b/x", "/Users/a b/x"),
            ("/Users/a b", "/Users/a b"),
            ("\"/Users/a b/x\"", "\"/Users/a b/x\""),
            ("\"/Users/a b\"", "\"/Users/a b\""),
            ("ls /Users/a foo", "ls /Users/zed foo"),
            ("\"/Users/a\" \"b\"", "\"/Users/zed\" \"b\""),
            ("cp /Volumes/X /Users/a/y", "cp /Volumes/X /Users/zed/y"),
            ("/Users/a%20b/x", "/Users/a%20b/x"),
            ("/Users/a+old/x", "/Users/a+old/x"),
        ] {
            assert_eq!(r(input), expected, "input {input:?}");
        }
    }
}
