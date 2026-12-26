//! Language toolchains and globally installed packages.
//!
//! Registry order is the restore order inside the group:
//! rustup → cargo → mise (which often provides node / pnpm / uv) → npm →
//! pnpm → bun → uv.
//!
//! Every item stores a small JSON artifact describing *what* is installed
//! (never caches, credentials or package contents) plus a few allowlisted
//! configuration files, and restores by installing only what is missing.

mod cargo;
mod mise;
mod node;
mod rustup;
mod uv;

use std::time::Duration;

use crate::context::RestoreCx;
use crate::fsutil;
use crate::modules::Item;
use crate::privacy::REDACTED;

pub fn items() -> Vec<Box<dyn Item>> {
    vec![
        Box::new(rustup::Rustup),
        Box::new(cargo::Cargo),
        Box::new(mise::Mise),
        Box::new(node::Npm),
        Box::new(node::Pnpm),
        Box::new(node::Bun),
        Box::new(uv::Uv),
    ]
}

/// Timeout for read-only listings run from `detect` (must stay fast).
const DETECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for read-only listings during backup / restore planning.
const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// `a, b, c, …` style preview of a list of names (callers print the count).
fn preview<S: AsRef<str>>(names: &[S], max: usize) -> String {
    let mut s = names
        .iter()
        .take(max)
        .map(|n| n.as_ref())
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > max {
        s.push_str(", …");
    }
    s
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Whether a value recorded in an artifact was scrubbed by the privacy filter
/// (e.g. a git URL with embedded credentials); such entries need manual work.
fn redacted(value: &str) -> bool {
    value.contains(REDACTED)
}

/// Rewrite a path recorded on the backup machine to the current home
/// (`/Users/old/src/x` → `/Users/new/src/x`).
fn rehome(cx: &RestoreCx, path: &str) -> String {
    let new_home = cx.env.home.to_string_lossy();
    fsutil::replace_home(path, &cx.source_home, &new_home)
}

/// First non-empty line of a command's error output (for concise warnings).
fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::Group;

    #[test]
    fn registry_order_is_restore_order() {
        let ids: Vec<String> = items().iter().map(|i| i.id().to_string()).collect();
        assert_eq!(
            ids,
            vec![
                "devtools.rustup",
                "devtools.cargo",
                "devtools.mise",
                "devtools.npm",
                "devtools.pnpm",
                "devtools.bun",
                "devtools.uv",
            ]
        );
        for item in items() {
            assert_eq!(item.group(), Group::Devtools);
            assert!(!item.name().is_empty());
            assert!(!item.description().is_empty());
        }
    }

    #[test]
    fn preview_truncates() {
        assert_eq!(preview(&["a", "b"], 3), "a, b");
        assert_eq!(preview(&["a", "b", "c", "d"], 2), "a, b, …");
        assert_eq!(first_line("\n  error: boom\nmore"), "error: boom");
    }
}
