//! Backup / restore orchestration.

pub mod backup;
pub mod restore;
pub mod rollback;

/// Directory name of an item inside its group directory (`homebrew.bundle` → `bundle`).
///
/// Ids are validated by the catalog, but restore also reads ids from a
/// snapshot's manifest: characters other than ASCII letters, digits, `.`,
/// `_`, `-` are replaced, and `.` / `..` / empty names are neutralized, so the
/// result is always a single normal path component.
pub fn item_dir_name(id: &str) -> String {
    let rest = id.split_once('.').map(|(_, rest)| rest).unwrap_or(id);
    let safe: String = rest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    match safe.as_str() {
        "" | "." | ".." => format!("_{safe}"),
        _ => safe,
    }
}

#[cfg(test)]
mod tests {
    use super::item_dir_name;

    #[test]
    fn item_dir_name_is_identity_for_valid_ids() {
        assert_eq!(item_dir_name("homebrew.bundle"), "bundle");
        assert_eq!(item_dir_name("cli.codex"), "codex");
        assert_eq!(
            item_dir_name("editors.vscode-insiders.x_y"),
            "vscode-insiders.x_y"
        );
        assert_eq!(item_dir_name("plain"), "plain");
        for id in crate::catalog::builtin_specs()
            .unwrap()
            .iter()
            .map(|s| s.id.clone())
        {
            assert_eq!(item_dir_name(&id), id.split_once('.').unwrap().1);
        }
    }

    // R7: an id from a tampered manifest can't name a path outside the group dir.
    #[test]
    fn item_dir_name_is_a_single_normal_component() {
        for id in [
            "shell...",
            "shell..",
            "shell.",
            "shell./etc",
            "shell.../../x",
            "cli.a/b",
            "..",
            "",
            "shell.\0x",
        ] {
            let name = item_dir_name(id);
            let p = std::path::Path::new(&name);
            assert!(
                crate::engine::rollback::is_normal_rel(p) && p.components().count() == 1,
                "{id:?} -> {name:?}"
            );
        }
        assert_eq!(item_dir_name("shell..."), "_..");
        assert_eq!(item_dir_name("shell.../../x"), ".._.._x");
    }
}
