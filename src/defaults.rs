//! macOS preference domains via the `defaults` tool.
//!
//! Backups only ever store *allowlisted* top-level keys. Restore merges the
//! stored keys into the live domain (export → merge → import), so keys that
//! were not backed up (e.g. recent items dropped by the privacy filter) are
//! left untouched instead of being wiped.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use plist::{Dictionary, Value};

use crate::catalog::DefaultsSpec;
use crate::context::Env;
use crate::privacy::PrivacyFilter;
use crate::runner::Cmd;

fn cmd(domain: &str, current_host: bool, verb: &str) -> Cmd {
    let mut c = Cmd::new("defaults");
    if current_host {
        c = c.arg("-currentHost");
    }
    c.args([verb, domain])
}

/// Whether `domain` is safe to pass to `defaults`: non-empty, no `/` (an
/// argument containing `/` is treated as a plist file path), no control
/// characters, and no leading `-` except the `-g` / `-globalDomain` aliases.
pub fn valid_domain(domain: &str) -> bool {
    !domain.trim().is_empty()
        && !domain.contains('/')
        && !domain.chars().any(char::is_control)
        && (!domain.starts_with('-') || domain == "-g" || domain == "-globalDomain")
}

fn check_domain(domain: &str) -> Result<()> {
    if !valid_domain(domain) {
        bail!("Invalid preference domain `{domain}`");
    }
    Ok(())
}

/// Mutations are refused in sandbox mode (`--home`), whatever the caller checked.
fn ensure_mutable(env: &Env, domain: &str) -> Result<()> {
    if env.sandbox {
        bail!("Sandbox mode does not modify system preferences ({domain})");
    }
    check_domain(domain)
}

/// Export a whole domain. `None` if the domain doesn't exist or is empty.
pub fn export(env: &Env, domain: &str, current_host: bool) -> Result<Option<Dictionary>> {
    check_domain(domain)?;
    let out = env
        .runner
        .capture(&cmd(domain, current_host, "export").arg("-"))?;
    if !out.success() {
        return Ok(None);
    }
    let value = Value::from_reader_xml(out.stdout.as_bytes())
        .with_context(|| format!("Failed to parse output of `defaults export {domain}`"))?;
    match value {
        Value::Dictionary(d) if !d.is_empty() => Ok(Some(d)),
        _ => Ok(None),
    }
}

/// Replace a whole domain with `dict` (callers merge first!).
pub fn import(env: &Env, domain: &str, current_host: bool, dict: &Dictionary) -> Result<()> {
    ensure_mutable(env, domain)?;
    let safe: String = domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // Unique per call: concurrent imports (tests) must not share the file.
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "timepill-{}-{seq}-{safe}.plist",
        std::process::id()
    ));
    write_plist(&tmp, dict)?;
    let result = env
        .runner
        .capture(&cmd(domain, current_host, "import").arg(tmp.to_string_lossy().to_string()));
    let _ = std::fs::remove_file(&tmp);
    let out = result?;
    if !out.success() {
        bail!("`defaults import {domain}` failed: {}", out.stderr.trim());
    }
    Ok(())
}

/// Delete one key from a domain. Succeeds when the key is absent afterwards
/// (`defaults delete` fails for keys that don't exist).
pub fn delete_key(env: &Env, domain: &str, current_host: bool, key: &str) -> Result<()> {
    ensure_mutable(env, domain)?;
    let out = env.query(cmd(domain, current_host, "delete").arg(key))?;
    if out.success() {
        return Ok(());
    }
    match export(env, domain, current_host)? {
        Some(d) if d.contains_key(key) => {
            bail!(
                "`defaults delete {domain} {key}` failed: {}",
                out.stderr.trim()
            )
        }
        _ => Ok(()),
    }
}

fn glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p).with_context(|| format!("Invalid key glob: {p}"))?);
    }
    Ok(b.build()?)
}

fn is_glob(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

/// Select the keys described by `spec` from an exported domain.
/// Returns (kept, dropped-by-privacy-key-names).
pub fn filter(
    dict: &Dictionary,
    spec: &DefaultsSpec,
    privacy: &PrivacyFilter,
) -> Result<(Dictionary, Vec<String>)> {
    let exact: HashSet<&str> = spec
        .keys
        .iter()
        .filter(|k| !is_glob(k))
        .map(String::as_str)
        .collect();
    let globs: Vec<String> = spec.keys.iter().filter(|k| is_glob(k)).cloned().collect();
    let key_globs = glob_set(&globs)?;
    let excluded = glob_set(&spec.exclude_keys)?;
    let mut kept = Dictionary::new();
    let mut dropped = Vec::new();
    for (key, value) in dict {
        let explicit = exact.contains(key.as_str());
        if !(spec.all_keys || explicit || key_globs.is_match(key)) {
            continue;
        }
        if excluded.is_match(key) {
            continue;
        }
        // Explicitly allowlisted names are trusted (e.g. Dock's `show-recents`
        // is a setting, not a list of recent items); wildcard selections go
        // through the privacy key deny-list.
        if !explicit && privacy.key_denied(key) {
            dropped.push(key.clone());
            continue;
        }
        if value_has_secret(value, privacy, 0) {
            dropped.push(key.clone());
            continue;
        }
        let mut value = value.clone();
        if !spec.strip_nested.is_empty() {
            strip_nested(&mut value, &spec.strip_nested, 0);
        }
        kept.insert(key.clone(), value);
    }
    Ok((kept, dropped))
}

fn strip_nested(value: &mut Value, names: &[String], depth: usize) {
    if depth > 32 {
        return;
    }
    match value {
        Value::Array(a) => a.iter_mut().for_each(|v| strip_nested(v, names, depth + 1)),
        Value::Dictionary(d) => {
            for n in names {
                d.remove(n);
            }
            for (_, v) in d.iter_mut() {
                strip_nested(v, names, depth + 1);
            }
        }
        _ => {}
    }
}

fn value_has_secret(value: &Value, privacy: &PrivacyFilter, depth: usize) -> bool {
    if depth > 32 {
        return false;
    }
    match value {
        Value::String(s) => privacy.has_secret(s),
        Value::Array(a) => a.iter().any(|v| value_has_secret(v, privacy, depth + 1)),
        Value::Dictionary(d) => d.iter().any(|(k, v)| {
            // Nested keys that obviously hold credentials (kept verbatim
            // when not redacting).
            (privacy.redacts()
                && matches!(v, Value::String(_) | Value::Data(_))
                && [
                    "password",
                    "passwd",
                    "secret",
                    "apitoken",
                    "api_token",
                    "apikey",
                    "api_key",
                    "accesstoken",
                    "access_token",
                ]
                .contains(&k.to_ascii_lowercase().as_str()))
                || value_has_secret(v, privacy, depth + 1)
        }),
        _ => false,
    }
}

/// Merge `backup` keys over `current`. Returns the merged dictionary and the
/// keys whose value actually changes.
pub fn merge(current: &Dictionary, backup: &Dictionary) -> (Dictionary, Vec<String>) {
    let mut merged = current.clone();
    let mut changed = Vec::new();
    for (k, v) in backup {
        if current.get(k) != Some(v) {
            changed.push(k.clone());
        }
        merged.insert(k.clone(), v.clone());
    }
    (merged, changed)
}

/// Like [`merge`], but values are compared after removing `strip` nested keys
/// from the live values (the backup never contains them), and only keys that
/// really differ are replaced — unchanged keys keep their live value intact.
pub fn merge_stripped(
    current: &Dictionary,
    backup: &Dictionary,
    strip: &[String],
) -> (Dictionary, Vec<String>) {
    if strip.is_empty() {
        return merge(current, backup);
    }
    let mut merged = current.clone();
    let mut changed = Vec::new();
    for (k, v) in backup {
        let same = current.get(k).is_some_and(|cur| {
            let mut cur = cur.clone();
            strip_nested(&mut cur, strip, 0);
            &cur == v
        });
        if !same {
            changed.push(k.clone());
            merged.insert(k.clone(), v.clone());
        }
    }
    (merged, changed)
}

/// Whether two (optional) values are equal once `strip` nested keys are
/// removed from both — the comparison [`merge_stripped`] uses.
pub fn same_value(a: Option<&Value>, b: Option<&Value>, strip: &[String]) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) if strip.is_empty() => a == b,
        (Some(a), Some(b)) => {
            let (mut a, mut b) = (a.clone(), b.clone());
            strip_nested(&mut a, strip, 0);
            strip_nested(&mut b, strip, 0);
            a == b
        }
        _ => false,
    }
}

/// Rewrite absolute home paths inside string values (e.g. iTerm2 working
/// directories) when restoring onto a machine with a different home.
pub fn rewrite_home(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::String(s) => {
            if s.contains(from) {
                *s = crate::fsutil::replace_home(s, from, to);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| rewrite_home(v, from, to)),
        Value::Dictionary(d) => {
            for (_, v) in d.iter_mut() {
                rewrite_home(v, from, to);
            }
        }
        _ => {}
    }
}

pub fn write_plist(path: &Path, dict: &Dictionary) -> Result<()> {
    let mut buf = Vec::new();
    Value::Dictionary(dict.clone()).to_writer_xml(&mut buf)?;
    crate::fsutil::write_file(path, &buf, Some(0o600))
}

pub fn read_plist(path: &Path) -> Result<Dictionary> {
    let value =
        Value::from_file(path).with_context(|| format!("Failed to read {}", path.display()))?;
    match value {
        Value::Dictionary(d) => Ok(d),
        _ => bail!("{} is not a dictionary plist", path.display()),
    }
}

/// File name used to store a domain inside an item directory.
pub fn stored_name(domain: &str, current_host: bool) -> String {
    let safe: String = domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if current_host {
        format!("defaults/{safe}.currentHost.plist")
    } else {
        format!("defaults/{safe}.plist")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(keys: &[&str], all: bool, exclude: &[&str]) -> DefaultsSpec {
        DefaultsSpec {
            domain: "com.example".into(),
            current_host: false,
            keys: keys.iter().map(|s| s.to_string()).collect(),
            all_keys: all,
            exclude_keys: exclude.iter().map(|s| s.to_string()).collect(),
            strip_nested: vec!["book".into()],
        }
    }

    fn sample() -> Dictionary {
        let mut d = Dictionary::new();
        d.insert("autohide".into(), Value::Boolean(true));
        d.insert("tilesize".into(), Value::Integer(48.into()));
        d.insert("show-recents".into(), Value::Boolean(false));
        d.insert(
            "recent-apps".into(),
            Value::Array(vec![Value::String("x".into())]),
        );
        d.insert(
            "NSWindow Frame Main".into(),
            Value::String("0 0 100 100".into()),
        );
        d.insert("Theme".into(), Value::String("dark".into()));
        d.insert(
            "Webhook".into(),
            Value::String("token = abcdefghijklmnop1234".into()),
        );
        let mut nested = Dictionary::new();
        nested.insert("password".into(), Value::String("p".into()));
        d.insert("Profile".into(), Value::Dictionary(nested));
        d
    }

    #[test]
    fn allowlist_keeps_only_listed_keys() {
        let privacy = PrivacyFilter::new(&[]).unwrap();
        let (kept, dropped) = filter(
            &sample(),
            &spec(&["autohide", "show-recents", "tile*"], false, &[]),
            &privacy,
        )
        .unwrap();
        let mut keys: Vec<_> = kept.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, vec!["autohide", "show-recents", "tilesize"]);
        assert!(dropped.is_empty());
    }

    #[test]
    fn all_keys_applies_privacy() {
        let privacy = PrivacyFilter::new(&[]).unwrap();
        let (kept, dropped) = filter(&sample(), &spec(&[], true, &["Theme"]), &privacy).unwrap();
        assert!(kept.contains_key("autohide"));
        assert!(!kept.contains_key("Theme"), "excluded by exclude_keys");
        for k in [
            "recent-apps",
            "NSWindow Frame Main",
            "Webhook",
            "Profile",
            "show-recents",
        ] {
            assert!(!kept.contains_key(k), "{k} must be dropped");
            assert!(dropped.contains(&k.to_string()), "{k} must be reported");
        }
    }

    #[test]
    fn strips_nested_blobs() {
        let privacy = PrivacyFilter::new(&[]).unwrap();
        let mut tile = Dictionary::new();
        tile.insert("book".into(), Value::Data(vec![1, 2, 3]));
        tile.insert("file-label".into(), Value::String("Zed".into()));
        let mut outer = Dictionary::new();
        outer.insert("tile-data".into(), Value::Dictionary(tile));
        let mut d = Dictionary::new();
        d.insert(
            "persistent-apps".into(),
            Value::Array(vec![Value::Dictionary(outer)]),
        );
        let (kept, _) = filter(&d, &spec(&["persistent-apps"], false, &[]), &privacy).unwrap();
        let text = format!("{kept:?}");
        assert!(!text.contains("book"), "{text}");
        assert!(text.contains("Zed"));
        // The live value (with its blob) is considered identical to the stripped backup.
        let strip = vec!["book".to_string()];
        let (merged, changed) = merge_stripped(&d, &kept, &strip);
        assert!(changed.is_empty());
        assert_eq!(merged, d, "live blobs are kept when nothing changed");
    }

    #[test]
    fn merge_and_rewrite() {
        let mut cur = Dictionary::new();
        cur.insert("a".into(), Value::Integer(1.into()));
        cur.insert("keep".into(), Value::Boolean(true));
        let mut bak = Dictionary::new();
        bak.insert("a".into(), Value::Integer(2.into()));
        bak.insert("b".into(), Value::String("/Users/old/x".into()));
        let (mut merged, changed) = merge(&cur, &bak);
        assert_eq!(changed, vec!["a", "b"]);
        assert_eq!(merged.get("keep"), Some(&Value::Boolean(true)));
        let mut v = Value::Dictionary(merged.clone());
        rewrite_home(&mut v, "/Users/old", "/Users/new");
        merged = v.into_dictionary().unwrap();
        assert_eq!(merged.get("b"), Some(&Value::String("/Users/new/x".into())));
    }

    #[test]
    fn domain_validation() {
        for ok in [
            "NSGlobalDomain",
            "com.apple.dock",
            "-g",
            "-globalDomain",
            "Apple Global Domain",
        ] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in [
            "",
            " ",
            "/tmp/evil",
            "../x",
            "com.x/../../y",
            "-import",
            "a\nb",
        ] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
    }

    // R7: a domain from a tampered manifest never reaches `defaults`.
    #[test]
    fn invalid_domains_never_reach_defaults() {
        use crate::runner::mock::MockRunner;
        use std::sync::Arc;
        let home = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let env = crate::context::testing::live_env(home.path(), runner.clone());
        assert!(export(&env, "/tmp/evil.plist", false).is_err());
        assert!(import(&env, "/tmp/evil.plist", false, &Dictionary::new()).is_err());
        assert!(delete_key(&env, "-x", false, "k").is_err());
        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
    }

    #[test]
    fn same_value_ignores_stripped_keys() {
        let mut live = Dictionary::new();
        live.insert("book".into(), Value::Data(vec![1]));
        live.insert("label".into(), Value::String("Zed".into()));
        let mut stored = Dictionary::new();
        stored.insert("label".into(), Value::String("Zed".into()));
        let (l, s) = (Value::Dictionary(live), Value::Dictionary(stored));
        assert!(same_value(Some(&l), Some(&s), &["book".into()]));
        assert!(!same_value(Some(&l), Some(&s), &[]));
        assert!(same_value(None, None, &[]));
        assert!(!same_value(Some(&l), None, &[]));
    }

    #[test]
    fn plist_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("d.plist");
        write_plist(&p, &sample()).unwrap();
        assert_eq!(read_plist(&p).unwrap(), sample());
        assert_eq!(
            stored_name("NSGlobalDomain", true),
            "defaults/NSGlobalDomain.currentHost.plist"
        );
    }
}
