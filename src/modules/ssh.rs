//! SSH keys and client configuration (`~/.ssh`).
//!
//! Credential files are normally never backed up; this item is the explicit
//! exception the user opted into (backups live in a private Git repository).
//! `authorized_keys` is left out: it grants *inbound* access to this Mac and
//! should be set up deliberately on each machine.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use anyhow::Result;

use crate::catalog::FileSpec;
use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::{Detection, Group, Item};

const SSH_DIR: &str = "~/.ssh";

pub fn items() -> Vec<Box<dyn Item>> {
    vec![Box::new(Ssh)]
}

fn spec() -> FileSpec {
    let mut spec = FileSpec::dir(SSH_DIR, &["**"]);
    spec.exclude = vec![
        "authorized_keys".into(),
        "authorized_keys2".into(),
        // ssh-agent / ControlMaster leftovers and editor junk.
        "**/*.sock".into(),
        "**/*.lock".into(),
        "**/*~".into(),
    ];
    spec.max_size_kb = Some(256);
    // DER keys, a config with a non-UTF-8 comment: stored as bytes.
    spec.allow_binary = true;
    spec
}

/// Whether a file under `~/.ssh` holds a private key.
fn is_private_key(text: &str) -> bool {
    text.contains("PRIVATE KEY-----")
}

pub struct Ssh;

impl Item for Ssh {
    fn id(&self) -> &str {
        "cli.ssh"
    }

    fn group(&self) -> Group {
        Group::Cli
    }

    fn name(&self) -> &str {
        "SSH Keys & Config"
    }

    fn description(&self) -> &str {
        "Private/public keys, config, and known_hosts under ~/.ssh (excludes authorized_keys)"
    }

    fn detect(&self, env: &Env) -> Detection {
        let dir = env.expand(SSH_DIR);
        let Ok(rd) = fs::read_dir(&dir) else {
            return Detection::missing();
        };
        let mut files = 0;
        let mut keys = 0;
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() || e.file_name().to_string_lossy().starts_with("authorized_keys") {
                continue;
            }
            files += 1;
            if fs::read_to_string(&p).is_ok_and(|t| is_private_key(&t)) {
                keys += 1;
            }
        }
        if files == 0 {
            return Detection::missing();
        }
        Detection::found(format!(
            "{files} {} ({keys} {})",
            if files == 1 { "file" } else { "files" },
            if keys == 1 { "private key" } else { "private keys" }
        ))
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        cx.backup_trusted_path(&spec())?;
        if cx.env.privacy.redacts() {
            cx.note(
                "privacy.redact_secrets = true: private keys were not backed up, and secrets in config files were redacted",
            );
        }
        let keys = cx
            .record
            .files
            .iter()
            .filter(|f| {
                fs::read_to_string(cx.dir.join(&f.stored)).is_ok_and(|t| is_private_key(&t))
            })
            .count();
        if !cx.record.files.is_empty() {
            let files = cx.record.files.len();
            cx.summary(format!(
                "{files} {} ({keys} {})",
                if files == 1 { "file" } else { "files" },
                if keys == 1 { "private key" } else { "private keys" }
            ));
        }
        Ok(())
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        cx.restore_trusted_files()?;
        if cx.dry_run || cx.report.done.is_empty() {
            return Ok(());
        }
        // ssh refuses keys in a directory others can write to (new
        // directories are created 0755) and private keys others can read.
        // Never through a symlinked ~/.ssh (restore skipped it anyway).
        let dir = cx.env.expand(SSH_DIR);
        let real_dir = fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
        if real_dir {
            let mode = fs::metadata(&dir)?.permissions().mode() & 0o777;
            if mode != 0o700 {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            }
            for f in &cx.record.files {
                let dest = cx.env.home.join(&f.rel);
                let plain_file = fs::symlink_metadata(&dest).is_ok_and(|m| m.is_file());
                if plain_file && fs::read_to_string(&dest).is_ok_and(|t| is_private_key(&t)) {
                    let mode = fs::metadata(&dest)?.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        fs::set_permissions(&dest, fs::Permissions::from_mode(mode & 0o700))?;
                    }
                }
            }
        }
        if !cx.report.done.is_empty() || !cx.report.planned.is_empty() {
            cx.note("If a private key has a passphrase, you will be prompted on first use; run `ssh-add --apple-use-keychain <key>` to store it in Keychain");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    const KEY: &str = concat!("-----BEGIN OPENSSH PRIV", "ATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIV", "ATE KEY-----\n");

    #[test]
    fn backs_up_and_restores_ssh_with_safe_modes() {
        let src = tempfile::tempdir().unwrap();
        let ssh = src.path().join(".ssh");
        fs::create_dir_all(ssh.join("config.d")).unwrap();
        fs::write(ssh.join("id_ed25519"), KEY).unwrap();
        fs::set_permissions(ssh.join("id_ed25519"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(ssh.join("id_ed25519.pub"), "ssh-ed25519 AAAA me@mac\n").unwrap();
        fs::write(ssh.join("config"), "Host gh\n  HostName github.com\n").unwrap();
        fs::write(ssh.join("config.d/work"), "Host work\n").unwrap();
        fs::write(ssh.join("known_hosts"), "github.com ssh-ed25519 AAAA\n").unwrap();
        fs::write(ssh.join("authorized_keys"), "ssh-ed25519 BBBB other\n").unwrap();
        fs::write(ssh.join("history.log"), "private\n").unwrap();

        // The default: secrets kept (backups go to a private repository).
        let env = testing::env(src.path(), Arc::new(MockRunner::new())).with_redaction(false);
        assert!(!env.privacy.redacts());
        assert!(Ssh.detect(&env).present);
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Ssh, &env, snap.path()).unwrap();
        let rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                ".ssh/config",
                ".ssh/config.d/work",
                ".ssh/id_ed25519",
                ".ssh/id_ed25519.pub",
                ".ssh/known_hosts"
            ]
        );
        assert_eq!(
            fs::read_to_string(snap.path().join("home/.ssh/id_ed25519")).unwrap(),
            KEY
        );
        assert!(record.summary.contains("1 private key"), "{}", record.summary);
        assert!(record.excluded.iter().any(|e| e.path.ends_with("history.log")));

        // Other items still can't read ~/.ssh.
        let mut other = crate::context::BackupCx::new(
            &env,
            snap.path().join("other"),
            crate::manifest::ItemRecord::new("cli.x", Group::Cli, "x"),
        );
        other.backup_path(&spec()).unwrap();
        assert!(other.record.files.is_empty());

        let dst = tempfile::tempdir().unwrap();
        let env2 = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let report = testing::restore(&Ssh, &env2, snap.path(), &record, false).unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let mode = |p: &str| fs::metadata(dst.path().join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(".ssh"), 0o700);
        assert_eq!(mode(".ssh/id_ed25519"), 0o600);
        assert_eq!(fs::read_to_string(dst.path().join(".ssh/id_ed25519")).unwrap(), KEY);
        assert!(!dst.path().join(".ssh/authorized_keys").exists());
    }

    #[test]
    fn links_out_of_ssh_and_foreign_paths_are_refused() {
        let src = tempfile::tempdir().unwrap();
        let h = src.path();
        fs::create_dir_all(h.join(".ssh")).unwrap();
        fs::create_dir_all(h.join(".aws")).unwrap();
        fs::write(h.join(".aws/credentials"), "[default]\naws_secret_access_key=x\n").unwrap();
        std::os::unix::fs::symlink(h.join(".aws/credentials"), h.join(".ssh/aws_link")).unwrap();
        fs::write(h.join(".ssh/config"), "Host x\n").unwrap();
        let env = testing::env(h, Arc::new(MockRunner::new())).with_redaction(false);
        let snap = tempfile::tempdir().unwrap();
        let mut record = testing::backup(&Ssh, &env, snap.path()).unwrap();
        let rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(rels, vec![".ssh/config"]);
        assert!(record.excluded.iter().any(|e| e.path.ends_with("aws_link")));

        // A tampered record can't make the SSH item write outside ~/.ssh or
        // install authorized_keys.
        for (rel, stored) in [(".aws/credentials", "home/.aws/credentials"), (".ssh/authorized_keys", "home/.ssh/authorized_keys")] {
            crate::fsutil::write_file(&snap.path().join(stored), b"x\n", Some(0o600)).unwrap();
            record.files.push(crate::manifest::FileEntry {
                rel: rel.into(),
                stored: stored.into(),
                size: 2,
                mode: 0o600,
                redactions: vec![],
                was_symlink: false,
            });
        }
        let dst = tempfile::tempdir().unwrap();
        let env2 = testing::env(dst.path(), Arc::new(MockRunner::new()));
        let report = testing::restore(&Ssh, &env2, snap.path(), &record, false).unwrap();
        assert!(dst.path().join(".ssh/config").exists());
        assert!(!dst.path().join(".aws/credentials").exists());
        assert!(!dst.path().join(".ssh/authorized_keys").exists());
        assert_eq!(report.failed.len(), 2, "{:?}", report.failed);
    }

    #[test]
    fn redaction_on_skips_private_keys() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join(".ssh")).unwrap();
        fs::write(src.path().join(".ssh/id_ed25519"), KEY).unwrap();
        fs::write(src.path().join(".ssh/config"), "Host x\n  SetEnv OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n").unwrap();
        let env = testing::env(src.path(), Arc::new(MockRunner::new()));
        let snap = tempfile::tempdir().unwrap();
        let record = testing::backup(&Ssh, &env, snap.path()).unwrap();
        let rels: Vec<&str> = record.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(rels, vec![".ssh/config"]);
        assert!(!fs::read_to_string(snap.path().join("home/.ssh/config")).unwrap().contains("sk-abc"));
    }
}
