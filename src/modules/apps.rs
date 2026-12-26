//! GUI applications: Homebrew casks, Mac App Store apps and everything else.
//!
//! The inventory comes from scanning `/Applications` (system-wide) and
//! `~/Applications` (relative to [`Env::home`], so sandbox mode works), plus
//! plain sub-folders one level deep (vendor folders). Every bundle is
//! classified as
//! * **App Store** — it carries `Contents/_MASReceipt/receipt`, or it is a
//!   wrapped iPhone/iPad app (`Wrapper/iTunesMetadata.plist`),
//! * **Homebrew cask** — `brew` installed it (cask artifacts / Caskroom links),
//! * **manual** — everything else. For these an *offline* lookup in Homebrew's
//!   cached cask API finds a cask that installs the same app (verified by the
//!   bundle id) so that restore can still automate them.
//!
//! Only names, bundle ids, versions and App Store ids are stored — never
//! anything from the App Store receipts / account metadata.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::{BackupCx, Env, RestoreCx};
use crate::modules::homebrew::brew_change;
use crate::modules::{Detection, Group, Item};
use crate::runner::Cmd;

/// System-wide application folder.
const SYSTEM_APPS: &str = "/Applications";
const CASKS_FILE: &str = "casks.json";
const APPSTORE_FILE: &str = "appstore.json";
const MANUAL_FILE: &str = "manual.json";
/// Timeout for quick read-only queries (`brew list`, `mdls`, `mas list`).
const QUICK: Duration = Duration::from_secs(30);
/// Timeout for `brew info --json` (slower with many casks).
const SLOW: Duration = Duration::from_secs(180);

/// Apple apps shipped with macOS that can show up in `/Applications`
/// (lowercase bundle ids).
const APPLE_SYSTEM_IDS: &[&str] = &["com.apple.safari"];
/// Browser-generated web app shims: re-created by the browser, not installable.
const WEB_APP_PREFIXES: &[&str] = &[
    "com.google.chrome.app.",
    "com.microsoft.edgemac.app.",
    "com.brave.browser.app.",
    "com.vivaldi.vivaldi.app.",
    "org.chromium.chromium.app.",
    "com.apple.safari.webapp.",
];

pub fn items() -> Vec<Box<dyn Item>> {
    [Kind::Casks, Kind::AppStore, Kind::Manual]
        .into_iter()
        .map(|kind| Box::new(AppsItem::new(kind, SYSTEM_APPS)) as Box<dyn Item>)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Casks,
    AppStore,
    Manual,
}

pub struct AppsItem {
    kind: Kind,
    /// System-wide application folder (`/Applications`; a temp dir in tests).
    system_root: PathBuf,
}

impl AppsItem {
    fn new(kind: Kind, system_root: impl Into<PathBuf>) -> Self {
        AppsItem {
            kind,
            system_root: system_root.into(),
        }
    }

    fn user_root(&self, env: &Env) -> PathBuf {
        env.home.join("Applications")
    }

    fn scan(&self, env: &Env) -> Vec<Bundle> {
        scan_roots(&self.system_root, &self.user_root(env))
    }

    fn present(&self, env: &Env) -> Present {
        Present::new(
            self.scan(env),
            self.system_root.clone(),
            self.user_root(env),
        )
    }
}

impl Item for AppsItem {
    fn id(&self) -> &str {
        match self.kind {
            Kind::Casks => "apps.casks",
            Kind::AppStore => "apps.appstore",
            Kind::Manual => "apps.manual",
        }
    }

    fn group(&self) -> Group {
        Group::Apps
    }

    fn name(&self) -> &str {
        match self.kind {
            Kind::Casks => "Homebrew Cask Apps",
            Kind::AppStore => "App Store Apps",
            Kind::Manual => "Other Apps (Manual)",
        }
    }

    fn description(&self) -> &str {
        match self.kind {
            Kind::Casks => "Apps and fonts installed via `brew install --cask`; missing casks are installed automatically",
            Kind::AppStore => "Mac App Store apps; restored via `mas` or listed with App Store links",
            Kind::Manual => "Other manually installed apps; automatically installed via Homebrew Cask when matched",
        }
    }

    fn detect(&self, env: &Env) -> Detection {
        match self.kind {
            Kind::Casks => {
                if !env.has("brew") {
                    return Detection::missing_because("Homebrew not installed");
                }
                match brew_cask_list(env) {
                    Some(list) if !list.is_empty() => {
                        let n = list.len();
                        Detection::found(format!("{n} {}", if n == 1 { "cask" } else { "casks" }))
                    }
                    Some(_) => Detection::missing_because("no Homebrew casks installed"),
                    None => Detection::missing_because("failed to list casks"),
                }
            }
            Kind::AppStore => {
                let n = self
                    .scan(env)
                    .iter()
                    .filter(|b| classify(b, &HashMap::new()) == Some(Source::AppStore))
                    .count();
                if n > 0 {
                    Detection::found(format!(
                        "{n} App Store {}",
                        if n == 1 { "app" } else { "apps" }
                    ))
                } else {
                    Detection::missing_because("no App Store apps")
                }
            }
            Kind::Manual => {
                // Caskroom links only: no `brew info` here, detect must stay fast.
                let casks = app_to_cask(&caskroom_entries(env));
                let n = self
                    .scan(env)
                    .iter()
                    .filter(|b| classify(b, &casks) == Some(Source::Manual))
                    .count();
                if n > 0 {
                    Detection::found(format!("{n} {}", if n == 1 { "app" } else { "apps" }))
                } else {
                    Detection::missing()
                }
            }
        }
    }

    fn backup(&self, cx: &mut BackupCx) -> Result<()> {
        match self.kind {
            Kind::Casks => self.backup_casks(cx),
            Kind::AppStore => self.backup_appstore(cx),
            Kind::Manual => self.backup_manual(cx),
        }
    }

    fn restore(&self, cx: &mut RestoreCx) -> Result<()> {
        match self.kind {
            Kind::Casks => self.restore_casks(cx),
            Kind::AppStore => self.restore_appstore(cx),
            Kind::Manual => self.restore_manual(cx),
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshot data
//
// Field names deliberately avoid words like "token"/"key": artifacts pass the
// secret scrubber, which treats `"token": "<long value>"` as a credential.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CasksFile {
    #[serde(default)]
    casks: Vec<CaskEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct CaskEntry {
    /// Short cask name as printed by `brew list --cask`.
    cask: String,
    /// `<user>/<tap>/<cask>` for casks from third-party taps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// App bundles the cask installs (file names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    apps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bundle_ids: Vec<String>,
}

impl CaskEntry {
    /// Name to pass to `brew install --cask` (the full name auto-taps).
    fn install_name(&self) -> &str {
        self.full_name.as_deref().unwrap_or(&self.cask)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AppsFile {
    #[serde(default)]
    apps: Vec<AppEntry>,
}

/// An App Store or manually installed app.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct AppEntry {
    /// Display name (bundle file name without `.app`).
    name: String,
    /// Bundle file name, e.g. `Zed.app`.
    file: String,
    /// Path below the application folder when inside a sub-folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rel: Option<String>,
    /// Installed in `~/Applications`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    user: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// Mac App Store id (`kMDItemAppStoreAdamID` / `itemId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_store_id: Option<u64>,
    /// Wrapped iPhone/iPad app (can only be installed from the App Store UI).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ios: bool,
    /// TestFlight beta build (reinstall through TestFlight, not mas).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    testflight: bool,
    /// Homebrew cask that installs this app (verified via the bundle id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cask_candidate: Option<String>,
    /// Cask with the same app name but unverified bundle id (hint only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cask_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    homepage: Option<String>,
}

impl AppEntry {
    fn from_bundle(b: &Bundle) -> Self {
        AppEntry {
            name: b.stem().to_string(),
            file: b.file.clone(),
            rel: (b.rel != b.file).then(|| b.rel.clone()),
            user: b.user,
            bundle_name: b.bundle_name.clone().filter(|n| n != b.stem()),
            bundle_id: b.bundle_id.clone(),
            version: b.version.clone(),
            app_store_id: b.store_id,
            ios: b.ios,
            ..Default::default()
        }
    }

    fn store_link(&self) -> Option<String> {
        self.app_store_id
            .map(|id| format!("macappstore://apps.apple.com/app/id{id}"))
    }
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

impl AppsItem {
    fn backup_casks(&self, cx: &mut BackupCx) -> Result<()> {
        let env = cx.env;
        let Some(state) = cask_state(env, true) else {
            return Ok(());
        };
        if !state.info_ok {
            cx.warn("Failed to fetch cask details (`brew info` failed); saved cask names only");
        }
        let mut casks = state.entries;
        if casks.is_empty() {
            return Ok(());
        }
        let ids: HashMap<String, String> = self
            .scan(env)
            .into_iter()
            .filter_map(|b| Some((b.file.to_lowercase(), b.bundle_id?)))
            .collect();
        for c in &mut casks {
            c.bundle_ids = c
                .apps
                .iter()
                .filter_map(|a| ids.get(&a.to_lowercase()).cloned())
                .collect();
        }
        let with_apps = casks.iter().filter(|c| !c.apps.is_empty()).count();
        cx.write_json(
            CASKS_FILE,
            &CasksFile {
                casks: casks.clone(),
            },
        )?;
        let nc = casks.len();
        cx.summary(format!(
            "{nc} {} ({with_apps} {})",
            if nc == 1 { "cask" } else { "casks" },
            if with_apps == 1 { "app" } else { "apps" }
        ));
        Ok(())
    }

    fn backup_appstore(&self, cx: &mut BackupCx) -> Result<()> {
        let env = cx.env;
        let bundles: Vec<Bundle> = self
            .scan(env)
            .into_iter()
            .filter(|b| classify(b, &HashMap::new()) == Some(Source::AppStore))
            .collect();
        if bundles.is_empty() {
            return Ok(());
        }
        let mut apps: Vec<AppEntry> = bundles.iter().map(AppEntry::from_bundle).collect();

        // App Store ids of macOS apps via Spotlight metadata (one batched call).
        let need: Vec<usize> = (0..apps.len())
            .filter(|&i| apps[i].app_store_id.is_none() && !apps[i].ios)
            .collect();
        let paths: Vec<&Path> = need.iter().map(|&i| bundles[i].path.as_path()).collect();
        for (&i, id) in need.iter().zip(store_ids(env, &paths)) {
            apps[i].app_store_id = id;
        }
        // Spotlight reports 0 for TestFlight betas (and unindexed apps): read
        // the App Store metadata attribute instead.
        for (i, b) in bundles.iter().enumerate() {
            if apps[i].app_store_id.is_none()
                && !apps[i].ios
                && let Some(meta) = store_metadata(env, &b.path)
            {
                apps[i].app_store_id = meta.item_id;
                apps[i].testflight = meta.beta;
            }
        }
        // Fallback: `mas list` (matched by name) when mas happens to be installed.
        if apps.iter().any(|a| a.app_store_id.is_none())
            && env.has("mas")
            && let Some(out) = env.query_stdout(Cmd::new("mas").arg("list").timeout(Some(QUICK)))
        {
            let listed = parse_mas_list(&out);
            for app in apps.iter_mut().filter(|a| a.app_store_id.is_none()) {
                let names = [Some(app.name.as_str()), app.bundle_name.as_deref()];
                app.app_store_id = listed
                    .iter()
                    .find(|(_, n)| names.iter().flatten().any(|m| m.eq_ignore_ascii_case(n)))
                    .map(|(id, _)| *id);
            }
        }
        sort_apps(&mut apps);
        let missing_ids = apps.iter().filter(|a| a.app_store_id.is_none()).count();
        let ios = apps.iter().filter(|a| a.ios).count();
        let betas = apps.iter().filter(|a| a.testflight).count();
        cx.write_json(APPSTORE_FILE, &AppsFile { apps: apps.clone() })?;
        let n = apps.len();
        let mut summary = format!("{n} App Store {}", if n == 1 { "app" } else { "apps" });
        let mut extra = Vec::new();
        if ios > 0 {
            extra.push(format!(
                "{ios} iPhone/iPad {}",
                if ios == 1 { "app" } else { "apps" }
            ));
        }
        if betas > 0 {
            extra.push(format!(
                "{betas} TestFlight {}",
                if betas == 1 { "beta" } else { "betas" }
            ));
        }
        if !extra.is_empty() {
            summary.push_str(&format!(" (including {})", extra.join(", ")));
        }
        cx.summary(summary);
        if missing_ids > 0 {
            cx.note(format!(
                "{missing_ids} {} had no App Store ID; search and install manually in the App Store",
                if missing_ids == 1 { "app" } else { "apps" }
            ));
        }
        Ok(())
    }

    fn backup_manual(&self, cx: &mut BackupCx) -> Result<()> {
        let env = cx.env;
        let casks = cask_state(env, true)
            .map(|s| app_to_cask(&s.entries))
            .unwrap_or_default();
        let bundles: Vec<Bundle> = self
            .scan(env)
            .into_iter()
            .filter(|b| classify(b, &casks) == Some(Source::Manual))
            .collect();
        if bundles.is_empty() {
            return Ok(());
        }
        let index = CaskIndex::load(env);
        let mut apps: Vec<AppEntry> = bundles.iter().map(AppEntry::from_bundle).collect();
        if let Some(index) = &index {
            for app in &mut apps {
                apply_candidate(app, index);
            }
        } else if env.has("brew") {
            cx.note(
                "Homebrew cask cache not found; could not match apps to casks (run `brew update` and back up again)",
            );
        }
        sort_apps(&mut apps);
        let auto = apps.iter().filter(|a| a.cask_candidate.is_some()).count();
        cx.write_json(MANUAL_FILE, &AppsFile { apps: apps.clone() })?;
        let n = apps.len();
        let app_word = if n == 1 { "app" } else { "apps" };
        cx.summary(if auto > 0 {
            format!("{n} {app_word} ({auto} installable via Homebrew Cask)")
        } else {
            format!("{n} {app_word}")
        });
        Ok(())
    }
}

fn sort_apps(apps: &mut [AppEntry]) {
    apps.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.user.cmp(&b.user))
    });
}

/// Fill `cask_candidate` / `cask_hint` / `homepage` from the offline cask index.
fn apply_candidate(app: &mut AppEntry, index: &CaskIndex) {
    if let Some(c) = index.find(&app.file, app.bundle_id.as_deref()) {
        if c.verified {
            app.cask_candidate = Some(c.cask);
            app.cask_hint = None;
        } else if app.cask_candidate.is_none() {
            app.cask_hint = Some(c.cask);
        }
        if app.homepage.is_none() {
            app.homepage = c.homepage;
        }
    }
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

impl AppsItem {
    fn restore_casks(&self, cx: &mut RestoreCx) -> Result<()> {
        let env = cx.env;
        let Some(file) = cx.read_json::<CasksFile>(CASKS_FILE)? else {
            cx.skipped("No cask list in snapshot");
            return Ok(());
        };
        if file.casks.is_empty() {
            return Ok(());
        }
        if !cx.has_tool("brew") {
            let names: Vec<&str> = file.casks.iter().map(|c| c.cask.as_str()).collect();
            let retry = cx.retry_command(&["apps.casks"]);
            let n = names.len();
            cx.manual(format!(
                "Homebrew not found; {n} {} not installed ({}): restore \"Homebrew Packages\" or install Homebrew (https://brew.sh) first, then run {retry}",
                if n == 1 { "cask" } else { "casks" },
                abbreviate(&names, 8)
            ));
            return Ok(());
        }
        let installed: HashSet<String> = match brew_cask_list(env) {
            Some(list) => list.into_iter().collect(),
            // Homebrew only exists in the plan (dry-run on a fresh Mac).
            None if cx.tool_simulated("brew") => HashSet::new(),
            None => {
                // Installing "everything" would reinstall (or upgrade) what
                // is already there.
                cx.manual("Failed to list installed casks (`brew list --cask` failed); skipped to avoid reinstalling. Check Homebrew (`brew doctor`) and re-run restore for \"Homebrew Cask Apps\"");
                return Ok(());
            }
        };
        let present = self.present(env);
        let mut pending = Vec::new();
        let mut unmanaged = Vec::new();
        for c in &file.casks {
            if installed.contains(&c.cask) || installed.contains(short_name(c.install_name())) {
                cx.skipped(format!("{} already installed", c.cask));
            } else if let Some(app) = c
                .apps
                .iter()
                .find(|a| present.has_file(a))
                .cloned()
                .or_else(|| {
                    c.bundle_ids
                        .iter()
                        .any(|id| present.has_id(Some(id.as_str())))
                        .then(|| c.apps.first().cloned().unwrap_or_else(|| c.cask.clone()))
                })
            {
                cx.skipped(format!(
                    "{app} already exists (not managed by Homebrew); skipping {}",
                    c.cask
                ));
                unmanaged.push(format!("{} ({})", app, c.cask));
            } else {
                pending.push(c);
            }
        }
        if !unmanaged.is_empty() {
            cx.note(format!(
                "These apps already exist outside Homebrew and were skipped: {}. To adopt them into Homebrew, run `brew install --cask --adopt <cask>`",
                unmanaged.join(", ")
            ));
        }
        // One cask per command so a single failure doesn't block the others.
        for c in pending {
            cx.exec(brew_change(["install", "--cask", c.install_name()]))?;
        }
        Ok(())
    }

    fn restore_appstore(&self, cx: &mut RestoreCx) -> Result<()> {
        let env = cx.env;
        let Some(file) = cx.read_json::<AppsFile>(APPSTORE_FILE)? else {
            cx.skipped("No App Store app list in snapshot");
            return Ok(());
        };
        let present = self.present(env);
        let mut mas = cx.has_tool("mas");
        let mas_ids: HashSet<u64> = if mas {
            env.query_stdout(Cmd::new("mas").arg("list").timeout(Some(QUICK)))
                .map(|o| parse_mas_list(&o).into_iter().map(|(id, _)| id).collect())
                .unwrap_or_default()
        } else {
            HashSet::new()
        };

        let mut auto: Vec<&AppEntry> = Vec::new();
        let mut by_hand: Vec<&AppEntry> = Vec::new();
        for app in &file.apps {
            if present.has_entry(app) || app.app_store_id.is_some_and(|id| mas_ids.contains(&id)) {
                cx.skipped(format!("{} already installed", app.name));
            } else if app.ios || app.testflight || app.app_store_id.is_none() {
                by_hand.push(app);
            } else {
                auto.push(app);
            }
        }

        if !auto.is_empty() && !mas {
            if cx.has_tool("brew") {
                let n = auto.len();
                if cx.confirm(
                    &format!(
                        "Install `mas` to automatically install {n} App Store {}?",
                        if n == 1 { "app" } else { "apps" }
                    ),
                    true,
                ) {
                    let ok = cx.exec(brew_change(["install", "mas"]))?;
                    cx.plan_tool("mas");
                    // Planned (dry-run / sandbox) counts as available so the plan is complete.
                    mas = ok && (!cx.can_mutate() || env.has("mas"));
                }
            } else {
                cx.note("Install Homebrew and `mas` (`brew install mas`) to automate App Store installs");
            }
        }
        if mas {
            let mut failed = 0;
            for app in auto {
                let id = app.app_store_id.unwrap_or_default().to_string();
                if !cx.try_exec(Cmd::new("mas").args(["install", id.as_str()]))? {
                    failed += 1;
                    by_hand.push(app);
                }
            }
            if failed > 0 {
                cx.note("`mas install` failures are usually caused by not being signed in to the App Store or macOS restrictions; install manually from the App Store");
            }
        } else {
            by_hand.extend(auto);
        }

        for app in by_hand {
            if app.testflight {
                cx.manual(format!("Reinstall \"{}\" via TestFlight (beta)", app.name));
                continue;
            }
            let what = if app.ios { " (iPhone/iPad app)" } else { "" };
            match app.store_link() {
                Some(link) => cx.manual(format!("Install \"{}\"{what} from the App Store: {link}", app.name)),
                None => cx.manual(format!("Search and install \"{}\"{what} in the App Store", app.name)),
            }
        }
        Ok(())
    }

    fn restore_manual(&self, cx: &mut RestoreCx) -> Result<()> {
        let env = cx.env;
        let Some(file) = cx.read_json::<AppsFile>(MANUAL_FILE)? else {
            cx.skipped("No manual app list in snapshot");
            return Ok(());
        };
        let present = self.present(env);
        let mut missing: Vec<AppEntry> = Vec::new();
        for app in &file.apps {
            if present.has_entry(app) {
                cx.skipped(format!("{} already installed", app.name));
            } else {
                missing.push(app.clone());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let brew = cx.has_tool("brew");
        // Apps without a recorded candidate: try this machine's cask cache too.
        if brew
            && missing.iter().any(|a| a.cask_candidate.is_none())
            && let Some(index) = CaskIndex::load(env)
        {
            for app in missing.iter_mut().filter(|a| a.cask_candidate.is_none()) {
                apply_candidate(app, &index);
            }
        }

        let (mut auto, mut by_hand): (Vec<AppEntry>, Vec<AppEntry>) = missing
            .into_iter()
            .partition(|a| brew && a.cask_candidate.is_some());
        if !auto.is_empty() {
            let installed: HashSet<String> = brew_cask_list(env)
                .unwrap_or_default()
                .into_iter()
                .collect();
            auto.retain(|a| {
                let cask = a.cask_candidate.as_deref().unwrap_or_default();
                if installed.contains(short_name(cask)) {
                    cx.skipped(format!("Cask {cask} for {} is already installed", a.name));
                    cx.note(format!(
                        "\"{}\" was not found, but cask {cask} is installed; run `brew reinstall --cask {cask}`",
                        a.name
                    ));
                    false
                } else {
                    true
                }
            });
        }
        if !auto.is_empty() {
            let list: Vec<String> = auto
                .iter()
                .map(|a| {
                    format!(
                        "{} ({})",
                        a.name,
                        a.cask_candidate.as_deref().unwrap_or_default()
                    )
                })
                .collect();
            let n = auto.len();
            let prompt = format!(
                "{n} {} can be installed automatically via Homebrew Cask: {}. Install now?",
                if n == 1 { "app" } else { "apps" },
                list.join(", ")
            );
            if cx.confirm(&prompt, true) {
                let mut done: HashSet<String> = HashSet::new();
                for app in auto {
                    let cask = app.cask_candidate.clone().unwrap_or_default();
                    if !done.insert(cask.clone()) {
                        continue;
                    }
                    if !cx.exec(brew_change(["install", "--cask", cask.as_str()]))? {
                        by_hand.push(app);
                    }
                }
            } else {
                by_hand.extend(auto);
            }
        }
        for app in by_hand {
            cx.manual(manual_instruction(&app, brew));
        }
        Ok(())
    }
}

fn manual_instruction(app: &AppEntry, brew: bool) -> String {
    let mut msg = format!("Install \"{}\" manually", app.name);
    let mut extra = Vec::new();
    if let Some(cask) = &app.cask_candidate {
        if brew {
            extra.push(format!("or run `brew install --cask {cask}`"));
        } else {
            extra.push(format!("after installing Homebrew, run `brew install --cask {cask}`"));
        }
    } else if let Some(hint) = &app.cask_hint {
        extra.push(format!("possibly `brew install --cask {hint}`, unverified"));
    }
    if let Some(home) = &app.homepage {
        extra.insert(0, home.clone());
    }
    if app.user {
        extra.push("previously in ~/Applications".to_string());
    }
    if !extra.is_empty() {
        msg.push_str(&format!(" ({})", extra.join("; ")));
    }
    msg
}

fn abbreviate(names: &[&str], max: usize) -> String {
    let mut s = names
        .iter()
        .take(max)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > max {
        s.push_str(&format!(", … ({} total)", names.len()));
    }
    s
}

/// `user/tap/name` → `name`.
fn short_name(full: &str) -> &str {
    full.rsplit('/').next().unwrap_or(full)
}

/// What is installed on this machine (for idempotent restores).
struct Present {
    files: HashSet<String>,
    ids: HashSet<String>,
    system_root: PathBuf,
    user_root: PathBuf,
}

impl Present {
    fn new(bundles: Vec<Bundle>, system_root: PathBuf, user_root: PathBuf) -> Self {
        let mut files = HashSet::new();
        let mut ids = HashSet::new();
        for b in bundles {
            files.insert(b.file.to_lowercase());
            if let Some(id) = b.bundle_id {
                ids.insert(id.to_lowercase());
            }
        }
        Present {
            files,
            ids,
            system_root,
            user_root,
        }
    }

    fn has_id(&self, id: Option<&str>) -> bool {
        id.is_some_and(|id| self.ids.contains(&id.to_lowercase()))
    }

    fn has_file(&self, file: &str) -> bool {
        if self.files.contains(&file.to_lowercase()) {
            return true;
        }
        safe_rel(file).is_some_and(|rel| {
            self.system_root.join(rel).exists() || self.user_root.join(rel).exists()
        })
    }

    fn has_entry(&self, app: &AppEntry) -> bool {
        if self.has_id(app.bundle_id.as_deref()) || self.has_file(&app.file) {
            return true;
        }
        let root = if app.user {
            &self.user_root
        } else {
            &self.system_root
        };
        app.rel
            .as_deref()
            .and_then(safe_rel)
            .is_some_and(|rel| root.join(rel).exists())
    }
}

/// A relative path without `..` / absolute components.
fn safe_rel(rel: &str) -> Option<&Path> {
    let p = Path::new(rel);
    (!rel.is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)))).then_some(p)
}

// ---------------------------------------------------------------------------
// Application scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Bundle {
    /// Bundle file name, e.g. `IINA.app`.
    file: String,
    /// Path relative to its application folder (`Vendor/X.app` in sub-folders).
    rel: String,
    /// Lives in `~/Applications`.
    user: bool,
    path: PathBuf,
    /// `CFBundleDisplayName` / `CFBundleName`.
    bundle_name: Option<String>,
    bundle_id: Option<String>,
    version: Option<String>,
    /// Installed from the Mac App Store.
    mas: bool,
    /// Wrapped iPhone/iPad app.
    ios: bool,
    /// App Store id when known from the bundle itself (wrapped iOS apps).
    store_id: Option<u64>,
    /// Why the bundle is not part of the inventory (macOS app, web app shim).
    skip: Option<&'static str>,
}

impl Bundle {
    fn stem(&self) -> &str {
        app_stem(&self.file)
    }
}

fn app_stem(file: &str) -> &str {
    if is_app_file(file) {
        file.get(..file.len() - 4).unwrap_or(file)
    } else {
        file
    }
}

fn is_app_file(name: &str) -> bool {
    name.len() > 4 && name.to_ascii_lowercase().ends_with(".app")
}

/// Non-hidden directory entries sorted by name.
fn list_dir(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = rd
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
        .filter(|(n, _)| !n.starts_with('.'))
        .collect();
    out.sort();
    out
}

/// Scan both application folders (top level + plain sub-folders one level deep).
fn scan_roots(system: &Path, user: &Path) -> Vec<Bundle> {
    let mut out = Vec::new();
    for (root, is_user) in [(system, false), (user, true)] {
        for (name, path) in list_dir(root) {
            if is_app_file(&name) {
                out.extend(read_bundle(&path, &name, &name, is_user, None));
            } else if is_plain_folder(&name, &path) {
                for (child, child_path) in list_dir(&path) {
                    if is_app_file(&child) {
                        let rel = format!("{name}/{child}");
                        out.extend(read_bundle(&child_path, &child, &rel, is_user, Some(&name)));
                    }
                }
            }
        }
    }
    out
}

fn is_plain_folder(name: &str, path: &Path) -> bool {
    let lower = name.to_lowercase();
    // `X.app.bak`, browser web-app folders ("Chrome Apps.localized").
    if lower.contains(".app") || lower.ends_with(" apps.localized") {
        return false;
    }
    fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

fn read_bundle(
    path: &Path,
    file: &str,
    rel: &str,
    user: bool,
    folder: Option<&str>,
) -> Option<Bundle> {
    let mut b = Bundle {
        file: file.to_string(),
        rel: rel.to_string(),
        user,
        path: path.to_path_buf(),
        ..Default::default()
    };
    if !path.is_dir() {
        return None;
    }
    let info_path = path.join("Contents/Info.plist");
    let info = if info_path.is_file() {
        b.mas = path.join("Contents/_MASReceipt/receipt").is_file();
        read_dict(&info_path)
    } else {
        // Not a bundle unless it is a wrapped iPhone/iPad app.
        let inner = wrapped_bundle(path)?;
        b.ios = true;
        b.mas = true;
        read_ios_metadata(path, &mut b);
        read_dict(&inner.join("Info.plist"))
    };
    if let Some(d) = &info {
        if let Some(id) = plist_str(d, "CFBundleIdentifier") {
            b.bundle_id = Some(id);
        }
        if let Some(v) =
            plist_str(d, "CFBundleShortVersionString").or_else(|| plist_str(d, "CFBundleVersion"))
        {
            b.version = Some(v);
        }
        b.bundle_name =
            plist_str(d, "CFBundleDisplayName").or_else(|| plist_str(d, "CFBundleName"));
    }
    b.skip = skip_reason(&b, folder, is_system_link(path));
    Some(b)
}

/// Symlink into the sealed system volume (e.g. `/Applications/Safari.app`).
fn is_system_link(path: &Path) -> bool {
    let is_link = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    is_link
        && fs::canonicalize(path)
            .map(|real| real.starts_with("/System"))
            .unwrap_or(false)
}

fn skip_reason(b: &Bundle, folder: Option<&str>, system_link: bool) -> Option<&'static str> {
    if system_link {
        return Some("built-in macOS app");
    }
    let id = b.bundle_id.as_deref().unwrap_or_default().to_lowercase();
    if WEB_APP_PREFIXES.iter().any(|p| id.starts_with(p)) {
        return Some("web app");
    }
    if id.starts_with("com.apple.")
        && !b.mas
        && (APPLE_SYSTEM_IDS.contains(&id.as_str()) || folder == Some("Utilities"))
    {
        return Some("built-in macOS app");
    }
    None
}

/// Inner bundle of a wrapped iPhone/iPad app.
fn wrapped_bundle(path: &Path) -> Option<PathBuf> {
    let link = path.join("WrappedBundle");
    if link.join("Info.plist").is_file() {
        return Some(link);
    }
    list_dir(&path.join("Wrapper"))
        .into_iter()
        .find(|(n, p)| is_app_file(n) && p.join("Info.plist").is_file())
        .map(|(_, p)| p)
}

/// Read only the App Store id / bundle id / version from `iTunesMetadata.plist`
/// (it also contains account information, which is never touched).
fn read_ios_metadata(path: &Path, b: &mut Bundle) {
    let Some(d) = read_dict(&path.join("Wrapper/iTunesMetadata.plist")) else {
        return;
    };
    b.store_id = d.get("itemId").and_then(|v| {
        v.as_unsigned_integer()
            .or_else(|| v.as_signed_integer().and_then(|n| u64::try_from(n).ok()))
            .or_else(|| v.as_string().and_then(|s| s.trim().parse().ok()))
    });
    b.bundle_id = plist_str(&d, "softwareVersionBundleId");
    b.version = plist_str(&d, "bundleShortVersionString");
}

fn read_dict(path: &Path) -> Option<plist::Dictionary> {
    plist::Value::from_file(path).ok()?.into_dictionary()
}

fn plist_str(d: &plist::Dictionary, key: &str) -> Option<String> {
    let v = d.get(key)?;
    let s = match v {
        plist::Value::String(s) => s.trim().to_string(),
        plist::Value::Integer(i) => i.to_string(),
        plist::Value::Real(r) => r.to_string(),
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    AppStore,
    Cask,
    Manual,
}

/// Classify a bundle. `casks` maps lowercase app file names to cask names.
fn classify(b: &Bundle, casks: &HashMap<String, String>) -> Option<Source> {
    if b.skip.is_some() {
        return None;
    }
    if b.mas {
        return Some(Source::AppStore);
    }
    if casks.contains_key(&b.file.to_lowercase()) {
        return Some(Source::Cask);
    }
    Some(Source::Manual)
}

// ---------------------------------------------------------------------------
// Installed Homebrew casks
// ---------------------------------------------------------------------------

/// `brew list --cask -1`; `None` when brew is missing or fails.
fn brew_cask_list(env: &Env) -> Option<Vec<String>> {
    if !env.has("brew") {
        return None;
    }
    let out = env.query_stdout(
        Cmd::new("brew")
            .args(["list", "--cask", "-1"])
            .timeout(Some(QUICK)),
    )?;
    Some(
        out.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("==>") && !l.contains(char::is_whitespace))
            .map(String::from)
            .collect(),
    )
}

struct CaskState {
    entries: Vec<CaskEntry>,
    /// `brew info` succeeded (or wasn't requested).
    info_ok: bool,
}

/// Installed casks with their app bundles. `None` when brew is not installed.
fn cask_state(env: &Env, with_info: bool) -> Option<CaskState> {
    if !env.has("brew") {
        return None;
    }
    let list = brew_cask_list(env);
    let info = if with_info {
        env.query_stdout(
            Cmd::new("brew")
                .args(["info", "--cask", "--json=v2", "--installed"])
                .timeout(Some(SLOW)),
        )
        .map(|s| parse_brew_info(&s))
    } else {
        None
    };
    let room = caskroom_entries(env);
    let info_ok = !with_info || info.is_some();
    let info = info.unwrap_or_default();

    let names: Vec<String> = match list {
        Some(l) => l,
        None => {
            let mut all: Vec<String> = info
                .iter()
                .map(|c| c.cask.clone())
                .chain(room.iter().map(|c| c.cask.clone()))
                .collect();
            all.sort();
            all.dedup();
            all
        }
    };
    let entries = names
        .into_iter()
        .map(|name| {
            let mut e = info
                .iter()
                .find(|c| c.cask == name)
                .cloned()
                .unwrap_or(CaskEntry {
                    cask: name,
                    ..Default::default()
                });
            if e.apps.is_empty()
                && let Some(r) = room.iter().find(|r| r.cask == e.cask)
            {
                e.apps = r.apps.clone();
            }
            e
        })
        .collect();
    Some(CaskState { entries, info_ok })
}

/// Lowercase app file name → cask name.
fn app_to_cask(entries: &[CaskEntry]) -> HashMap<String, String> {
    entries
        .iter()
        .flat_map(|c| {
            c.apps
                .iter()
                .map(move |a| (a.to_lowercase(), c.cask.clone()))
        })
        .collect()
}

/// Parse `brew info --cask --json=v2 --installed`.
fn parse_brew_info(json: &str) -> Vec<CaskEntry> {
    let Ok(v) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    let list = v
        .get("casks")
        .and_then(Value::as_array)
        .or_else(|| v.as_array());
    let Some(list) = list else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|c| {
            let cask = c.get("token").and_then(Value::as_str)?.trim().to_string();
            if cask.is_empty() {
                return None;
            }
            let full_name = c
                .get("full_token")
                .and_then(Value::as_str)
                .filter(|f| *f != cask)
                .map(String::from);
            let name = match c.get("name") {
                Some(Value::Array(a)) => a.iter().find_map(Value::as_str).map(String::from),
                Some(Value::String(s)) => Some(s.clone()),
                _ => None,
            };
            let version = c
                .get("installed")
                .and_then(Value::as_str)
                .or_else(|| c.get("version").and_then(Value::as_str))
                .map(String::from);
            let apps = c
                .get("artifacts")
                .and_then(Value::as_array)
                .map(|a| scan_artifacts(a, None))
                .unwrap_or_default();
            Some(CaskEntry {
                cask,
                full_name,
                name,
                version,
                apps,
                bundle_ids: Vec::new(),
            })
        })
        .collect()
}

/// Offline mapping from `<prefix>/Caskroom/<cask>/<version>/<App>.app` links.
fn caskroom_entries(env: &Env) -> Vec<CaskEntry> {
    let Some(prefix) = env
        .which("brew")
        .and_then(|b| b.parent()?.parent().map(Path::to_path_buf))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (cask, cask_dir) in list_dir(&prefix.join("Caskroom")) {
        let mut apps = Vec::new();
        for (_, version_dir) in list_dir(&cask_dir) {
            for (entry, path) in list_dir(&version_dir) {
                if !is_app_file(&entry) {
                    continue;
                }
                let name = fs::read_link(&path)
                    .ok()
                    .and_then(|t| t.file_name().map(|n| n.to_string_lossy().to_string()))
                    .unwrap_or(entry);
                if !apps.contains(&name) {
                    apps.push(name);
                }
            }
        }
        out.push(CaskEntry {
            cask,
            apps,
            ..Default::default()
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Cask artifacts (shared by `brew info` and the API cache)
// ---------------------------------------------------------------------------

/// App bundle names installed by a cask's artifacts. Every other string in
/// the artifacts (uninstall / zap stanzas, which usually mention the bundle
/// id) is appended, lowercased, to `blob`.
///
/// Handles both `{"app": ["X.app", {"target": "Y.app"}], "target": …}` (cask
/// JSON v2 / `brew info`) and `[":app", ["X.app"], {":target": "Y.app"}]`
/// (Homebrew's internal API).
fn scan_artifacts(artifacts: &[Value], mut blob: Option<&mut String>) -> Vec<String> {
    let mut apps = Vec::new();
    for a in artifacts {
        match a {
            Value::Array(items)
                if items
                    .first()
                    .and_then(Value::as_str)
                    .is_some_and(is_app_stanza) =>
            {
                apps.extend(app_stanza(&items[1..], None));
            }
            Value::Object(map) if map.keys().any(|k| is_app_stanza(k)) => {
                let target = map
                    .get("target")
                    .or_else(|| map.get(":target"))
                    .and_then(Value::as_str);
                for (k, v) in map {
                    if is_app_stanza(k) {
                        apps.extend(app_stanza(std::slice::from_ref(v), target));
                    }
                }
            }
            other => {
                if let Some(b) = blob.as_deref_mut() {
                    collect_strings(other, b);
                }
            }
        }
    }
    apps.dedup();
    apps
}

fn is_app_stanza(key: &str) -> bool {
    key.trim_start_matches(':') == "app"
}

fn app_stanza(args: &[Value], sibling_target: Option<&str>) -> Vec<String> {
    fn walk(v: &Value, sources: &mut Vec<String>, target: &mut Option<String>, depth: usize) {
        match v {
            Value::String(s) => sources.push(s.clone()),
            Value::Object(m) => {
                if let Some(t) = m
                    .get("target")
                    .or_else(|| m.get(":target"))
                    .and_then(Value::as_str)
                {
                    *target = Some(t.to_string());
                }
            }
            Value::Array(a) if depth < 2 => {
                a.iter().for_each(|x| walk(x, sources, target, depth + 1))
            }
            _ => {}
        }
    }
    let mut sources = Vec::new();
    let mut target = None;
    args.iter()
        .for_each(|v| walk(v, &mut sources, &mut target, 0));
    if let Some(t) = target.or_else(|| sibling_target.map(String::from)) {
        let name = base_name(&t);
        return if name.is_empty() {
            Vec::new()
        } else {
            vec![name]
        };
    }
    sources
        .iter()
        .map(|s| base_name(s))
        .filter(|s| is_app_file(s))
        .collect()
}

fn base_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn collect_strings(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(&s.to_lowercase());
            out.push('\n');
        }
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(m) => m.iter().for_each(|(k, x)| {
            out.push_str(&k.to_lowercase());
            out.push('\n');
            collect_strings(x, out);
        }),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Offline cask index (Homebrew's cached cask API)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CaskIndex {
    casks: Vec<IndexedCask>,
    /// Lowercase app file name → indices into `casks`.
    by_app: HashMap<String, Vec<usize>>,
}

#[derive(Debug)]
struct IndexedCask {
    cask: String,
    homepage: Option<String>,
    /// Lowercased strings of the non-app artifacts (for bundle id checks).
    blob: String,
}

#[derive(Debug, Clone, PartialEq)]
struct Candidate {
    cask: String,
    homepage: Option<String>,
    /// The cask's artifacts mention the app's bundle id.
    verified: bool,
}

/// One cask of the API payload (all fields optional: the format is internal).
#[derive(Deserialize)]
struct ApiCask {
    #[serde(default)]
    token: Option<Value>,
    #[serde(default)]
    homepage: Option<Value>,
    #[serde(default)]
    artifacts: Option<Value>,
    #[serde(default)]
    raw_artifacts: Option<Value>,
}

/// `{"casks": {...}}` (internal packages API); formulae are skipped unparsed.
#[derive(Deserialize)]
struct ApiPackages {
    #[serde(default)]
    casks: Option<ApiCasks>,
}

/// Casks as a map keyed by name, or as a list with `token` fields.
struct ApiCasks(Vec<(Option<String>, ApiCask)>);

impl<'de> Deserialize<'de> for ApiCasks {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ApiCasks;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map or list of casks")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut m: A,
            ) -> std::result::Result<ApiCasks, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, ApiCask>()? {
                    out.push((Some(k), v));
                }
                Ok(ApiCasks(out))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut s: A,
            ) -> std::result::Result<ApiCasks, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = s.next_element::<ApiCask>()? {
                    out.push((None, v));
                }
                Ok(ApiCasks(out))
            }
        }
        d.deserialize_any(V)
    }
}

/// JWS envelope: the payload is a JSON document stored as a string.
#[derive(Deserialize)]
struct Jws {
    payload: String,
}

impl CaskIndex {
    /// Load from Homebrew's cache (`brew --cache`, else `~/Library/Caches/Homebrew`).
    fn load(env: &Env) -> Option<CaskIndex> {
        let mut dirs = Vec::new();
        if env.has("brew")
            && let Some(out) =
                env.query_stdout(Cmd::new("brew").arg("--cache").timeout(Some(QUICK)))
            && !out.trim().is_empty()
        {
            dirs.push(PathBuf::from(out.trim()).join("api"));
        }
        let default = env.home.join("Library/Caches/Homebrew/api");
        if !dirs.contains(&default) {
            dirs.push(default);
        }
        dirs.iter().find_map(|d| Self::load_dir(d))
    }

    /// Load from an `api` cache directory, newest / richest file first.
    fn load_dir(api: &Path) -> Option<CaskIndex> {
        let by_mtime = |mut v: Vec<PathBuf>| {
            v.sort_by_key(|p| std::cmp::Reverse(fs::metadata(p).and_then(|m| m.modified()).ok()));
            v
        };
        let internal = list_dir(&api.join("internal"));
        let pick = |suffix: &str| {
            by_mtime(
                internal
                    .iter()
                    .filter(|(n, _)| n.starts_with("packages.") && n.ends_with(suffix))
                    .map(|(_, p)| p.clone())
                    .collect(),
            )
        };
        let mut files = pick(".jws.json.payload");
        files.extend(pick(".jws.json"));
        files.extend(
            ["cask.jws.json", "cask.json"]
                .iter()
                .map(|f| api.join(f))
                .filter(|p| p.is_file()),
        );
        files
            .iter()
            .find_map(|f| Self::from_file(f).filter(|i| !i.casks.is_empty()))
    }

    fn from_file(path: &Path) -> Option<CaskIndex> {
        let bytes = fs::read(path).ok()?;
        let name = path.file_name()?.to_string_lossy().to_string();
        if name.ends_with(".payload") {
            Self::from_payload(strip_signature_line(&bytes))
        } else if name.ends_with(".jws.json") {
            let jws: Jws = serde_json::from_slice(&bytes).ok()?;
            Self::from_payload(jws.payload.as_bytes())
        } else {
            Self::from_payload(&bytes)
        }
    }

    /// Parse a payload: a list of casks, or an object with a `casks` member.
    fn from_payload(body: &[u8]) -> Option<CaskIndex> {
        let first = body.iter().find(|b| !b.is_ascii_whitespace())?;
        let casks = if *first == b'[' {
            serde_json::from_slice::<ApiCasks>(body).ok()?
        } else {
            serde_json::from_slice::<ApiPackages>(body).ok()?.casks?
        };
        let mut index = CaskIndex::default();
        for (key, c) in casks.0 {
            let Some(cask) =
                key.or_else(|| c.token.as_ref().and_then(Value::as_str).map(String::from))
            else {
                continue;
            };
            let artifacts = c
                .raw_artifacts
                .as_ref()
                .or(c.artifacts.as_ref())
                .and_then(Value::as_array);
            let Some(artifacts) = artifacts else { continue };
            let mut blob = String::new();
            let apps = scan_artifacts(artifacts, Some(&mut blob));
            if apps.is_empty() {
                continue;
            }
            let homepage = c
                .homepage
                .as_ref()
                .and_then(Value::as_str)
                .map(String::from);
            let i = index.casks.len();
            index.casks.push(IndexedCask {
                cask,
                homepage,
                blob,
            });
            for app in apps {
                let slot = index.by_app.entry(app.to_lowercase()).or_default();
                if !slot.contains(&i) {
                    slot.push(i);
                }
            }
        }
        Some(index)
    }

    /// Best cask for an app: bundle id verified first, then stable (no `@`)
    /// and shortest names.
    fn find(&self, file: &str, bundle_id: Option<&str>) -> Option<Candidate> {
        let ids = self.by_app.get(&file.to_lowercase())?;
        let bid = bundle_id.map(str::to_lowercase).filter(|b| b.len() >= 4);
        ids.iter()
            .map(|&i| {
                let c = &self.casks[i];
                (bid.as_deref().is_some_and(|b| c.blob.contains(b)), c)
            })
            .min_by_key(|(verified, c)| {
                (
                    !verified,
                    c.cask.contains('@'),
                    c.cask.len(),
                    c.cask.clone(),
                )
            })
            .map(|(verified, c)| Candidate {
                cask: c.cask.clone(),
                homepage: c.homepage.clone(),
                verified,
            })
    }
}

/// `.payload` cache files start with a line holding the JWS signature.
fn strip_signature_line(bytes: &[u8]) -> &[u8] {
    if let Some(nl) = bytes.iter().take(1 << 16).position(|&b| b == b'\n') {
        let head = String::from_utf8_lossy(&bytes[..nl]);
        if head.contains("\"signature\"") || head.contains("\"protected\"") {
            return &bytes[nl + 1..];
        }
    }
    bytes
}

// ---------------------------------------------------------------------------
// App Store ids
// ---------------------------------------------------------------------------

/// `kMDItemAppStoreAdamID` of each path (batched `mdls`, NUL separated).
fn store_ids(env: &Env, paths: &[&Path]) -> Vec<Option<u64>> {
    if paths.is_empty() {
        return Vec::new();
    }
    let query = |ps: &[&Path]| {
        env.query_stdout(
            Cmd::new("mdls")
                .args(["-raw", "-name", "kMDItemAppStoreAdamID"])
                .args(ps.iter().map(|p| p.to_string_lossy().to_string()))
                .timeout(Some(QUICK)),
        )
    };
    if let Some(out) = query(paths) {
        let mut parts: Vec<&str> = out.split('\0').collect();
        if parts.len() == paths.len() + 1 && parts.last().is_some_and(|s| s.trim().is_empty()) {
            parts.pop();
        }
        if parts.len() == paths.len() {
            return parts.iter().map(|s| parse_store_id(s)).collect();
        }
    }
    if paths.len() == 1 {
        return vec![None];
    }
    paths
        .iter()
        .map(|p| query(&[p]).and_then(|o| parse_store_id(o.trim_end_matches('\0'))))
        .collect()
}

/// Parse an id printed by `mdls -raw` (`(null)` when unknown).
fn parse_store_id(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok().filter(|&n| n > 0)
}

/// What the `com.apple.appstore.metadata` attribute says about an app.
#[derive(Debug, Clone, PartialEq)]
struct StoreMetadata {
    item_id: Option<u64>,
    /// TestFlight beta build.
    beta: bool,
}

/// Read the App Store metadata attribute (a binary plist, printed as hex by
/// `xattr -px`). Only `itemId` and the beta marker are looked at.
fn store_metadata(env: &Env, app: &Path) -> Option<StoreMetadata> {
    let out = env.query_stdout(
        Cmd::new("xattr")
            .args(["-px", "com.apple.appstore.metadata"])
            .arg(app.to_string_lossy().to_string())
            .timeout(Some(QUICK)),
    )?;
    parse_store_metadata(&decode_hex(&out)?)
}

fn parse_store_metadata(bytes: &[u8]) -> Option<StoreMetadata> {
    let v = plist::Value::from_reader(std::io::Cursor::new(bytes)).ok()?;
    let meta = v.as_dictionary()?.get("iTunesMetadata")?.as_dictionary()?;
    let item_id = meta.get("itemId").and_then(|v| {
        v.as_unsigned_integer()
            .or_else(|| v.as_string().and_then(|s| s.trim().parse().ok()))
            .filter(|&n| n > 0)
    });
    Some(StoreMetadata {
        item_id,
        beta: meta.contains_key("betaExternalVersionIdentifier"),
    })
}

/// Decode `xattr -px` output (hex pairs separated by whitespace).
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Parse `mas list`: `497799835  Xcode  (15.0)` → (id, name).
fn parse_mas_list(out: &str) -> Vec<(u64, String)> {
    out.lines()
        .filter_map(|line| {
            let line = line.trim();
            let (id, rest) = line.split_once(char::is_whitespace)?;
            let id = parse_store_id(id)?;
            let mut name = rest.trim();
            if name.ends_with(')')
                && let Some(i) = name.rfind(" (")
            {
                name = name[..i].trim();
            }
            Some((id, name.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::testing;
    use crate::manifest::ItemRecord;
    use crate::privacy::REDACTED;
    use crate::runner::Output;
    use crate::runner::mock::MockRunner;
    use std::sync::Arc;

    // ---- fixtures -------------------------------------------------------

    fn write_plist(path: &Path, pairs: &[(&str, plist::Value)]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut d = plist::Dictionary::new();
        for (k, v) in pairs {
            d.insert(k.to_string(), v.clone());
        }
        plist::Value::Dictionary(d).to_file_xml(path).unwrap();
    }

    fn s(v: &str) -> plist::Value {
        plist::Value::String(v.to_string())
    }

    /// Create a fake macOS app bundle.
    fn make_app(dir: &Path, file: &str, id: &str, version: &str, mas: bool) -> PathBuf {
        let app = dir.join(file);
        write_plist(
            &app.join("Contents/Info.plist"),
            &[
                ("CFBundleIdentifier", s(id)),
                ("CFBundleShortVersionString", s(version)),
                ("CFBundleName", s(app_stem(file))),
            ],
        );
        if mas {
            fs::create_dir_all(app.join("Contents/_MASReceipt")).unwrap();
            fs::write(app.join("Contents/_MASReceipt/receipt"), b"fake receipt").unwrap();
        }
        app
    }

    /// Create a fake wrapped iPhone/iPad app.
    fn make_ios_app(dir: &Path, file: &str, inner: &str, id: &str, item_id: u64) {
        let app = dir.join(file);
        write_plist(
            &app.join("Wrapper").join(inner).join("Info.plist"),
            &[
                ("CFBundleIdentifier", s(id)),
                ("CFBundleShortVersionString", s("1.0")),
                ("CFBundleDisplayName", s("Reader")),
            ],
        );
        write_plist(
            &app.join("Wrapper/iTunesMetadata.plist"),
            &[
                ("itemId", plist::Value::Integer(item_id.into())),
                ("softwareVersionBundleId", s(id)),
                ("bundleShortVersionString", s("1.0")),
                ("itemName", s("Reader - Books")),
            ],
        );
        std::os::unix::fs::symlink(format!("Wrapper/{inner}"), app.join("WrappedBundle")).unwrap();
    }

    struct Fixture {
        system: tempfile::TempDir,
        home: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture {
                system: tempfile::tempdir().unwrap(),
                home: tempfile::tempdir().unwrap(),
            }
        }
        fn sys(&self) -> &Path {
            self.system.path()
        }
        fn user_apps(&self) -> PathBuf {
            self.home.path().join("Applications")
        }
        fn item(&self, kind: Kind) -> AppsItem {
            AppsItem::new(kind, self.sys())
        }
    }

    /// Homebrew 7 style internal API payload (map keyed by cask name).
    fn packages_payload() -> String {
        serde_json::json!({
            "metadata": {"homebrew_version": "7.0.0"},
            "formulae": {"wget": {"desc": "Internet file retriever", "raw_artifacts": [[":app", ["Wrong.app"]]]}},
            "casks": {
                "zed": {"homepage": "https://zed.dev/", "names": ["Zed"], "raw_artifacts": [
                    [":uninstall", {":quit": "dev.zed.Zed"}], [":app", ["Zed.app"]],
                    [":binary", ["$APPDIR/Zed.app/Contents/MacOS/cli"], {":target": "zed"}]]},
                "blender": {"homepage": "https://www.blender.org/", "raw_artifacts": [
                    [":app", ["Blender.app"]], [":zap", {":trash": ["~/Library/Preferences/org.blenderfoundation.blender.plist"]}]]},
                "blender@lts": {"homepage": "https://www.blender.org/lts", "raw_artifacts": [
                    [":app", ["Blender.app"]], [":zap", {":trash": ["~/Library/Preferences/org.blenderfoundation.blender.plist"]}]]},
                "quiet": {"homepage": "https://quiet.example/", "raw_artifacts": [[":app", ["Quiet.app"]]]},
                "quiet-md": {"homepage": "https://quietmd.example/", "raw_artifacts": [
                    [":app", ["Quiet.app"]], [":zap", {":trash": ["~/Library/Caches/com.s1dashu.quietmd"]}]]},
                "thorium": {"homepage": "https://thorium.example/", "raw_artifacts": [
                    [":app", ["Thorium.app"], {":target": "Thorium Browser.app"}]]},
                "font-hack": {"homepage": "https://fonts.example/", "raw_artifacts": [[":font", ["Hack.ttf"]]]},
                "broken": {"raw_artifacts": null},
            }
        })
        .to_string()
    }

    /// Older `cask.jws.json` style payload (list with `token` / `artifacts`).
    fn legacy_payload() -> String {
        serde_json::json!([
            {"token": "visual-studio-code", "homepage": "https://code.visualstudio.com/", "artifacts": [
                {"uninstall": [{"quit": "com.microsoft.VSCode"}]}, {"app": ["Visual Studio Code.app"]}]},
            {"token": "thorium", "artifacts": [{"app": ["Thorium.app", {"target": "Thorium Browser.app"}]}]},
        ])
        .to_string()
    }

    fn write_internal_cache(api: &Path) {
        let payload = packages_payload();
        let jws = serde_json::json!({"payload": payload, "signatures": []}).to_string();
        fs::create_dir_all(api.join("internal")).unwrap();
        fs::write(api.join("internal/packages.arm64_test.jws.json"), jws).unwrap();
    }

    const BREW_INFO: &str = r#"{"formulae": [], "casks": [
        {"token": "iina", "full_token": "iina", "name": ["IINA"], "installed": "1.5.2", "version": "1.5.2",
         "artifacts": [{"uninstall": [{"quit": "com.colliderli.iina"}]}, {"app": ["IINA.app"], "target": "/Applications/IINA.app"}]},
        {"token": "kakuku", "full_token": "tw93/tap/kakuku", "tap": "tw93/tap", "name": ["Kaku"], "installed": "0.32.0",
         "artifacts": [{"app": ["Kaku.app"], "target": "/Applications/Kaku.app"}]},
        {"token": "visual-studio-code", "full_token": "visual-studio-code", "name": ["Microsoft Visual Studio Code"], "installed": "1.99.0",
         "artifacts": [{"app": ["Visual Studio Code.app"]}]},
        {"token": "font-jetbrains-mono", "name": ["JetBrains Mono"], "installed": "2.304", "artifacts": [{"font": ["JetBrainsMono.ttf"]}]}
    ]}"#;

    fn brew_runner() -> MockRunner {
        MockRunner::new()
            .with_program("brew")
            .respond(
                "brew list --cask -1",
                Output::ok("iina\nkakuku\nvisual-studio-code\nfont-jetbrains-mono\n"),
            )
            .respond(
                "brew info --cask --json=v2 --installed",
                Output::ok(BREW_INFO),
            )
    }

    fn record(kind: Kind, artifact: &str) -> ItemRecord {
        let item = AppsItem::new(kind, "/nonexistent");
        let mut r = ItemRecord::new(item.id(), Group::Apps, item.name());
        r.artifacts.push(artifact.to_string());
        r
    }

    fn write_json<T: Serialize>(dir: &Path, name: &str, value: &T) {
        fs::write(dir.join(name), serde_json::to_string_pretty(value).unwrap()).unwrap();
    }

    /// Binary plist of an App Store metadata attribute, as `xattr -px` prints it.
    fn metadata_hex(item_id: u64, beta: bool) -> String {
        let mut meta = plist::Dictionary::new();
        meta.insert("itemId".into(), plist::Value::Integer(item_id.into()));
        meta.insert("itemName".into(), s("Beta App"));
        if beta {
            meta.insert(
                "betaExternalVersionIdentifier".into(),
                plist::Value::Integer(42.into()),
            );
        }
        let mut root = plist::Dictionary::new();
        root.insert("iTunesMetadata".into(), plist::Value::Dictionary(meta));
        let mut buf = Vec::new();
        plist::Value::Dictionary(root)
            .to_writer_binary(&mut buf)
            .unwrap();
        let hex: Vec<String> = buf.iter().map(|b| format!("{b:02X}")).collect();
        hex.chunks(16)
            .map(|c| c.join(" "))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    }

    // ---- scan & classification -------------------------------------------

    #[test]
    fn scans_bundles_and_skips_non_apps() {
        let fx = Fixture::new();
        let sys = fx.sys();
        make_app(sys, "Zed.app", "dev.zed.Zed", "0.180.0", false);
        make_app(sys, "Xcode.app", "com.apple.dt.Xcode", "16.0", true);
        make_app(sys, "ChatGPT.app.bak", "com.openai.chat", "1.0", false);
        make_app(sys, "Vendor/Tool.app", "com.vendor.tool", "2.0", false);
        make_app(
            sys,
            "Utilities/Terminal.app",
            "com.apple.Terminal",
            "2.14",
            false,
        );
        make_app(
            sys,
            "Utilities/Helper.app",
            "com.thirdparty.helper",
            "1.0",
            false,
        );
        make_app(sys, "Safari.app", "com.apple.Safari", "18.0", false);
        make_app(sys, "SF Symbols.app", "com.apple.SFSymbols", "6.0", false);
        fs::create_dir_all(sys.join("Broken.app/Contents")).unwrap();
        fs::write(sys.join("notes.txt"), "x").unwrap();
        make_ios_app(
            sys,
            "微信读书.app",
            "WeRead.app",
            "com.tencent.weread",
            952059546,
        );
        make_app(
            &fx.user_apps(),
            "Local.app",
            "com.example.local",
            "0.1",
            false,
        );
        make_app(
            &fx.user_apps().join("Chrome Apps.localized"),
            "Docs.app",
            "com.google.Chrome.app.abc",
            "1",
            false,
        );

        let bundles = scan_roots(sys, &fx.user_apps());
        let files: Vec<&str> = bundles.iter().map(|b| b.rel.as_str()).collect();
        assert_eq!(
            files,
            vec![
                "SF Symbols.app",
                "Safari.app",
                "Utilities/Helper.app",
                "Utilities/Terminal.app",
                "Vendor/Tool.app",
                "Xcode.app",
                "Zed.app",
                "微信读书.app",
                "Local.app"
            ]
        );
        let get = |rel: &str| bundles.iter().find(|b| b.rel == rel).unwrap();
        let zed = get("Zed.app");
        assert_eq!(zed.bundle_id.as_deref(), Some("dev.zed.Zed"));
        assert_eq!(zed.version.as_deref(), Some("0.180.0"));
        assert_eq!(zed.bundle_name.as_deref(), Some("Zed"));
        assert!(!zed.mas && zed.skip.is_none());
        assert!(get("Xcode.app").mas);
        assert!(get("Safari.app").skip.is_some());
        assert!(get("Utilities/Terminal.app").skip.is_some());
        assert!(get("Utilities/Helper.app").skip.is_none());
        assert!(
            get("SF Symbols.app").skip.is_none(),
            "downloadable Apple apps are kept"
        );
        let ios = get("微信读书.app");
        assert!(ios.ios && ios.mas);
        assert_eq!(ios.store_id, Some(952059546));
        assert_eq!(ios.bundle_id.as_deref(), Some("com.tencent.weread"));
        assert_eq!(ios.bundle_name.as_deref(), Some("Reader"));
        assert!(get("Local.app").user);

        let casks: HashMap<String, String> = [("zed.app".to_string(), "zed".to_string())].into();
        assert_eq!(classify(zed, &casks), Some(Source::Cask));
        assert_eq!(classify(zed, &HashMap::new()), Some(Source::Manual));
        assert_eq!(classify(get("Xcode.app"), &casks), Some(Source::AppStore));
        assert_eq!(classify(ios, &casks), Some(Source::AppStore));
        assert_eq!(classify(get("Safari.app"), &casks), None);
    }

    #[test]
    fn system_symlinks_are_skipped() {
        let b = Bundle {
            bundle_id: Some("com.apple.Safari".into()),
            ..Default::default()
        };
        assert!(skip_reason(&b, None, true).is_some());
        let b = Bundle {
            bundle_id: Some("com.apple.Keynote".into()),
            mas: true,
            ..Default::default()
        };
        assert!(skip_reason(&b, None, false).is_none());
        let b = Bundle {
            bundle_id: Some("com.apple.Safari.WebApp.1234".into()),
            ..Default::default()
        };
        assert_eq!(skip_reason(&b, None, false), Some("web app"));
    }

    // ---- parsing helpers ---------------------------------------------------

    #[test]
    fn parses_brew_info_and_mas_and_mdls() {
        let casks = parse_brew_info(BREW_INFO);
        assert_eq!(casks.len(), 4);
        assert_eq!(casks[0].apps, vec!["IINA.app"]);
        assert_eq!(casks[0].full_name, None);
        assert_eq!(casks[1].full_name.as_deref(), Some("tw93/tap/kakuku"));
        assert_eq!(casks[1].install_name(), "tw93/tap/kakuku");
        assert_eq!(casks[1].version.as_deref(), Some("0.32.0"));
        assert!(casks[3].apps.is_empty());
        assert!(parse_brew_info("not json").is_empty());
        assert!(parse_brew_info("{}").is_empty());

        let listed =
            parse_mas_list("497799835  Xcode  (16.0)\n409183694 Keynote (14.2)\n\ngarbage line\n");
        assert_eq!(
            listed,
            vec![
                (497799835, "Xcode".to_string()),
                (409183694, "Keynote".to_string())
            ]
        );

        assert_eq!(parse_store_id("(null)"), None);
        assert_eq!(parse_store_id(" 497799835\n"), Some(497799835));

        let runner = Arc::new(
            MockRunner::new().respond("mdls", Output::ok("497799835\x00(null)\x00899247664")),
        );
        let home = tempfile::tempdir().unwrap();
        let env = testing::env(home.path(), runner);
        let ids = store_ids(
            &env,
            &[
                Path::new("/A/Xcode.app"),
                Path::new("/A/X.app"),
                Path::new("/A/TestFlight.app"),
            ],
        );
        assert_eq!(ids, vec![Some(497799835), None, Some(899247664)]);
        // App Store metadata attribute (TestFlight betas report id 0 to Spotlight).
        let meta = parse_store_metadata(&decode_hex(&metadata_hex(123, true)).unwrap()).unwrap();
        assert_eq!(
            meta,
            StoreMetadata {
                item_id: Some(123),
                beta: true
            }
        );
        let meta = parse_store_metadata(&decode_hex(&metadata_hex(0, false)).unwrap()).unwrap();
        assert_eq!(
            meta,
            StoreMetadata {
                item_id: None,
                beta: false
            }
        );
        assert_eq!(decode_hex("0A ff\n10"), Some(vec![10, 255, 16]));
        assert_eq!(decode_hex("0A f"), None);
        assert_eq!(decode_hex("zz"), None);
        assert!(parse_store_metadata(b"not a plist").is_none());

        // mdls missing → all unknown, never panics.
        let env = testing::env(home.path(), Arc::new(MockRunner::new()));
        assert_eq!(store_ids(&env, &[Path::new("/A/Xcode.app")]), vec![None]);
    }

    #[test]
    fn artifacts_handle_both_formats() {
        let v: Vec<Value> = serde_json::from_str(
            r#"[{"app": ["Thorium.app", {"target": "Thorium Browser.app"}]}, {"app": ["A.app"], "target": "/Applications/B.app"},
                [":app", ["C.app"]], [":app", ["D.app"], {":target": "E.app"}], [":zap", {":trash": ["~/Library/Prefs/COM.X.plist"]}]]"#,
        )
        .unwrap();
        let mut blob = String::new();
        let apps = scan_artifacts(&v, Some(&mut blob));
        assert_eq!(apps, vec!["Thorium Browser.app", "B.app", "C.app", "E.app"]);
        assert!(blob.contains("com.x.plist"));
    }

    // ---- cask index --------------------------------------------------------

    #[test]
    fn cask_index_from_internal_jws_and_payload_and_legacy() {
        let api = tempfile::tempdir().unwrap();
        write_internal_cache(api.path());
        let index = CaskIndex::load_dir(api.path()).expect("index");
        assert_eq!(
            index.casks.len(),
            6,
            "fonts / broken entries / formulae are ignored"
        );
        let zed = index.find("zed.app", Some("dev.zed.Zed")).unwrap();
        assert_eq!(
            zed,
            Candidate {
                cask: "zed".into(),
                homepage: Some("https://zed.dev/".into()),
                verified: true
            }
        );
        // Ambiguous names: prefer the bundle-id-verified one, then the stable one.
        assert_eq!(
            index
                .find("Blender.app", Some("org.blenderfoundation.blender"))
                .unwrap()
                .cask,
            "blender"
        );
        let quiet = index
            .find("Quiet.app", Some("com.s1dashu.quietmd"))
            .unwrap();
        assert!(quiet.verified);
        assert_eq!(quiet.cask, "quiet-md");
        let unverified = index.find("Quiet.app", Some("com.other.quiet")).unwrap();
        assert!(!unverified.verified);
        assert_eq!(unverified.cask, "quiet");
        assert_eq!(
            index.find("Thorium Browser.app", None).unwrap().cask,
            "thorium"
        );
        assert!(
            index.find("Thorium.app", None).is_none(),
            "indexed by installed (target) name"
        );
        assert!(
            index.find("Wrong.app", None).is_none(),
            "formulae are not casks"
        );

        // Homebrew 7 `.payload` file: signature line + plain JSON body.
        let api2 = tempfile::tempdir().unwrap();
        fs::create_dir_all(api2.path().join("internal")).unwrap();
        let body = format!(
            "{{\"protected\":\"x\",\"signature\":\"y\"}}\n{}",
            packages_payload()
        );
        fs::write(
            api2.path()
                .join("internal/packages.arm64_test.jws.json.payload"),
            body,
        )
        .unwrap();
        let index = CaskIndex::load_dir(api2.path()).unwrap();
        assert_eq!(
            index.find("Zed.app", Some("dev.zed.zed")).unwrap().cask,
            "zed"
        );

        // Legacy `cask.jws.json`.
        let api3 = tempfile::tempdir().unwrap();
        fs::write(
            api3.path().join("cask.jws.json"),
            serde_json::json!({"payload": legacy_payload()}).to_string(),
        )
        .unwrap();
        let index = CaskIndex::load_dir(api3.path()).unwrap();
        let vsc = index
            .find("Visual Studio Code.app", Some("com.microsoft.VSCode"))
            .unwrap();
        assert!(vsc.verified);
        assert_eq!(vsc.cask, "visual-studio-code");

        // Missing / corrupt caches are tolerated.
        let api4 = tempfile::tempdir().unwrap();
        assert!(CaskIndex::load_dir(api4.path()).is_none());
        fs::write(api4.path().join("cask.jws.json"), "{not json").unwrap();
        assert!(CaskIndex::load_dir(api4.path()).is_none());
        assert!(CaskIndex::from_payload(b"\"just a string\"").is_none());
    }

    // ---- backup ------------------------------------------------------------

    #[test]
    fn backup_writes_three_lists_without_redactions() {
        let fx = Fixture::new();
        let sys = fx.sys();
        make_app(sys, "IINA.app", "com.colliderli.iina", "1.5.2", false);
        make_app(sys, "Kaku.app", "fun.tw93.kaku", "0.32.0", false);
        make_app(
            sys,
            "Visual Studio Code.app",
            "com.microsoft.VSCode",
            "1.99.0",
            false,
        );
        make_app(sys, "Zed.app", "dev.zed.Zed", "0.180.0", false);
        make_app(sys, "Quiet.app", "com.s1dashu.quietmd", "1.0", false);
        make_app(sys, "Homemade.app", "com.example.homemade", "0.1", false);
        make_app(sys, "Xcode.app", "com.apple.dt.Xcode", "16.0", true);
        make_app(
            sys,
            "Pages Creator Studio.app",
            "com.apple.Pages",
            "14.0",
            true,
        );
        make_ios_app(sys, "Reader.app", "Reader.app", "com.example.reader", 111);
        make_app(sys, "Beta.app", "com.example.beta", "0.9", true);
        write_internal_cache(&fx.home.path().join("Library/Caches/Homebrew/api"));

        let xattr = format!(
            "xattr -px com.apple.appstore.metadata {}",
            sys.join("Beta.app").display()
        );
        let runner = Arc::new(
            brew_runner()
                .respond("mdls", Output::ok("0\x00(null)\x00497799835"))
                .respond(&xattr, Output::ok(metadata_hex(123, true)))
                .respond("brew --cache", Output::fail(1, "no")),
        );
        let env = testing::env(fx.home.path(), runner.clone());

        let snap = tempfile::tempdir().unwrap();
        let rec = testing::backup(&fx.item(Kind::Casks), &env, snap.path()).unwrap();
        assert_eq!(rec.artifacts, vec![CASKS_FILE]);
        assert!(rec.warnings.is_empty(), "{:?}", rec.warnings);
        assert_eq!(rec.summary, "4 casks (3 apps)");
        let text = fs::read_to_string(snap.path().join(CASKS_FILE)).unwrap();
        assert!(!text.contains(REDACTED), "{text}");
        let casks: CasksFile = serde_json::from_str(&text).unwrap();
        let vsc = casks
            .casks
            .iter()
            .find(|c| c.cask == "visual-studio-code")
            .unwrap();
        assert_eq!(vsc.bundle_ids, vec!["com.microsoft.VSCode"]);

        let snap = tempfile::tempdir().unwrap();
        let rec = testing::backup(&fx.item(Kind::AppStore), &env, snap.path()).unwrap();
        assert!(rec.warnings.is_empty(), "{:?}", rec.warnings);
        let text = fs::read_to_string(snap.path().join(APPSTORE_FILE)).unwrap();
        assert!(!text.contains(REDACTED), "{text}");
        let store: AppsFile = serde_json::from_str(&text).unwrap();
        let names: Vec<(&str, Option<u64>, bool)> = store
            .apps
            .iter()
            .map(|a| (a.name.as_str(), a.app_store_id, a.ios))
            .collect();
        // mdls is queried for macOS apps in scan order (Beta, Pages, Xcode); the
        // beta's id comes from the xattr, the iOS id from its iTunesMetadata.
        assert_eq!(
            names,
            vec![
                ("Beta", Some(123), false),
                ("Pages Creator Studio", None, false),
                ("Reader", Some(111), true),
                ("Xcode", Some(497799835), false)
            ]
        );
        assert!(store.apps[0].testflight && !store.apps[2].testflight);
        assert_eq!(
            store.apps[1].bundle_name, None,
            "bundle name equal to the file name is not repeated"
        );
        assert_eq!(
            rec.summary,
            "4 App Store apps (including 1 iPhone/iPad app, 1 TestFlight beta)"
        );
        assert_eq!(rec.notes.len(), 1, "one app without App Store id");

        let snap = tempfile::tempdir().unwrap();
        let rec = testing::backup(&fx.item(Kind::Manual), &env, snap.path()).unwrap();
        assert!(rec.warnings.is_empty(), "{:?}", rec.warnings);
        let text = fs::read_to_string(snap.path().join(MANUAL_FILE)).unwrap();
        assert!(!text.contains(REDACTED), "{text}");
        let manual: AppsFile = serde_json::from_str(&text).unwrap();
        let got: Vec<(&str, Option<&str>, Option<&str>)> = manual
            .apps
            .iter()
            .map(|a| {
                (
                    a.name.as_str(),
                    a.cask_candidate.as_deref(),
                    a.cask_hint.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("Homemade", None, None),
                ("Quiet", Some("quiet-md"), None),
                ("Zed", Some("zed"), None)
            ]
        );
        assert_eq!(rec.summary, "3 apps (2 installable via Homebrew Cask)");
        assert_eq!(manual.apps[2].homepage.as_deref(), Some("https://zed.dev/"));
    }

    #[test]
    fn long_cask_names_survive_the_scrubber() {
        let home = tempfile::tempdir().unwrap();
        let env = testing::env(home.path(), Arc::new(MockRunner::new()));
        let file = CasksFile {
            casks: vec![CaskEntry {
                cask: "clash-verge-rev".into(),
                full_name: Some("aninsomniacy/rayburst/rayburst".into()),
                name: Some("Clash Verge Rev".into()),
                version: Some("2.5.10".into()),
                apps: vec!["Clash Verge.app".into()],
                bundle_ids: vec!["io.github.clash-verge-rev.clash-verge-rev".into()],
            }],
        };
        let text = serde_json::to_string_pretty(&file).unwrap();
        let scrubbed = env.privacy.scrub_text(&text);
        assert!(scrubbed.redactions.is_empty(), "{:?}", scrubbed.redactions);
    }

    #[test]
    fn backup_without_brew_or_apps_is_empty() {
        let fx = Fixture::new();
        let env = testing::env(fx.home.path(), Arc::new(MockRunner::new()));
        for kind in [Kind::Casks, Kind::AppStore, Kind::Manual] {
            let snap = tempfile::tempdir().unwrap();
            let rec = testing::backup(&fx.item(kind), &env, snap.path()).unwrap();
            assert!(!rec.has_content(), "{kind:?}");
            assert!(!fx.item(kind).detect(&env).present);
        }
    }

    // ---- restore: casks ----------------------------------------------------

    fn casks_snapshot(dir: &Path) {
        write_json(
            dir,
            CASKS_FILE,
            &CasksFile {
                casks: vec![
                    CaskEntry {
                        cask: "iina".into(),
                        apps: vec!["IINA.app".into()],
                        ..Default::default()
                    },
                    CaskEntry {
                        cask: "zed".into(),
                        apps: vec!["Zed.app".into()],
                        ..Default::default()
                    },
                    CaskEntry {
                        cask: "kakuku".into(),
                        full_name: Some("tw93/tap/kakuku".into()),
                        apps: vec!["Kaku.app".into()],
                        ..Default::default()
                    },
                    CaskEntry {
                        cask: "font-hack-nerd-font".into(),
                        ..Default::default()
                    },
                    CaskEntry {
                        cask: "visual-studio-code".into(),
                        apps: vec!["Visual Studio Code.app".into()],
                        bundle_ids: vec!["com.microsoft.VSCode".into()],
                        ..Default::default()
                    },
                ],
            },
        );
    }

    // M3: dry run on a fresh Mac — Homebrew is only planned by the homebrew
    // item, casks must still be planned (not reported as manual work).
    #[test]
    fn dry_run_plans_casks_when_brew_is_only_planned() {
        let fx = Fixture::new();
        let snap = tempfile::tempdir().unwrap();
        casks_snapshot(snap.path());
        let rec = record(Kind::Casks, CASKS_FILE);
        let item = fx.item(Kind::Casks);
        let runner = Arc::new(MockRunner::new());
        let env = testing::env(fx.home.path(), runner.clone());
        env.plan_tool("brew");
        let report = testing::restore(&item, &env, snap.path(), &rec, true).unwrap();
        assert!(report.manual.is_empty(), "{:?}", report.manual);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(
            report.planned.iter().any(|p| p.contains("brew install --cask iina")),
            "{:?}",
            report.planned
        );
        assert!(runner.interactive_calls().is_empty());
    }

    // A fresh Homebrew lists no casks (empty output, exit 0): that is an
    // empty listing, not a failure — the casks still get installed.
    #[test]
    fn fresh_homebrew_without_casks_still_installs() {
        let fx = Fixture::new();
        let snap = tempfile::tempdir().unwrap();
        casks_snapshot(snap.path());
        let rec = record(Kind::Casks, CASKS_FILE);
        let item = fx.item(Kind::Casks);
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond("brew list --cask -1", Output::ok("")),
        );
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert!(report.manual.is_empty(), "{:?}", report.manual);
        assert_eq!(runner.interactive_calls().len(), 5, "{:?}", runner.interactive_calls());
        // A failing listing installs nothing.
        let runner = Arc::new(MockRunner::new().with_program("brew"));
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert!(report.manual.iter().any(|m| m.contains("`brew list --cask` failed")));
    }

    #[test]
    fn restore_casks_installs_only_missing() {
        let fx = Fixture::new();
        make_app(fx.sys(), "Zed.app", "dev.zed.Zed", "1", false); // present, not brew-managed
        make_app(
            fx.sys(),
            "Code Renamed.app",
            "com.microsoft.VSCode",
            "1",
            false,
        ); // present by bundle id
        let snap = tempfile::tempdir().unwrap();
        casks_snapshot(snap.path());
        let rec = record(Kind::Casks, CASKS_FILE);
        let item = fx.item(Kind::Casks);

        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond("brew list --cask -1", Output::ok("iina\n")),
        );
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec![
                "brew install --cask tw93/tap/kakuku",
                "brew install --cask font-hack-nerd-font"
            ]
        );
        assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
        assert_eq!(report.notes.len(), 1);
        assert!(report.notes[0].contains("--adopt"));
        assert!(report.failed.is_empty() && report.manual.is_empty());

        // Sandbox: same plan, nothing executed.
        let runner = Arc::new(
            MockRunner::new()
                .with_program("brew")
                .respond("brew list --cask -1", Output::ok("iina\n")),
        );
        let env = testing::env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.planned.len(), 2);
        assert!(report.planned[0].contains("brew install --cask tw93/tap/kakuku"));

        // No Homebrew: one manual step, nothing run.
        let runner = Arc::new(MockRunner::new());
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.manual.len(), 1);
        assert!(report.manual[0].contains("Homebrew"));
    }

    // ---- restore: App Store ------------------------------------------------

    fn store_snapshot(dir: &Path) {
        let app = |name: &str, id: &str, store: Option<u64>, ios: bool| AppEntry {
            name: name.into(),
            file: format!("{name}.app"),
            bundle_id: Some(id.into()),
            app_store_id: store,
            ios,
            ..Default::default()
        };
        write_json(
            dir,
            APPSTORE_FILE,
            &AppsFile {
                apps: vec![
                    app("Keynote", "com.apple.Keynote", Some(409183694), false),
                    app("Xcode", "com.apple.dt.Xcode", Some(497799835), false),
                    app("Pages", "com.apple.Pages", Some(409201541), false),
                    app(
                        "Things",
                        "com.culturedcode.ThingsMac",
                        Some(904280696),
                        false,
                    ),
                    app("Reader", "com.example.reader", Some(111), true),
                    app("Mystery", "com.example.mystery", None, false),
                    AppEntry {
                        testflight: true,
                        ..app("Beta", "com.example.beta", Some(123), false)
                    },
                ],
            },
        );
    }

    #[test]
    fn restore_appstore_with_mas() {
        let fx = Fixture::new();
        // Installed under a different file name: matched by bundle id.
        make_app(
            fx.sys(),
            "Keynote Creator Studio.app",
            "com.apple.Keynote",
            "14",
            true,
        );
        let snap = tempfile::tempdir().unwrap();
        store_snapshot(snap.path());
        let rec = record(Kind::AppStore, APPSTORE_FILE);
        let runner = Arc::new(
            MockRunner::new()
                .with_program("mas")
                .respond("mas list", Output::ok("497799835  Xcode  (16.0)\n")),
        );
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report =
            testing::restore(&fx.item(Kind::AppStore), &env, snap.path(), &rec, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec!["mas install 409201541", "mas install 904280696"]
        );
        assert_eq!(report.skipped.len(), 2);
        assert_eq!(report.manual.len(), 3, "{:?}", report.manual);
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("TestFlight") && m.contains("Beta"))
        );
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("macappstore://apps.apple.com/app/id111"))
        );
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("Search") && m.contains("Mystery"))
        );
    }

    #[test]
    fn restore_appstore_without_mas() {
        let fx = Fixture::new();
        let snap = tempfile::tempdir().unwrap();
        store_snapshot(snap.path());
        let rec = record(Kind::AppStore, APPSTORE_FILE);
        let item = fx.item(Kind::AppStore);

        // Live: brew installs mas, but mas still isn't found → manual links.
        let runner = Arc::new(MockRunner::new().with_program("brew"));
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert_eq!(runner.interactive_calls(), vec!["brew install mas"]);
        assert_eq!(report.manual.len(), 7);
        assert!(report.manual.iter().any(|m| m.contains("id497799835")));

        // Sandbox: the plan includes installing mas and every missing app.
        let runner = Arc::new(MockRunner::new().with_program("brew"));
        let env = testing::env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.planned.len(), 5, "{:?}", report.planned);
        assert!(report.planned[0].contains("brew install mas"));
        assert!(
            report
                .planned
                .iter()
                .any(|p| p.contains("mas install 497799835"))
        );
        assert_eq!(report.manual.len(), 3);

        // Neither brew nor mas.
        let env = testing::live_env(fx.home.path(), Arc::new(MockRunner::new()));
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert_eq!(report.manual.len(), 7);
        assert!(report.planned.is_empty() && report.done.is_empty());
    }

    // ---- restore: manual ---------------------------------------------------

    fn manual_snapshot(dir: &Path) {
        let app = |name: &str, id: &str, cask: Option<&str>, home: Option<&str>| AppEntry {
            name: name.into(),
            file: format!("{name}.app"),
            bundle_id: Some(id.into()),
            cask_candidate: cask.map(String::from),
            homepage: home.map(String::from),
            ..Default::default()
        };
        write_json(
            dir,
            MANUAL_FILE,
            &AppsFile {
                apps: vec![
                    app("Zed", "dev.zed.Zed", Some("zed"), Some("https://zed.dev/")),
                    app(
                        "Raycast",
                        "com.raycast.macos",
                        Some("raycast"),
                        Some("https://raycast.com/"),
                    ),
                    app("Blender", "org.blenderfoundation.blender", None, None),
                    app("Homemade", "com.example.homemade", None, None),
                    app(
                        "Installed",
                        "com.example.installed",
                        Some("installed"),
                        None,
                    ),
                ],
            },
        );
    }

    #[test]
    fn restore_manual_installs_candidates_and_lists_the_rest() {
        let fx = Fixture::new();
        make_app(
            fx.sys(),
            "Installed.app",
            "com.example.installed",
            "1",
            false,
        );
        let snap = tempfile::tempdir().unwrap();
        manual_snapshot(snap.path());
        let rec = record(Kind::Manual, MANUAL_FILE);
        let item = fx.item(Kind::Manual);
        // This machine's cask cache knows Blender (verified by bundle id).
        let cache = fx.home.path().join("Library/Caches/Homebrew");
        write_internal_cache(&cache.join("api"));
        let mk = || {
            Arc::new(
                MockRunner::new()
                    .with_program("brew")
                    .respond("brew list --cask -1", Output::ok("raycast\n"))
                    .respond("brew --cache", Output::ok(format!("{}\n", cache.display()))),
            )
        };

        let runner = mk();
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert_eq!(
            runner.interactive_calls(),
            vec!["brew install --cask zed", "brew install --cask blender"]
        );
        assert_eq!(report.manual.len(), 1, "{:?}", report.manual);
        assert!(report.manual[0].contains("Homemade"));
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("brew reinstall --cask raycast"))
        );
        assert!(report.skipped.iter().any(|s| s.contains("Installed")));

        // Sandbox plan.
        let runner = mk();
        let env = testing::env(fx.home.path(), runner.clone());
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert_eq!(report.planned.len(), 2);

        // Without brew everything is a manual step with a useful hint.
        let env = testing::live_env(fx.home.path(), Arc::new(MockRunner::new()));
        let report = testing::restore(&item, &env, snap.path(), &rec, false).unwrap();
        assert_eq!(report.manual.len(), 4);
        assert!(
            report
                .manual
                .iter()
                .any(|m| m.contains("https://zed.dev/") && m.contains("brew install --cask zed"))
        );
    }

    #[test]
    fn restore_is_idempotent_when_everything_is_installed() {
        let fx = Fixture::new();
        for (f, id) in [
            ("Zed.app", "dev.zed.Zed"),
            ("Raycast.app", "com.raycast.macos"),
            ("Blender.app", "org.blenderfoundation.blender"),
            ("Homemade.app", "com.example.homemade"),
            ("Installed.app", "com.example.installed"),
        ] {
            make_app(fx.sys(), f, id, "1", false);
        }
        let snap = tempfile::tempdir().unwrap();
        manual_snapshot(snap.path());
        let runner = Arc::new(MockRunner::new().with_program("brew"));
        let env = testing::live_env(fx.home.path(), runner.clone());
        let report = testing::restore(
            &fx.item(Kind::Manual),
            &env,
            snap.path(),
            &record(Kind::Manual, MANUAL_FILE),
            false,
        )
        .unwrap();
        assert!(runner.interactive_calls().is_empty());
        assert!(
            runner.calls().is_empty(),
            "no queries needed: {:?}",
            runner.calls()
        );
        assert_eq!(report.skipped.len(), 5);
        assert!(report.manual.is_empty() && report.planned.is_empty());
    }

    #[test]
    fn detect_counts() {
        let fx = Fixture::new();
        make_app(fx.sys(), "Zed.app", "dev.zed.Zed", "1", false);
        make_app(fx.sys(), "Xcode.app", "com.apple.dt.Xcode", "16", true);
        let runner = Arc::new(brew_runner());
        let env = testing::env(fx.home.path(), runner);
        assert_eq!(fx.item(Kind::Casks).detect(&env).summary, "4 casks");
        assert_eq!(
            fx.item(Kind::AppStore).detect(&env).summary,
            "1 App Store app"
        );
        assert_eq!(fx.item(Kind::Manual).detect(&env).summary, "1 app");
    }
}
