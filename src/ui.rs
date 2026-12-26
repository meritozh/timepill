//! Terminal output and prompts.

use std::io::IsTerminal;

use anyhow::{Result, bail};
use console::style;
use dialoguer::theme::ColorfulTheme;

// Ctrl-C at a dialoguer prompt: console reads ^C in raw mode and raises
// SIGINT itself, so the default action kills the process while the prompt has
// hidden the cursor (no error ever reaches us). A minimal, async-signal-safe
// handler shows the cursor again and then dies from SIGINT as before (shells
// still see "killed by SIGINT"). Plain libc symbols, no extra crate.
mod sigint {
    use std::ffi::{c_int, c_void};

    const SIGINT: c_int = 2;
    const SIG_DFL: usize = 0;
    const SIG_ERR: usize = usize::MAX;
    /// Show cursor + newline (the prompt line is left as is).
    const SHOW_CURSOR: &[u8] = b"\x1b[?25h\n";

    unsafe extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
        fn raise(sig: c_int) -> c_int;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    }

    extern "C" fn on_sigint(_: c_int) {
        // SAFETY: write(2), signal(3) and raise(3) are async-signal-safe.
        unsafe {
            write(2, SHOW_CURSOR.as_ptr().cast(), SHOW_CURSOR.len());
            signal(SIGINT, SIG_DFL);
            raise(SIGINT);
        }
    }

    /// Install the handler. Returns false if `signal` failed.
    pub fn install() -> bool {
        let handler = on_sigint as extern "C" fn(c_int) as usize;
        // SAFETY: installs a handler that only calls async-signal-safe functions.
        unsafe { signal(SIGINT, handler) != SIG_ERR }
    }
}

/// When stderr is a terminal (where dialoguer draws its prompts), make Ctrl-C
/// restore the terminal cursor before the process exits.
pub fn restore_cursor_on_interrupt() {
    if std::io::stderr().is_terminal() {
        sigint::install();
    }
}

/// Whether we can show interactive prompts.
pub fn is_interactive() -> bool {
    std::io::stdin().is_terminal() && console::Term::stderr().is_term()
}

pub fn theme() -> ColorfulTheme {
    ColorfulTheme::default()
}

pub fn title(text: &str) {
    println!("\n{}", style(text).bold().cyan());
}

pub fn section(text: &str) {
    println!("{} {}", style("▸").cyan().bold(), style(text).bold());
}

pub fn ok(text: &str) {
    println!("  {} {text}", style("✓").green());
}

pub fn plan(text: &str) {
    println!("  {} {text}", style("○").blue());
}

pub fn todo(text: &str) {
    println!("  {} {text}", style("☐").magenta());
}

pub fn warn(text: &str) {
    println!("  {} {}", style("!").yellow().bold(), style(text).yellow());
}

pub fn error(text: &str) {
    eprintln!("  {} {}", style("✗").red().bold(), style(text).red());
}

pub fn info(text: &str) {
    println!("    {text}");
}

pub fn dim(text: &str) {
    println!("    {}", style(text).dim());
}

pub fn command(line: &str) {
    println!("  {} {}", style("$").dim(), style(line).dim());
}

/// Yes/no prompt. Errors when not interactive (callers decide the fallback).
pub fn confirm(prompt: &str, default: bool) -> Result<bool> {
    if !is_interactive() {
        bail!("Interactive terminal required to confirm: {prompt} (pass --yes to skip prompts)");
    }
    Ok(dialoguer::Confirm::with_theme(&theme())
        .with_prompt(prompt)
        .default(default)
        .interact()?)
}

/// Multi-select; returns the selected indices. `None` when the user aborts (Esc / q).
/// Cut list items to one terminal row: dialoguer redraws by counting items,
/// so an item that wraps garbles the list.
fn fit_rows(items: &[String]) -> Vec<String> {
    let cols = console::Term::stderr().size().1 as usize;
    // Room for the theme's cursor / checkbox prefix.
    let width = cols.saturating_sub(6).max(20);
    items
        .iter()
        .map(|i| console::truncate_str(i, width, "…").into_owned())
        .collect()
}

pub fn multi_select(
    prompt: &str,
    items: &[String],
    checked: &[bool],
) -> Result<Option<Vec<usize>>> {
    if !is_interactive() {
        bail!("Interactive terminal required");
    }
    let items = fit_rows(items);
    Ok(dialoguer::MultiSelect::with_theme(&theme())
        .with_prompt(prompt)
        .items(&items)
        .defaults(checked)
        .max_length(20)
        .report(false)
        .interact_opt()?)
}

pub fn select(prompt: &str, items: &[String], default: usize) -> Result<usize> {
    if !is_interactive() {
        bail!("Interactive terminal required");
    }
    let items = fit_rows(items);
    Ok(dialoguer::Select::with_theme(&theme())
        .with_prompt(prompt)
        .items(&items)
        .default(default)
        .interact()?)
}

pub fn input(prompt: &str, default: &str) -> Result<String> {
    if !is_interactive() {
        bail!("Interactive terminal required");
    }
    Ok(dialoguer::Input::<String>::with_theme(&theme())
        .with_prompt(prompt)
        .default(default.to_string())
        .interact_text()?)
}

#[cfg(test)]
mod tests {
    #[test]
    fn interrupt_handler_installs() {
        // The behaviour itself (cursor shown, death by SIGINT) is checked with
        // an expect script; this guards the FFI declarations.
        assert!(super::sigint::install());
    }
}
