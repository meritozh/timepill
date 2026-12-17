//! timepill — back up and restore a Mac environment (app list, system settings,
//! toolchains, terminal configuration) without private data.

mod catalog;
mod cli;
mod commands;
mod config;
mod context;
mod defaults;
mod engine;
mod fsutil;
mod manifest;
mod modules;
mod privacy;
mod runner;
mod snapshot;
mod ui;
mod vault;
mod wizard;

use clap::Parser;

fn main() {
    ui::restore_cursor_on_interrupt();
    let cli = cli::Cli::parse();
    if let Err(err) = commands::run(cli) {
        ui::error(&format!("{err:#}"));
        // 3: finished, but some items failed; 1: aborted (clap uses 2).
        std::process::exit(commands::exit_code(&err));
    }
}
