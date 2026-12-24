//! The `sbgk` command line as a library: for a program that is this command line with an extension point of the kernel filled in.
//! `sbgk` and `yuce` themselves are built from `main.rs` and use none of it.

#[path = "main.rs"]
mod cli;

use sbgk_core::audit::directives::SummaryOrder;
use std::sync::Arc;

/// Runs the command line on the arguments of the process, as `sbgk` does.
pub fn run() {
    cli::main()
}

/// Runs the command line with `order` as the order of a summary's claims for the questions of change
/// (`sbgk_core::audit::directives::summary_order`), in the audit server this process starts.
pub fn run_with_summary_order(order: Arc<dyn SummaryOrder>) {
    cli::set_summary_order(order);
    cli::main()
}
