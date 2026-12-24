//! `yuce`: the public name of the `sbgk` command line (same entry point, same commands).

#[path = "../main.rs"]
mod cli;

fn main() {
    cli::main()
}
