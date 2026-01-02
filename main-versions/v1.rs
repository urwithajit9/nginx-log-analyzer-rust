use clap::Parser;
use std::path::PathBuf;

/// A simple Nginx Log Analyzer
#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,
}

fn main() {
    let args = Cli::parse();

    println!("Analyzing file at: {:?}", args.path);
}