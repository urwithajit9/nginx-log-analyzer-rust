use clap::Parser;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,
}

fn main() {
    let args = Cli::parse();

    // 1. Open the file
    let file: File = match File::open(&args.path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error: Could not open file {:?}: {}", args.path, e);
            std::process::exit(1);
        }
    };

    // 2. Wrap it in a BufReader for efficiency
    let reader: BufReader<File> = BufReader::new(file);

    // 3. Count the lines
    let mut total_requests: i32 = 0;
    for _ in reader.lines() {
        total_requests += 1;
    }

    println!("---------------------------------");
    println!("Nginx Log Analysis Results");
    println!("---------------------------------");
    println!("Total Requests Processed: {}", total_requests);
}