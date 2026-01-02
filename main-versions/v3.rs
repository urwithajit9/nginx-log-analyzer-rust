use clap::Parser;
use std::collections::HashSet; // Import HashSet for unique counts
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,

    /// Show unique IP statistics
    #[arg(short, long)] // This enables -i and --ip
    ip: bool,
}

fn main() {
    let args: Cli = Cli::parse();

    let file = File::open(&args.path).expect("Failed to open file");
    let reader = BufReader::new(file);

    let mut total_requests: i32 = 0;
    // A HashSet is a special collection that automatically ignores duplicates—perfect for counting "Unique Visitors."
    let mut unique_ips: HashSet<String> = HashSet::new();

    for line in reader.lines() {
        if let Ok(content) = line {
            total_requests += 1;

            // If the user asked for IP stats, extract the IP
            if args.ip {
                // Nginx logs usually have the IP as the first "word" before a space
                if let Some(ip) = content.split_whitespace().next() {
                    unique_ips.insert(ip.to_string());
                }
            }
        }
    }

    println!("---------------------------------");
    println!("Total Requests: {}", total_requests);

    if args.ip {
        println!("Unique IPs:      {}", unique_ips.len());
    }
}