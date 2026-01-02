use clap::Parser;
use std::collections::{HashMap, HashSet}; // Import HashMap
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,

    /// Show unique IP statistics
    #[arg(short, long)]
    ip: bool,

    /// Show HTTP status code distribution
    #[arg(short, long)]
    codes: bool,
}

fn main() {
    let args = Cli::parse();
    let file = File::open(&args.path).expect("Failed to open file");
    let reader = BufReader::new(file);

    let mut total_requests = 0;
    let mut unique_ips = HashSet::new();
    let mut status_codes = HashMap::new(); // Store counts like {"200": 50, "404": 2}

    for line in reader.lines() {
        if let Ok(content) = line {
            total_requests += 1;
            let parts: Vec<&str> = content.split_whitespace().collect();

            // Handle IP stats
            if args.ip && !parts.is_empty() {
                unique_ips.insert(parts[0].to_string());
            }

            // Handle Status Code stats
            // In a standard log, status code is usually at index 8 (the 9th element)
            if args.codes && parts.len() > 8 {
                let code = parts[8].to_string();
                // .entry() is a powerful way to update a map:
                // "If code exists, increment it; if not, insert 0 and then increment it."
                *status_codes.entry(code).or_insert(0) += 1;
            }
        }
    }

    println!("---------------------------------");
    println!("Total Requests: {}", total_requests);

    if args.ip {
        println!("Unique IPs:     {}", unique_ips.len());
    }

    if args.codes {
        println!("\nStatus Code Distribution:");
        for (code, count) in &status_codes {
            println!("  {}: {} requests", code, count);
        }
    }
}