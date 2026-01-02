use clap::Parser;
use regex::Regex; // New import
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,
    #[arg(short, long)]
    ip: bool,
    #[arg(short, long)]
    codes: bool,
}

fn main() {
    let args = Cli::parse();

    // Define the Nginx Regex Pattern
    // (?P<name>...) defines a named capture group
    let pattern: &str = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    let file = File::open(&args.path).expect("Failed to open file");
    let reader = BufReader::new(file);

    let mut total_requests = 0;
    let mut unique_ips = HashSet::new();
    let mut status_codes = HashMap::new();

    for line in reader.lines() {
        if let Ok(content) = line {
            // Apply the regex to the line
            if let Some(caps) = re.captures(&content) {
                total_requests += 1;

                if args.ip {
                    unique_ips.insert(caps["ip"].to_string());
                }

                if args.codes {
                    let code = caps["code"].to_string();
                    *status_codes.entry(code).or_insert(0) += 1;
                }
            }
        }
    }

    println!("Total Requests (Matched): {}", total_requests);
    if args.ip { println!("Unique IPs: {}", unique_ips.len()); }
    if args.codes {
        println!("\nStatus Codes:");
        for (c, count) in &status_codes { println!("  {}: {}", c, count); }
    }
}