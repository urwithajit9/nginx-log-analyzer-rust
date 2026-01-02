use clap::Parser;
use chrono::DateTime;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use uaparser::{UserAgentParser, Parser as UAParserTrait};

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,

    #[arg(short, long)]
    ip: bool,

    #[arg(short, long)]
    codes: bool,

    #[arg(short, long)]
    agent: bool,

    #[arg(short, long)]
    os: bool,

    #[arg(short, long)]
    blacklist: Option<PathBuf>,

    /// Only show logs AFTER this time.
    /// Format: "02/Oct/2024:09:09:20 +0900"
    #[arg(long)]
    after: Option<String>,
}

fn main() {
    let args = Cli::parse();
    let nginx_date_format = "%d/%b/%Y:%H:%M:%S %z";

    // 1. Initialize UA Parser
    let ua_parser = UserAgentParser::from_bytes(include_bytes!("../regexes.yaml"))
        .expect("regexes.yaml must be in src folder");

    // 2. Define Regex
    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    // 3. Pre-parse the 'after' filter if provided
    let filter_time = args.after.as_ref().map(|date_str| {
        DateTime::parse_from_str(date_str, nginx_date_format)
            .expect("Invalid date format in --after. Use 'DD/Mon/YYYY:HH:MM:SS +Offset'")
    });

    // 4. Load Blacklist
    let mut blacklist_set = HashSet::new();
    if let Some(bl_path) = &args.blacklist {
        if let Ok(file) = File::open(bl_path) {
            for line in BufReader::new(file).lines().flatten() {
                blacklist_set.insert(line.trim().to_string());
            }
        }
    }

    // 5. Analysis Containers
    let mut total_requests = 0;
    let mut blacklist_hits = 0;
    let mut unique_ips = HashSet::new();
    let mut status_codes = HashMap::new();
    let mut browser_counts = HashMap::new();
    let mut os_counts = HashMap::new();

    // 6. Process the Log File
    let file = File::open(&args.path).expect("Failed to open log file");
    let reader = BufReader::new(file);

    for line in reader.lines().flatten() {
        if let Some(caps) = re.captures(&line) {

            // --- DATE FILTERING ---
            if let Some(target_time) = filter_time {
                let log_time_str = &caps["time"];
                if let Ok(log_time) = DateTime::parse_from_str(log_time_str, nginx_date_format) {
                    if log_time < target_time {
                        continue; // Skip lines before the target time
                    }
                }
            }

            total_requests += 1;
            let ip = caps["ip"].to_string();

            if blacklist_set.contains(&ip) {
                blacklist_hits += 1;
            }

            if args.ip { unique_ips.insert(ip); }

            if args.codes {
                let code = caps["code"].to_string();
                *status_codes.entry(code).or_insert(0) += 1;
            }

            let agent_str = &caps["agent"];
            if args.agent {
                let parsed_ua = ua_parser.parse_user_agent(agent_str);
                *browser_counts.entry(parsed_ua.family.to_string()).or_insert(0) += 1;
            }

            if args.os {
                let parsed_os = ua_parser.parse_os(agent_str);
                *os_counts.entry(parsed_os.family.to_string()).or_insert(0) += 1;
            }
        }
    }

    // 7. Output Results
    println!("\n--- Analysis Results ---");
    println!("Total Requests Processed: {}", total_requests);
    if args.blacklist.is_some() { println!("Blacklist Hits:          {}", blacklist_hits); }
    if args.ip { println!("Unique IPs:              {}", unique_ips.len()); }

    if args.codes {
        println!("\nStatus Codes:");
        for (code, count) in &status_codes { println!("  {}: {}", code, count); }
    }
}