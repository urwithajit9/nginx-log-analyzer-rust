use clap::Parser;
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

    /// Path to a file containing blacklisted IPs (one per line)
    #[arg(short, long)]
    blacklist: Option<PathBuf>,
}

fn main() {
    let args = Cli::parse();

    // 1. Initialize UA Parser
    let ua_parser = UserAgentParser::from_bytes(include_bytes!("../regexes.yaml"))
        .expect("regexes.yaml must be in src folder");

    // 2. Define Regex for Nginx Log Format
    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    // 3. Load Blacklist into a HashSet for O(1) lookup
    let mut blacklist_set = HashSet::new();
    if let Some(bl_path) = &args.blacklist {
        if let Ok(file) = File::open(bl_path) {
            for line in BufReader::new(file).lines().flatten() {
                blacklist_set.insert(line.trim().to_string());
            }
            println!(">> Loaded {} IPs from blacklist.", blacklist_set.len());
        } else {
            eprintln!(">> Warning: Could not read blacklist file at {:?}", bl_path);
        }
    }

    // 4. Analysis Containers
    let mut total_requests = 0;
    let mut blacklist_hits = 0;
    let mut unique_ips = HashSet::new();
    let mut status_codes = HashMap::new();
    let mut browser_counts = HashMap::new();
    let mut os_counts = HashMap::new();

    // 5. Process the Log File
    let file = File::open(&args.path).expect("Failed to open log file");
    let reader = BufReader::new(file);

    for line in reader.lines().flatten() {
        if let Some(caps) = re.captures(&line) {
            total_requests += 1;
            let ip = caps["ip"].to_string();

            // Check Blacklist
            if blacklist_set.contains(&ip) {
                blacklist_hits += 1;
            }

            // Collect Other Stats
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

    // 6. Output Results
    println!("\n--- Analysis Results ---");
    println!("Total Requests Processed: {}", total_requests);

    if args.blacklist.is_some() {
        println!("Blacklist Hits:          {}", blacklist_hits);
    }

    if args.ip { println!("Unique IPs:              {}", unique_ips.len()); }

    if args.codes {
        println!("\nStatus Codes:");
        for (code, count) in &status_codes { println!("  {}: {}", code, count); }
    }

    if args.agent {
        println!("\nBrowsers:");
        for (b, count) in &browser_counts { println!("  {}: {}", b, count); }
    }

    if args.os {
        println!("\nOS:");
        for (o, count) in &os_counts { println!("  {}: {}", o, count); }
    }
}