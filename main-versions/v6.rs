use clap::Parser;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use uaparser::{UserAgentParser, Parser as UAParserTrait}; // New imports

#[derive(Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to the access.log file
    path: PathBuf,
    #[arg(short, long)]
    ip: bool,
    #[arg(short, long)]
    codes: bool,
    /// Show browser statistics
    #[arg(short, long)]
    agent: bool,
    /// Show operating system statistics
    #[arg(short, long)]
    os: bool,
}

fn main() {
    let args = Cli::parse();

    // 1. Initialize the UA Parser (using built-in default regexes)
    let ua_parser = UserAgentParser::from_yaml("./src/regexes.yaml")
        .unwrap_or_else(|_| {
            eprintln!("Warning: regexes.yaml not found. Using basic parsing.");
            // For this tutorial, we'll assume the file exists or use a simplified approach
            UserAgentParser::from_bytes(include_bytes!("regexes.yaml")).unwrap()
        });

    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    let file = File::open(&args.path).expect("Failed to open file");
    let reader = BufReader::new(file);

    let mut total_requests = 0;
    let mut unique_ips = HashSet::new();
    let mut status_codes = HashMap::new();

    let mut browser_counts = HashMap::new();
    let mut os_counts = HashMap::new();

 for line in reader.lines() {
        if let Ok(content) = line {
            if let Some(caps) = re.captures(&content) {
                total_requests += 1;

                if args.ip {
                    // .to_string() creates an OWNED copy of the IP
                    unique_ips.insert(caps["ip"].to_string());
                }

                if args.codes {
                    let code = caps["code"].to_string();
                    *status_codes.entry(code).or_insert(0) += 1;
                }

                // FIX FOR UA-PARSER:
                let agent_str = &caps["agent"];

                if args.agent {
                    let parsed_ua = ua_parser.parse_user_agent(agent_str);
                    // .to_string() converts the Cow<str> from uaparser into an owned String
                    *browser_counts.entry(parsed_ua.family.to_string()).or_insert(0) += 1;
                }

                if args.os {
                    let parsed_os = ua_parser.parse_os(agent_str);
                    // .to_string() converts the family into an owned String
                    *os_counts.entry(parsed_os.family.to_string()).or_insert(0) += 1;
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

    if args.agent {
        println!("\nBrowser Stats:");
        for (browser, count) in &browser_counts { println!("  {}: {}", browser, count); }
    }

    if args.os {
        println!("\nOS Stats:");
        for (os, count) in &os_counts { println!("  {}: {}", os, count); }
    }
}