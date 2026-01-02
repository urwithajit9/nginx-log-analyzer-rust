use clap::Parser;
use chrono::DateTime;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use uaparser::{UserAgentParser, Parser as UAParserTrait};
use tabled::{Table, Tabled}; // New imports for formatting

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

    /// Only show logs AFTER this time (Format: "02/Oct/2024:09:09:20 +0900")
    #[arg(long)]
    after: Option<String>,
}

// 1. Define a row structure for our tables
#[derive(Tabled)]
struct StatRow {
    #[tabled(rename = "Metric/Value")]
    name: String,
    #[tabled(rename = "Count")]
    count: usize,
}

fn main() {
    let args = Cli::parse();
    let nginx_date_format = "%d/%b/%Y:%H:%M:%S %z";

    // 2. Initialize UA Parser
    let ua_parser = UserAgentParser::from_bytes(include_bytes!("../regexes.yaml"))
        .expect("regexes.yaml must be in src folder");

    // 3. Define Regex
    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    // 4. Pre-parse the 'after' filter
    let filter_time = args.after.as_ref().map(|date_str| {
        DateTime::parse_from_str(date_str, nginx_date_format)
            .expect("Invalid date format in --after")
    });

    // 5. Load Blacklist
    let mut blacklist_set = HashSet::new();
    if let Some(bl_path) = &args.blacklist {
        if let Ok(file) = File::open(bl_path) {
            for line in BufReader::new(file).lines().flatten() {
                blacklist_set.insert(line.trim().to_string());
            }
        }
    }

    // 6. Analysis Containers
    let mut total_requests = 0;
    let mut blacklist_hits = 0;
    let mut unique_ips = HashSet::new();
    let mut status_codes = HashMap::new();
    let mut browser_counts = HashMap::new();
    let mut os_counts = HashMap::new();

    // 7. Process the Log File
    let file = File::open(&args.path).expect("Failed to open log file");
    let reader = BufReader::new(file);

    for line in reader.lines().flatten() {
        if let Some(caps) = re.captures(&line) {

            // Date Filter Check
            if let Some(target_time) = filter_time {
                let log_time_str = &caps["time"];
                if let Ok(log_time) = DateTime::parse_from_str(log_time_str, nginx_date_format) {
                    if log_time < target_time { continue; }
                }
            }

            total_requests += 1;
            let ip = caps["ip"].to_string();

            if blacklist_set.contains(&ip) { blacklist_hits += 1; }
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

    // 8. Output Results with Tables
    println!("\n=== NGINX LOG ANALYZER REPORT ===");

    // Summary Table
    let mut summary = vec![
        StatRow { name: "Total Requests".into(), count: total_requests },
        StatRow { name: "Unique IPs".into(), count: unique_ips.len() },
    ];
    if args.blacklist.is_some() {
        summary.push(StatRow { name: "Blacklist Hits".into(), count: blacklist_hits });
    }
    println!("{}", Table::new(summary).with(tabled::settings::Style::rounded()));

    // Conditional Status Code Table
    if args.codes && !status_codes.is_empty() {
        println!("\n[ Status Codes ]");
        let rows: Vec<StatRow> = status_codes.iter()
            .map(|(k, v)| StatRow { name: k.clone(), count: *v }).collect();
        println!("{}", Table::new(rows).with(tabled::settings::Style::modern()));
    }

    // Conditional Browser Table
    if args.agent && !browser_counts.is_empty() {
        println!("\n[ Top Browsers ]");
        let rows: Vec<StatRow> = browser_counts.iter()
            .map(|(k, v)| StatRow { name: k.clone(), count: *v }).collect();
        println!("{}", Table::new(rows).with(tabled::settings::Style::psql()));
    }
}