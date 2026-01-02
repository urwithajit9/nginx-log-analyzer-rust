use clap::Parser;
use chrono::DateTime;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use uaparser::{UserAgentParser, Parser as UAParserTrait};
use tabled::{Table, Tabled};
use rayon::prelude::*;

#[derive(Parser)]
#[command(name = "LogShield", author = "Ajit", version = "1.0", about = "High-performance Nginx Log Analyzer")]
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

    /// Filter requests AFTER this time (Format: "02/Oct/2024:09:09:20 +0900")
    #[arg(long)]
    after: Option<String>,

    /// Run ML-based Anomaly Detection
    #[arg(long)]
    ml: bool,
}

#[derive(Tabled)]
struct StatRow {
    #[tabled(rename = "Metric")]
    name: String,
    #[tabled(rename = "Value")]
    count: usize,
}

#[derive(Tabled)]
struct AnomalyRow {
    #[tabled(rename = "Suspicious IP")]
    ip: String,
    #[tabled(rename = "Volume")]
    count: usize,
    #[tabled(rename = "Status")]
    status: String,
}

fn main() {
    let args = Cli::parse();
    let nginx_date_format = "%d/%b/%Y:%H:%M:%S %z";

    // 1. Initialize Parsers
    let ua_parser = UserAgentParser::from_bytes(include_bytes!("../regexes.yaml"))
        .expect("Critical: regexes.yaml must be in the project root folder.");

    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    // 2. Load Blacklist into a HashSet (O(1) lookup)
    let mut blacklist_set: HashSet<String> = HashSet::new();
    if let Some(bl_path) = &args.blacklist {
        if let Ok(file) = File::open(bl_path) {
            for line in BufReader::new(file).lines().flatten() {
                blacklist_set.insert(line.trim().to_string());
            }
            println!(">> Successfully loaded {} blacklisted IPs.", blacklist_set.len());
        } else {
            eprintln!(">> Warning: Could not read blacklist file at {:?}", bl_path);
        }
    }

    // 3. Robust File Reading
    let file = File::open(&args.path).unwrap_or_else(|e| {
        eprintln!("Fatal Error: Could not open log file: {}", e);
        std::process::exit(1);
    });
    let lines: Vec<String> = BufReader::new(file).lines().flatten().collect();

    // 4. PARALLEL PROCESSING (Step 11 Core)
    let processed_data: Vec<(String, String, String)> = lines.par_iter()
        .filter_map(|line| {
            let caps = re.captures(line)?;

            // Apply Date Filter
            if let Some(after_input) = &args.after {
                let log_time = DateTime::parse_from_str(&caps["time"], nginx_date_format).ok()?;
                let filter_time = DateTime::parse_from_str(after_input, nginx_date_format).ok()?;
                if log_time < filter_time { return None; }
            }

            Some((
                caps["ip"].to_string(),
                caps["code"].to_string(),
                caps["agent"].to_string(),
            ))
        })
        .collect();

    // 5. Aggregation
    let mut total_requests = 0;
    let mut blacklist_hits = 0;
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut status_codes: HashMap<String, usize> = HashMap::new();
    let mut browser_counts: HashMap<String, usize> = HashMap::new();

    for (ip, code, agent) in processed_data {
        total_requests += 1;

        if blacklist_set.contains(&ip) {
            blacklist_hits += 1;
        }

        if args.ml || args.ip { *ip_counts.entry(ip).or_insert(0) += 1; }
        if args.codes { *status_codes.entry(code).or_insert(0) += 1; }
        if args.agent {
            let ua = ua_parser.parse_user_agent(&agent);
            *browser_counts.entry(ua.family.to_string()).or_insert(0) += 1;
        }
    }

    // 6. ML Output
    if args.ml && !ip_counts.is_empty() {
        let counts: Vec<f64> = ip_counts.values().map(|&v| v as f64).collect();
        let mean = counts.iter().sum::<f64>() / counts.len() as f64;
        let variance = counts.iter().map(|v| (mean - *v).powi(2)).sum::<f64>() / counts.len() as f64;
        let std_dev = variance.sqrt();

        let anomalies: Vec<AnomalyRow> = ip_counts.iter()
            .filter(|&(_, count)| ((*count as f64 - mean) / std_dev) > 3.0 && *count > 10)
            .map(|(ip, count)| AnomalyRow {
                ip: ip.clone(),
                count: *count,
                status: "🔥 POTENTIAL ATTACKER".into(),
            }).collect();

        if !anomalies.is_empty() {
            println!("\n[ ANOMALY DETECTION ]");
            println!("{}", Table::new(anomalies).with(tabled::settings::Style::modern()));
        }
    }

    // 7. Final Dashboard
    println!("\n=== ANALYSIS DASHBOARD ===");
    let mut summary = vec![
        StatRow { name: "Total Requests".into(), count: total_requests },
        StatRow { name: "Unique IPs".into(), count: ip_counts.len() },
    ];
    if args.blacklist.is_some() {
        summary.push(StatRow { name: "Blacklist Hits".into(), count: blacklist_hits });
    }
    println!("{}", Table::new(summary).with(tabled::settings::Style::rounded()));
}