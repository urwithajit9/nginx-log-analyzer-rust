use clap::Parser;
use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use uaparser::{UserAgentParser, Parser as UAParserTrait};
use tabled::{Table, Tabled};
use rayon::prelude::*; // High-performance parallelism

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

    /// Run ML-based Anomaly Detection
    #[arg(long)]
    ml: bool,
}

#[derive(Tabled)]
struct StatRow {
    #[tabled(rename = "Metric")]
    name: String,
    #[tabled(rename = "Count")]
    count: usize,
}

#[derive(Tabled)]
struct AnomalyRow {
    #[tabled(rename = "Suspicious IP")]
    ip: String,
    #[tabled(rename = "Request Volume")]
    count: usize,
    #[tabled(rename = "Threat Level")]
    level: String,
}

fn main() {
    let args = Cli::parse();

    // 1. Initialize Parsers (Using robust error handling)
    let ua_parser = UserAgentParser::from_bytes(include_bytes!("../regexes.yaml"))
        .expect("Critical Error: regexes.yaml must be in the project root");

    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    // 2. Efficient File Reading
    let file = File::open(&args.path).unwrap_or_else(|e| {
        eprintln!("Fatal Error: Could not open file {:?}: {}", args.path, e);
        std::process::exit(1);
    });

    // Collect lines into a Vector for Rayon to parallelize
    // Note: For multi-gigabyte files, we'd use memory mapping, but for now, this is robust.
    let lines: Vec<String> = BufReader::new(file).lines().flatten().collect();

    // 3. PARALLEL EXECUTION (The Rayon "Work-Stealing" Magic)
    // We parse regex and UA strings across all CPU cores
    let results: Vec<(String, String, String)> = lines.par_iter()
        .filter_map(|line| {
            re.captures(line).map(|caps| (
                caps["ip"].to_string(),
                caps["code"].to_string(),
                caps["agent"].to_string(),
            ))
        })
        .collect();

    // 4. Aggregation (Post-parallel processing)
    let mut total_requests = 0;
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut status_codes: HashMap<String, usize> = HashMap::new();
    let mut browser_counts: HashMap<String, usize> = HashMap::new();

    for (ip, code, agent) in results {
        total_requests += 1;

        if args.ml || args.ip {
            *ip_counts.entry(ip).or_insert(0) += 1;
        }

        if args.codes {
            *status_codes.entry(code).or_insert(0) += 1;
        }

        if args.agent {
            let parsed_ua = ua_parser.parse_user_agent(&agent);
            *browser_counts.entry(parsed_ua.family.to_string()).or_insert(0) += 1;
        }
    }

    // 5. Statistical ML Anomaly Detection (Z-Score)
    if args.ml && !ip_counts.is_empty() {
        let counts: Vec<f64> = ip_counts.values().map(|&v| v as f64).collect();
        let mean = counts.iter().sum::<f64>() / counts.len() as f64;
        let variance = counts.iter().map(|v| (mean - *v).powi(2)).sum::<f64>() / counts.len() as f64;
        let std_dev = variance.sqrt();

        let mut anomalies = Vec::new();
        for (ip, count) in &ip_counts {
            let z_score = ((*count as f64) - mean) / std_dev;
            if z_score > 3.0 && *count > 10 {
                anomalies.push(AnomalyRow {
                    ip: ip.clone(),
                    count: *count,
                    level: format!("High (Z-Score: {:.2})", z_score),
                });
            }
        }
        if !anomalies.is_empty() {
            println!("\n[ ML Detected Anomalies ]");
            println!("{}", Table::new(anomalies).with(tabled::settings::Style::modern()));
        }
    }

    // 6. Final Dashboard Output
    println!("\n=== LOG ANALYSIS SUMMARY ===");
    let summary = vec![
        StatRow { name: "Total Requests".into(), count: total_requests },
        StatRow { name: "Unique IPs".into(), count: ip_counts.len() },
    ];
    println!("{}", Table::new(summary).with(tabled::settings::Style::rounded()));
}