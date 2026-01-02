use clap::Parser;
use regex::Regex;
use std::collections::HashMap; // Removed HashSet as it was unused in this step
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use uaparser::{UserAgentParser, Parser as UAParserTrait};
use tabled::{Table, Tabled};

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

    /// Run ML-based Anomaly Detection (Statistical Outliers)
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

    // Initialize Parsers
    let ua_parser = UserAgentParser::from_bytes(include_bytes!("../regexes.yaml"))
        .expect("regexes.yaml must be in the project root");

    let pattern = r#"(?P<ip>\S+) \S+ \S+ \[(?P<time>.*?)\] "(?P<request>.*?)" (?P<code>\d{3}) (?P<size>\d+) "(?P<referrer>.*?)" "(?P<agent>.*?)"#;
    let re = Regex::new(pattern).unwrap();

    let mut total_requests = 0;
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut status_codes: HashMap<String, usize> = HashMap::new();
    let mut browser_counts: HashMap<String, usize> = HashMap::new();
    let mut os_counts: HashMap<String, usize> = HashMap::new();

    let file = File::open(&args.path).expect("Failed to open log file");
    let reader = BufReader::new(file);

    for line in reader.lines().flatten() {
        if let Some(caps) = re.captures(&line) {
            total_requests += 1;
            let ip = caps["ip"].to_string();

            if args.ml || args.ip {
                *ip_counts.entry(ip).or_insert(0) += 1;
            }

            if args.codes {
                let code = caps["code"].to_string();
                *status_codes.entry(code).or_insert(0) += 1;
            }

            if args.agent || args.os {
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
    }

    // --- ML ANALYSIS BLOCK ---
    if args.ml && !ip_counts.is_empty() {
        println!("\n[ Running ML Anomaly Detection... ]");

        let counts: Vec<f64> = ip_counts.values().map(|&v| v as f64).collect();
        let mean = counts.iter().sum::<f64>() / counts.len() as f64;

        let variance = counts.iter()
            .map(|value| {
                let diff = mean - *value;
                diff * diff
            })
            .sum::<f64>() / counts.len() as f64;
        let std_dev = variance.sqrt();

        let mut anomalies = Vec::new();
        for (ip, count) in &ip_counts {
            // Fix: removed the * before count
            let z_score = ((*count as f64) - mean) / std_dev;
            if z_score > 3.0 && *count > 10 {
                anomalies.push(AnomalyRow {
                    ip: ip.clone(),
                    count: *count,
                    level: format!("Critical (Z-Score: {:.2})", z_score),
                });
            }
        }

        if !anomalies.is_empty() {
            println!("{}", Table::new(anomalies).with(tabled::settings::Style::modern()));
        } else {
            println!("No statistical anomalies detected.");
        }
    }

    println!("\n=== LOG ANALYSIS SUMMARY ===");
    let summary = vec![
        StatRow { name: "Total Requests".into(), count: total_requests },
        StatRow { name: "Unique IPs".into(), count: ip_counts.len() },
    ];
    println!("{}", Table::new(summary).with(tabled::settings::Style::rounded()));
}