use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::SystemTime;

fn main() -> std::io::Result<()> {
    let num_lines = 100_000;
    let output_file = "test_access.log";
    let file = File::create(output_file)?;
    let mut writer = BufWriter::new(file);

    let ips = vec!["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"];
    let anomaly_ip = "10.0.0.99";
    let status_codes = vec!["200", "404", "500", "301"];
    let endpoints = vec!["/", "/index.html", "/api/v1/login", "/about"];
    let user_agents = vec![
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/110.0.0.0",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/110.0",
        "Mozilla/5.0 (iPhone; CPU OS 16_3) Safari/604.1"
    ];

    println!("Generating {} lines of logs...", num_lines);

    for i in 0..num_lines {
        // Create an anomaly burst
        let ip = if i > 50000 && i < 60000 && i % 2 == 0 {
            anomaly_ip
        } else {
            ips[i % ips.len()]
        };

        let timestamp = "02/Oct/2025:09:09:20 +0000"; // Static for simplicity
        let code = status_codes[i % status_codes.len()];
        let path = endpoints[i % endpoints.len()];
        let ua = user_agents[i % user_agents.len()];

        writeln!(
            writer,
            "{} - - [{}] \"GET {} HTTP/1.1\" {} {} \"-\" \"{}\"",
            ip, timestamp, path, code, 1024, ua
        )?;
    }

    writer.flush()?;
    println!("Successfully generated {}", output_file);
    Ok(())
}