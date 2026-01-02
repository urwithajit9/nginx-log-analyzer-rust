
# 📖 LogShield: High-Performance Nginx Analyzer

LogShield is a systems-level tool designed to parse, analyze, and secure Nginx web servers. Built with **Rust**, it focuses on extreme memory safety and multi-threaded performance, capable of processing millions of log lines in seconds.

## 1. How the Project Works

LogShield follows a linear pipeline optimized for speed. It leverages **Zero-Cost Abstractions** for parsing and **Data Parallelism** for aggregation.

### Architectural Flow

```mermaid
graph TD
    A[CLI Input: access.log] --> B{Clap Parser}
    B --> C[Read File to Memory]
    C --> D[Rayon Parallel Iterator]
    subgraph Parallel Processing
    D --> E1[Regex Parsing]
    D --> E2[UA Metadata Extraction]
    D --> E3[Blacklist Cross-check]
    end
    E1 & E2 & E3 --> F[HashMap Aggregation]
    F --> G[Statistical Anomaly Engine]
    G --> H[Tabled UI Output]

```

### Core Components

* **Regex Engine:** Uses named capture groups to extract IP, Timestamp, Status Codes, and User-Agents safely.
* **Rayon Parallelism:** Automatically splits the log file into chunks across all available CPU cores.
* **Z-Score Anomaly Detection:** Calculates the standard deviation of request frequencies to identify botnets and DDoS patterns.

---

## 2. Generating Test Logs

To test the performance and anomaly detection features, use the provided Rust log generator. This is significantly faster than Python and generates 100,000+ lines of realistic data.

### Setup

1. Save the generator code as `generate_logs.rs`.
2. Compile and run:
```bash
rustc generate_logs.rs
./generate_logs

```



This will create a file named `test_access.log` in your current directory, including a simulated traffic burst from IP `10.0.0.99`.

---

## 3. Usage & Command Flags

LogShield is built with a declarative CLI. You can combine various flags to customize your analysis.

### Build the Project

First, compile the production binary to enable optimizations:

```bash
cargo build --release

```

### Command Reference

The basic syntax is:
`./target/release/logshield <FILE_PATH> [FLAGS]`

| Flag | Long Form | Description |
| --- | --- | --- |
| `-i` | `--ip` | Calculates unique IP visitors. |
| `-c` | `--codes` | Displays the distribution of HTTP Status Codes (200, 404, etc). |
| `-m` | `--ml` | Runs the Statistical Anomaly detector (finds suspicious Z-Scores). |
| `-b` | `--blacklist` | Checks all incoming IPs against a provided text file. |
| `-h` | `--help` | Prints the auto-generated help menu. |

### Example Commands

**Basic Analysis:**

```bash
./target/release/logshield test_access.log --ip --codes

```

**Security Audit (with Anomaly Detection):**

```bash
./target/release/logshield test_access.log --ml --blacklist banned_ips.txt

```

---

## 🛠 Dependencies

* `clap`: Command-line argument parsing.
* `rayon`: Data-parallelism library.
* `regex`: Fast pattern matching.
* `uaparser`: Browser/OS metadata extraction.
* `tabled`: Elegant terminal table formatting.
* `chrono`: Time and date handling.

---

# nginx-log-analyzer-rust
