import random
import time

# Configuration
NUM_LINES = 100000
OUTPUT_FILE = "test_access.log"
IPS = [f"192.168.1.{i}" for i in range(1, 100)]
ANOMALY_IP = "10.0.0.99" # This IP will trigger the Z-Score alert

status_codes = ["200", "200", "200", "404", "500", "301"]
methods = ["GET", "POST", "HEAD"]
endpoints = ["/", "/index.html", "/api/v1/login", "/about", "/contact"]
user_agents = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/110.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.3 Mobile/15E148 Safari/604.1"
]

with open(OUTPUT_FILE, "w") as f:
    for i in range(NUM_LINES):
        # Create an anomaly: Every 10th request in a specific burst comes from one IP
        if 50000 < i < 60000 and i % 2 == 0:
            ip = ANOMALY_IP
        else:
            ip = random.choice(IPS)

        t = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
        method = random.choice(methods)
        path = random.choice(endpoints)
        code = random.choice(status_codes)
        size = random.randint(100, 5000)
        ua = random.choice(user_agents)

        log_line = f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {code} {size} "-" "{ua}"\n'
        f.write(log_line)

print(f"Generated {NUM_LINES} lines in {OUTPUT_FILE}")