import os
from datetime import datetime

os.makedirs("logs", exist_ok=True)
LOG_FILE = "logs/forensic_log.txt"

session_events = []

def log_event(event_type, src_ip, detail, severity="INFO"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] [{severity}] {event_type} | IP: {src_ip} | {detail}\n"

    print(line.strip())

    with open(LOG_FILE, "a") as f:
        f.write(line)

    session_events.append({
        "timestamp": timestamp,
        "severity": severity,
        "event_type": event_type,
        "src_ip": src_ip,
        "detail": detail
    })