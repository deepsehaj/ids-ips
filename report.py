from datetime import datetime
from logger import session_events
from detector import blocked_ips

def generate_report():
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(session_events)
    alerts = [e for e in session_events if e["severity"] in ("CRITICAL", "WARNING")]

    report = f"""
==============================================
      NETWORK IDS/IPS FORENSIC REPORT
==============================================
Generated   : {now}
Total Events: {total}
Alerts      : {len(alerts)}
IPs Blocked : {len(blocked_ips)}
----------------------------------------------
ALERT SUMMARY:
"""
    for a in alerts:
        report += f"  [{a['severity']}] {a['event_type']} | {a['src_ip']} | {a['detail']}\n"

    if blocked_ips:
        report += "\n----------------------------------------------\n"
        report += "BLOCKED IPs:\n"
        for ip in blocked_ips:
            report += f"  🚫 {ip}\n"

    report += "==============================================\n"

    print(report)

    with open("logs/incident_report.txt", "w") as f:
        f.write(report)

    print("[*] Report saved → logs/incident_report.txt ✅")