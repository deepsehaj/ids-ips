from collections import defaultdict
from colorama import Fore
from logger import log_event
import time
import os
import subprocess

# Storage
port_hits = defaultdict(list)
ssh_attempts = defaultdict(int)
alerted_ips = set()
blocked_ips = set()

def block_ip(ip):
    
    
    if ip in blocked_ips:
        return

    blocked_ips.add(ip)

    try:
        # write block rule to temp file
        rule = f"block drop from {ip} to any\n"
        with open("/tmp/pf_block.conf", "a") as f:
            f.write(rule)

        # apply rule using pfctl
        subprocess.run(
            ["sudo", "pfctl", "-ef", "/tmp/pf_block.conf"],
            capture_output=True
        )

        print(f"{Fore.RED}[BLOCKED] 🚫 IP {ip} has been automatically blocked!")
        log_event("IP_BLOCKED", ip, "Automatically blocked after attack detection", severity="CRITICAL")

    except Exception as e:
        print(f"{Fore.RED}[ERROR] Could not block {ip}: {e}")


def detect(src_ip, dst_port):
    now = time.time()

    # ---- PORT SCAN DETECTION ----
    port_hits[src_ip].append((dst_port, now))

    port_hits[src_ip] = [(p, t) for p, t in port_hits[src_ip] if now - t < 30]

    unique_ports = set(p for p, t in port_hits[src_ip])

    if len(unique_ports) > 3 and src_ip not in alerted_ips:
        alerted_ips.add(src_ip)
        print(f"{Fore.RED}[ALERT] 🔴 PORT SCAN from {src_ip} — {len(unique_ports)} ports hit!")
        log_event("PORT_SCAN", src_ip, f"{len(unique_ports)} ports in 10 seconds", severity="CRITICAL")
        block_ip(src_ip)

    # ---- BRUTE FORCE DETECTION ----
    if dst_port == 22:
        ssh_attempts[src_ip] += 1
        if ssh_attempts[src_ip] > 5:
            print(f"{Fore.RED}[ALERT] 🟡 BRUTE FORCE on SSH from {src_ip} — {ssh_attempts[src_ip]} attempts!")
            log_event("BRUTE_FORCE", src_ip, f"SSH port 22 — {ssh_attempts[src_ip]} attempts", severity="WARNING")
            block_ip(src_ip)

    # ---- HTTP UNENCRYPTED WARNING ----
    if dst_port == 80:
        print(f"{Fore.YELLOW}[WARNING] ⚠️  Unencrypted HTTP from {src_ip} — data is visible!")
        log_event("HTTP_WARNING", src_ip, "Unencrypted HTTP detected", severity="WARNING")