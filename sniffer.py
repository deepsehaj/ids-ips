from scapy.all import sniff, IP, TCP, UDP, ARP, ICMP
from datetime import datetime
from colorama import Fore, init
from logger import log_event
from detector import detect
import socket

init(autoreset=True)

def get_hostname(ip):
    try:
        if ip.startswith("127.") or ip.startswith("172.") or ip.startswith("192.168."):
            return ip
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except:
        return ip


def process_packet(packet):
    timestamp = datetime.now().strftime("%H:%M:%S")

    # ---- ARP ----
    if packet.haslayer(ARP):
        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst
        print(f"{Fore.MAGENTA}[{timestamp}] ARP  {src_ip}  →  {dst_ip}  (Who has this IP?)")
        log_event("ARP_PACKET", src_ip, f"→ {dst_ip}")
        return

    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    hostname = get_hostname(dst_ip)

    # ---- ICMP ----
    if packet.haslayer(ICMP):
        print(f"{Fore.WHITE}[{timestamp}] ICMP {src_ip}  →  {hostname}  (Ping)")
        log_event("ICMP_PACKET", src_ip, f"→ {hostname}")

    # ---- TCP ----
    elif packet.haslayer(TCP):
        dst_port = packet[TCP].dport
        src_port = packet[TCP].sport

        if dst_port == 80 or src_port == 80:
            print(f"{Fore.YELLOW}[{timestamp}] HTTP  {src_ip}  →  {hostname}  Port: 80 ⚠️  Unencrypted!")
            log_event("HTTP_PACKET", src_ip, f"→ {hostname} Port: 80 UNENCRYPTED", severity="WARNING")

        elif dst_port == 443 or src_port == 443:
            print(f"{Fore.GREEN}[{timestamp}] HTTPS {src_ip}  →  {hostname}  Port: 443 🔒 Secure")
            log_event("HTTPS_PACKET", src_ip, f"→ {hostname} Port: 443 Secure")

        elif dst_port == 22 or src_port == 22:
            print(f"{Fore.YELLOW}[{timestamp}] SSH  {src_ip}  →  {hostname}  Port: 22")
            log_event("SSH_PACKET", src_ip, f"→ {hostname} Port: 22")

        elif dst_port == 53 or src_port == 53:
            print(f"{Fore.CYAN}[{timestamp}] DNS  {src_ip}  →  {hostname}  Port: 53")
            log_event("DNS_PACKET", src_ip, f"→ {hostname} Port: 53")

        else:
            print(f"{Fore.GREEN}[{timestamp}] TCP  {src_ip}  →  {hostname}  Port: {dst_port}")
            log_event("TCP_PACKET", src_ip, f"→ {hostname} Port: {dst_port}")

        detect(src_ip, dst_port)

    # ---- UDP ----
    elif packet.haslayer(UDP):
        dst_port = packet[UDP].dport
        src_port = packet[UDP].sport

        if dst_port == 53 or src_port == 53:
            print(f"{Fore.CYAN}[{timestamp}] DNS  {src_ip}  →  {hostname}  Port: 53")
            log_event("DNS_PACKET", src_ip, f"→ {hostname} Port: 53")

        else:
            print(f"{Fore.CYAN}[{timestamp}] UDP  {src_ip}  →  {hostname}  Port: {dst_port}")
            log_event("UDP_PACKET", src_ip, f"→ {hostname} Port: {dst_port}")


def start_sniffing(interface=None):
    print(f"{Fore.YELLOW}[*] Press CTRL+C to stop and generate report...")
    if interface:
        print(f"{Fore.YELLOW}[*] Sniffing on interface: {interface}")
        sniff(prn=process_packet, store=False, iface=interface)
    else:
        print(f"{Fore.YELLOW}[*] Sniffing on ALL interfaces...")
        sniff(prn=process_packet, store=False)


if __name__ == "__main__":
    start_sniffing()