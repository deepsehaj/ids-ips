from sniffer import start_sniffing
from report import generate_report
from colorama import Fore, init

init(autoreset=True)

print(f"{Fore.YELLOW}{'=' * 50}")
print(f"{Fore.YELLOW}   NETWORK IDS/IPS + FORENSIC LOGGER")
print(f"{Fore.YELLOW}   Fundamentals of Cybersecurity Project")
print(f"{Fore.YELLOW}   Chandigarh University")
print(f"{Fore.YELLOW}{'=' * 50}")

print(f"\n{Fore.CYAN}Available interfaces:")
print(f"{Fore.CYAN}  en0  → WiFi (internet traffic)")
print(f"{Fore.CYAN}  lo0  → Loopback (localhost/127.0.0.1)")
print(f"{Fore.CYAN}  any  → All interfaces\n")

interface = input(f"Select interface (default: en0): ").strip()

if interface == "":
    interface = "en0"
elif interface == "any":
    interface = None

try:
    start_sniffing(interface)
except KeyboardInterrupt:
    print(f"\n{Fore.YELLOW}[*] Stopping sniffer...")
finally:
    generate_report()