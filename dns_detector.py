#!/usr/bin/env python3
import subprocess
import re
import time
import sys

INTERFACE = "wlan0"   # Change if needed

# Store the last seen IP for each queried domain
dns_cache = {}

def process_dns_line(line):
    """
    Parse tcpdump DNS lines looking for replies with an answer.
    Example: "23:47:13.123456 IP 192.168.18.1.53 > 192.168.18.216.12345: 12345 1/0/0 A 192.168.18.1"
    """
    # Look for "A 192.168.18.1" or "AAAA ..." patterns
    # We'll extract domain name and IP from the reply
    # Simpler: match lines with "A " followed by an IP
    match = re.search(r'([\w.-]+)\.?\s+.*\s+A\s+([0-9.]+)', line)
    if match:
        domain = match.group(1).strip('.')
        ip = match.group(2)
        # Avoid noise (e.g., reverse lookups)
        if domain and ip and not domain.endswith('.in-addr.arpa'):
            print(f"[DEBUG] DNS reply: {domain} -> {ip}")
            if domain in dns_cache:
                if dns_cache[domain] != ip:
                    print(f"\n[!] DNS SPOOFING DETECTED!")
                    print(f"    Domain: {domain}")
                    print(f"    Original IP: {dns_cache[domain]}")
                    print(f"    Suspicious IP: {ip}")
                    print(f"    Timestamp: {time.ctime()}")
                    print("-" * 50)
            else:
                dns_cache[domain] = ip
                print(f"[+] New DNS mapping: {domain} -> {ip}")

def main():
    print("[*] Starting DNS Spoofing Detector (using tcpdump)...")
    print(f"[*] Using interface: {INTERFACE}")
    print("[*] Press Ctrl+C to stop.")
    # Capture DNS replies on port 53 (UDP and TCP)
    cmd = ["tcpdump", "-i", INTERFACE, "-n", "-l", "port 53 and (udp or tcp)"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    try:
        for line in proc.stdout:
            process_dns_line(line.strip())
    except KeyboardInterrupt:
        print("\n[*] Stopping...")
        proc.terminate()

if __name__ == "__main__":
    main()