#!/usr/bin/env python3
from scapy.all import sniff, DNS, conf
import time

# Force Scapy to use pcap (more reliable)
conf.use_pcap = True
INTERFACE = "wlan0"   # change if needed

dns_cache = {}

def process_dns_packet(packet):
    if packet.haslayer(DNS) and packet[DNS].qr == 1:   # DNS response
        dns = packet[DNS]
        if not dns.qd:
            return
        qname = dns.qd.qname.decode().rstrip('.')      # domain queried
        # Get all A‑record answers
        ips = []
        if dns.an:
            for ans in dns.an:
                if ans.type == 1:   # A record
                    ips.append(ans.rdata)
        if not ips:
            return
        # For simplicity, we check only the first IP (you can extend to all)
        ip = ips[0]
        print(f"[DEBUG] DNS reply: {qname} -> {ip}")
        if qname in dns_cache:
            if dns_cache[qname] != ip:
                print(f"\n[!] DNS SPOOFING DETECTED!")
                print(f"    Domain: {qname}")
                print(f"    Original IP: {dns_cache[qname]}")
                print(f"    Suspicious IP: {ip}")
                print(f"    Timestamp: {time.ctime()}")
                print("-" * 50)
        else:
            dns_cache[qname] = ip
            print(f"[+] New DNS mapping: {qname} -> {ip}")

def main():
    print("[*] Starting DNS Spoofing Detector (Scapy sniff)...")
    print(f"[*] Using interface: {INTERFACE}")
    print("[*] Press Ctrl+C to stop.")
    sniff(iface=INTERFACE, filter="udp port 53", prn=process_dns_packet, store=0)

if __name__ == "__main__":
    main()