# DNS-Spoofing-Detector


DNS Spoofing Detection Tool
It is a real‑time DNS spoofing detector that identifies when an attacker tries to redirect traffic by poisoning DNS replies. Unlike basic sniffers, this tool validates DNS responses against a trusted upstream resolver (Cloudflare 1.1.1.1), ensuring high accuracy and low false positives.

🎯 Objective

To detect DNS cache poisoning and man‑in‑the‑middle (MITM) attacks at the DNS level. Attackers often spoof DNS replies to redirect users to malicious websites (phishing, malware distribution). This tool monitors network traffic, extracts DNS responses, and cross‑validates them with a trusted, secure DNS resolver.

When a mismatch is found, the tool:

    Logs the event to a structured JSON file.

    Prints a visual alert in the terminal.

    Optionally sends a Slack notification to the security team.

🧠 How It Works – Technical Overview

The tool uses tcpdump to capture all DNS traffic (UDP/TCP port 53) on the local network interface.

For each DNS response (qr == 1), it:

    Extracts the domain name (e.g., example.com) and the returned IP address (e.g., 93.184.216.34).

    Maintains an in‑memory cache (domain → IP). The first IP seen for a domain is considered the "baseline".

    For subsequent responses, it queries a trusted external DNS resolver (1.1.1.1) for the same domain using dnspython.

    It then compares:

        The spoofed IP (from the network packet)

        The trusted IP (from 1.1.1.1)

        The cached IP (baseline from earlier)

If the spoofed IP differs from both the cached IP and the trusted IP, an alert is triggered.
✨ Advanced Features (Real‑World Upgrade)
Feature	Implementation
Trusted Resolver Validation	Always double‑checks suspicious replies against Cloudflare (1.1.1.1) to eliminate false positives.
Real‑time Capture	Uses tcpdump – much faster and more reliable than pure Python socket sniffing.
Structured JSON Logging	Stores timestamps, domain, trusted IP, and spoofed IP for forensic analysis.
Slack Alerts	Sends real‑time notifications to a SOC channel (if webhook is provided).
Handles Multiple Record Types	Currently monitors A records (IPv4) – extensible to AAAA (IPv6), CNAME, etc.
Low False Positive Rate	Only alerts when both the cache AND the trusted resolver disagree with the suspicious packet.
🛠️ Tools & Technologies

    Python 3 – core logic.

    tcpdump – captures DNS packets from the network interface.

    dnspython – performs secure, trusted DNS lookups.

    re, json, subprocess – parsing, logging, and system interactions.

    requests – (optional) for sending Slack alerts.

