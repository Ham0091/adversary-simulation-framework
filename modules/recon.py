"""
Module: recon
Tactic: TA0043 — Reconnaissance
Technique: T1046 — Network Service Discovery

Simulates passive + active reconnaissance of the target:
- Port scanning
- Service enumeration
- Host discovery
Populates context["results"]["recon"] with discovered hosts/services
for downstream modules (initial_access) to consume.
"""

import random
import time

METADATA = {
    "name":            "recon",
    "description":     "Simulates network reconnaissance and host/service discovery.",
    "mitre_tactic":    "TA0043 - Reconnaissance",
    "mitre_technique": "T1046 - Network Service Discovery",
    "critical":        False,  # Failure won't abort; later modules will skip gracefully
}

SUCCESS_RATE = 0.85

# Simulated discovery data — in a real lab this could call nmap, masscan, etc.
MOCK_HOSTS = [
    {"ip": "192.168.1.10", "hostname": "workstation-01", "open_ports": [22, 80, 443],        "os": "Windows 10"},
    {"ip": "192.168.1.20", "hostname": "fileserver-01",  "open_ports": [445, 3389],           "os": "Windows Server 2019"},
    {"ip": "192.168.1.30", "hostname": "dc-01",          "open_ports": [53, 88, 389, 3268],   "os": "Windows Server 2022"},
]

MOCK_VULNS = [
    {"host": "workstation-01", "cve": "CVE-2021-34527", "name": "PrintNightmare", "severity": "critical"},
    {"host": "fileserver-01",  "cve": "CVE-2020-1472",  "name": "ZeroLogon",      "severity": "critical"},
]


def run(context: dict) -> dict:
    target  = context.get("target", "unknown")
    dry_run = context.get("dry_run", False)

    if dry_run:
        time.sleep(random.uniform(0.2, 0.8))
        return {
            "status":                "success",
            "message":               f"[+] Scanning subnet {target}... (dry-run) — {len(MOCK_HOSTS)} hosts enumerated, {len(MOCK_VULNS)} vulnerabilities identified.",
            "hosts":                 MOCK_HOSTS,
            "open_ports":            sorted({p for h in MOCK_HOSTS for p in h["open_ports"]}),
            "vulnerabilities_found": MOCK_VULNS,
            "mitre_tactic":          METADATA["mitre_tactic"],
            "mitre_technique":       METADATA["mitre_technique"],
        }

    # Simulate variable scan latency
    time.sleep(random.uniform(0.2, 0.8))

    # Probabilistic outcome
    if random.random() > SUCCESS_RATE:
        return {
            "status":                "fail",
            "message":               f"[-] Scan of {target} failed — network unreachable or all ICMP probes dropped.",
            "hosts":                 [],
            "open_ports":            [],
            "vulnerabilities_found": [],
            "mitre_tactic":          METADATA["mitre_tactic"],
            "mitre_technique":       METADATA["mitre_technique"],
        }

    discovered = MOCK_HOSTS
    all_ports  = sorted({p for h in discovered for p in h["open_ports"]})

    host_lines = [
        f"    [+] Host up: {h['hostname']} ({h['ip']})  open_ports={h['open_ports']}  os={h['os']}"
        for h in discovered
    ]
    vuln_lines = [
        f"    [!] Vuln on {v['host']}: {v['cve']} ({v['name']})  severity={v['severity']}"
        for v in MOCK_VULNS
    ]
    detail = "\n".join(host_lines + vuln_lines)

    return {
        "status":                "success",
        "message":               (
            f"[+] Subnet {target} — scan complete.  "
            f"{len(discovered)} hosts up, {len(all_ports)} unique open ports, "
            f"{len(MOCK_VULNS)} vulnerabilities detected.\n{detail}"
        ),
        "hosts":                 discovered,
        "open_ports":            all_ports,
        "vulnerabilities_found": MOCK_VULNS,
        "mitre_tactic":          METADATA["mitre_tactic"],
        "mitre_technique":       METADATA["mitre_technique"],
    }
