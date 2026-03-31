"""
Module: initial_access
Tactic: TA0001 — Initial Access
Technique: T1566 — Phishing

Simulates gaining an initial foothold on the target network.
Reads recon results to identify a target host.

SKIP CONDITION: If recon found no hosts, this module skips (nothing to attack).
CRITICAL: True — if this fails, the chain cannot progress.
"""

import random
import time

METADATA = {
    "name":            "initial_access",
    "description":     "Simulates phishing/exploit delivery to establish an initial foothold.",
    "mitre_tactic":    "TA0001 - Initial Access",
    "mitre_technique": "T1566 - Phishing",
    "critical":        True,  # If this fails, mark target NOT compromised
}

SUCCESS_RATE = 0.60

PHISHING_PRETEXTS = [
    "IT department password reset notice",
    "Payroll system update — action required",
    "Shared document from CEO",
    "VPN certificate renewal alert",
]


def run(context: dict) -> dict:
    dry_run = context.get("dry_run", False)

    # ── Skip check ──────────────────────────────────────────────────────────
    recon_results = context.get("results", {}).get("recon", {})
    hosts = recon_results.get("hosts", [])

    if not hosts and not dry_run:
        return {
            "status":               "skipped",
            "message":              "[-] Skipping initial_access — no hosts discovered by recon.",
            "target_host":          None,
            "method":               None,
            "credentials_obtained": False,
            "mitre_tactic":         METADATA["mitre_tactic"],
            "mitre_technique":      METADATA["mitre_technique"],
        }
    # ────────────────────────────────────────────────────────────────────────

    target_host = hosts[0] if hosts else {"hostname": "workstation-01", "ip": "192.168.1.10"}
    pretext     = random.choice(PHISHING_PRETEXTS)

    if dry_run:
        time.sleep(random.uniform(0.5, 1.5))
        return {
            "status":               "success",
            "message":              (
                f"[+] Phishing email delivered to user@{target_host.get('hostname')} "
                f"({target_host.get('ip')}) — pretext: \"{pretext}\" (dry-run)."
            ),
            "target_host":          target_host,
            "method":               "simulated_phishing",
            "credentials_obtained": True,
            "mitre_tactic":         METADATA["mitre_tactic"],
            "mitre_technique":      METADATA["mitre_technique"],
        }

    # Simulate delivery and user interaction latency
    time.sleep(random.uniform(0.5, 1.5))

    # Probabilistic outcome
    if random.random() > SUCCESS_RATE:
        return {
            "status":               "fail",
            "message":              (
                f"[-] Phishing attempt against {target_host.get('hostname')} failed — "
                f"email quarantined by mail filter or user did not interact."
            ),
            "target_host":          target_host,
            "method":               "simulated_phishing",
            "credentials_obtained": False,
            "mitre_tactic":         METADATA["mitre_tactic"],
            "mitre_technique":      METADATA["mitre_technique"],
        }

    # 80% of successful phishes also capture credentials
    credentials_obtained = random.random() < 0.80

    return {
        "status":               "success",
        "message":              (
            f"[+] Phishing email opened by user@{target_host.get('hostname')} "
            f"({target_host.get('ip')}) — pretext: \"{pretext}\".\n"
            f"[+] Malicious macro executed — reverse shell spawned.  "
            f"Credential capture: {'successful' if credentials_obtained else 'not obtained'}."
        ),
        "target_host":          target_host,
        "method":               "simulated_phishing",
        "credentials_obtained": credentials_obtained,
        "mitre_tactic":         METADATA["mitre_tactic"],
        "mitre_technique":      METADATA["mitre_technique"],
    }
