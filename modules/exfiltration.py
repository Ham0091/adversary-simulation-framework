"""
Module: exfiltration
Tactic: TA0010 — Exfiltration
Technique: T1048 — Exfiltration Over Alternative Protocol

Simulates collecting and exfiltrating sensitive data from the compromised host.

SKIP CONDITION: If execution did not succeed there is no access to read data.
"""

import random
import time

METADATA = {
    "name":            "exfiltration",
    "description":     "Simulates data collection and exfiltration over HTTPS.",
    "mitre_tactic":    "TA0010 - Exfiltration",
    "mitre_technique": "T1048 - Exfiltration Over Alternative Protocol",
    "critical":        False,
}

SUCCESS_RATE = 0.75

# Mock sensitive files found on the target
MOCK_FILES = [
    {"path": "C:\\Users\\jsmith\\Documents\\Q1_budget.xlsx",       "size_kb": 42},
    {"path": "C:\\Users\\jsmith\\Desktop\\vpn_creds.txt",          "size_kb":  1},
    {"path": "C:\\ProgramData\\corp\\db_connection.json",            "size_kb":  3},
    {"path": "C:\\Users\\jsmith\\Documents\\client_roster.docx",   "size_kb": 18},
    {"path": "C:\\Users\\jsmith\\AppData\\Roaming\\keepass.kdbx","size_kb": 11},
]

C2_ENDPOINTS = [
    "https://c2.attacker-lab.local/upload",
    "https://update-cdn.legitimate-looking.net/push",
    "https://telemetry.fake-saas.io/beacon",
]


def run(context: dict) -> dict:
    dry_run = context.get("dry_run", False)

    # ── Skip check ──────────────────────────────────────────────────────────
    exec_result = context.get("results", {}).get("execution", {})
    if exec_result.get("status") != "success" and not dry_run:
        return {
            "status":            "skipped",
            "message":           "[-] Skipping exfiltration — no active shell (execution did not succeed).",
            "files_exfiltrated": [],
            "total_kb":          0,
            "c2_endpoint":       None,
            "mitre_tactic":      METADATA["mitre_tactic"],
            "mitre_technique":   METADATA["mitre_technique"],
        }
    # ────────────────────────────────────────────────────────────────────────

    c2 = random.choice(C2_ENDPOINTS)

    if dry_run:
        time.sleep(random.uniform(0.5, 1.2))
        return {
            "status":            "success",
            "message":           f"[+] Would collect and exfiltrate {len(MOCK_FILES)} files via HTTPS to {c2} (dry-run).",
            "files_exfiltrated": [],
            "total_kb":          0,
            "c2_endpoint":       c2,
            "mitre_tactic":      METADATA["mitre_tactic"],
            "mitre_technique":   METADATA["mitre_technique"],
        }

    # Simulate file collection + chunked HTTPS upload
    time.sleep(random.uniform(0.5, 1.2))

    # Probabilistic outcome
    if random.random() > SUCCESS_RATE:
        return {
            "status":            "fail",
            "message":           (
                f"[-] Exfiltration to {c2} failed — outbound HTTPS traffic "
                f"to unknown host blocked by DLP/firewall."
            ),
            "files_exfiltrated": [],
            "total_kb":          0,
            "c2_endpoint":       c2,
            "mitre_tactic":      METADATA["mitre_tactic"],
            "mitre_technique":   METADATA["mitre_technique"],
        }

    # Randomly exfiltrate a subset of available files
    count    = random.randint(2, len(MOCK_FILES))
    exfil    = random.sample(MOCK_FILES, count)
    total_kb = sum(f["size_kb"] for f in exfil)
    file_list = "\n".join(f"    [↑] {f['path']}  ({f['size_kb']} KB)" for f in exfil)

    return {
        "status":            "success",
        "message":           (
            f"[+] {count} files ({total_kb} KB) exfiltrated to C2 via HTTPS (port 443).\n"
            f"{file_list}\n"
            f"    C2 endpoint: {c2}  |  Transfer complete."
        ),
        "files_exfiltrated": exfil,
        "total_kb":          total_kb,
        "c2_endpoint":       c2,
        "mitre_tactic":      METADATA["mitre_tactic"],
        "mitre_technique":   METADATA["mitre_technique"],
    }
