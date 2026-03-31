"""
Module: execution
Tactic: TA0002 — Execution
Technique: T1059.001 — PowerShell

Simulates remote command execution on the compromised host.

SKIP CONDITION: If initial_access did not succeed, there is no foothold
and this module cannot execute — it skips.
CRITICAL: True — required for the compromise chain to continue.
"""

import random
import time

METADATA = {
    "name":            "execution",
    "description":     "Simulates remote command execution via PowerShell on the foothold host.",
    "mitre_tactic":    "TA0002 - Execution",
    "mitre_technique": "T1059.001 - PowerShell",
    "critical":        True,
}

SUCCESS_RATE = 0.70

# 25% chance of landing admin; 75% user
PRIVILEGE_POOL = ["admin", "user", "user", "user"]


def run(context: dict) -> dict:
    dry_run = context.get("dry_run", False)

    # ── Skip check ──────────────────────────────────────────────────────────
    ia_result = context.get("results", {}).get("initial_access", {})
    if ia_result.get("status") != "success" and not dry_run:
        return {
            "status":          "skipped",
            "message":         "[-] Skipping execution — no foothold established (initial_access did not succeed).",
            "shell_obtained":  False,
            "privilege_level": None,
            "commands_run":    [],
            "mitre_tactic":    METADATA["mitre_tactic"],
            "mitre_technique": METADATA["mitre_technique"],
        }
    # ────────────────────────────────────────────────────────────────────────

    foothold = ia_result.get("target_host", {"hostname": "workstation-01", "ip": "192.168.1.10"})

    if dry_run:
        time.sleep(random.uniform(0.3, 1.0))
        return {
            "status":          "success",
            "message":         f"[+] PowerShell payload would execute on {foothold.get('hostname')} (dry-run).",
            "shell_obtained":  True,
            "privilege_level": "user",
            "commands_run":    [],
            "mitre_tactic":    METADATA["mitre_tactic"],
            "mitre_technique": METADATA["mitre_technique"],
        }

    time.sleep(random.uniform(0.3, 1.0))

    # Probabilistic outcome
    if random.random() > SUCCESS_RATE:
        return {
            "status":          "fail",
            "message":         (
                f"[-] Payload execution on {foothold.get('hostname')} blocked — "
                f"EDR/AV detected PowerShell injection and terminated the process."
            ),
            "shell_obtained":  False,
            "privilege_level": None,
            "commands_run":    [],
            "mitre_tactic":    METADATA["mitre_tactic"],
            "mitre_technique": METADATA["mitre_technique"],
        }

    privilege = random.choice(PRIVILEGE_POOL)
    user      = "CORP\\Administrator" if privilege == "admin" else "CORP\\jsmith"

    simulated_output = [
        {"cmd": "whoami",        "output": user},
        {"cmd": "ipconfig /all", "output": f"IPv4 Address: {foothold.get('ip')} | DNS: 192.168.1.30"},
        {"cmd": "net user",      "output": "Accounts: jsmith, administrator, svc_backup"},
        {"cmd": "tasklist",      "output": "explorer.exe, chrome.exe, svchost.exe, AcrobatReader.exe"},
    ]

    return {
        "status":          "success",
        "message":         (
            f"[+] PowerShell reverse shell active on {foothold.get('hostname')} ({foothold.get('ip')}) "
            f"as {user}.  Privilege level: {privilege}.  "
            f"{len(simulated_output)} recon commands executed successfully."
        ),
        "shell_obtained":  True,
        "privilege_level": privilege,
        "commands_run":    simulated_output,
        "user_context":    user,
        "mitre_tactic":    METADATA["mitre_tactic"],
        "mitre_technique": METADATA["mitre_technique"],
    }
