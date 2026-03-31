"""
Module: persistence
Tactic: TA0003 — Persistence
Technique: T1053.005 — Scheduled Task/Job

Simulates establishing persistence on the compromised host via a scheduled task.

SKIP CONDITION: If execution did not succeed, there is no active session
to install persistence from — this module skips.
"""

import random
import time

METADATA = {
    "name":            "persistence",
    "description":     "Simulates persistence via a scheduled task on the compromised host.",
    "mitre_tactic":    "TA0003 - Persistence",
    "mitre_technique": "T1053.005 - Scheduled Task/Job",
    "critical":        False,
}

SUCCESS_RATE = 0.80

TASK_NAMES = [
    "\\Microsoft\\Windows\\UpdateCheck",
    "\\Microsoft\\Windows\\Telemetry\\CompatTelRunner",
    "\\Microsoft\\Windows\\SyncCenter\\SyncProviderRun",
]


def run(context: dict) -> dict:
    dry_run = context.get("dry_run", False)

    # ── Skip check ──────────────────────────────────────────────────────────
    exec_result = context.get("results", {}).get("execution", {})
    if exec_result.get("status") != "success" and not dry_run:
        return {
            "status":          "skipped",
            "message":         "[-] Skipping persistence — no active shell (execution did not succeed).",
            "task":            None,
            "mitre_tactic":    METADATA["mitre_tactic"],
            "mitre_technique": METADATA["mitre_technique"],
        }
    # ────────────────────────────────────────────────────────────────────────

    privilege = exec_result.get("privilege_level", "user")
    foothold_hostname = (
        context.get("results", {})
        .get("initial_access", {})
        .get("target_host", {})
        .get("hostname", "workstation-01")
    )
    run_as = "SYSTEM" if privilege == "admin" else "CORP\\jsmith"

    if dry_run:
        time.sleep(random.uniform(0.2, 0.7))
        task_name = random.choice(TASK_NAMES)
        return {
            "status":          "success",
            "message":         f"[+] Would create scheduled task '{task_name}' on {foothold_hostname} (dry-run).",
            "task":            {"name": task_name, "trigger": "ONLOGON", "user": run_as},
            "mitre_tactic":    METADATA["mitre_tactic"],
            "mitre_technique": METADATA["mitre_technique"],
        }

    time.sleep(random.uniform(0.2, 0.7))

    # Probabilistic outcome
    if random.random() > SUCCESS_RATE:
        return {
            "status":          "fail",
            "message":         (
                f"[-] Failed to create scheduled task on {foothold_hostname} — "
                f"insufficient privileges or group policy blocked schtasks.exe."
            ),
            "task":            None,
            "mitre_tactic":    METADATA["mitre_tactic"],
            "mitre_technique": METADATA["mitre_technique"],
        }

    task_name = random.choice(TASK_NAMES)
    task = {
        "name":    task_name,
        "trigger": "ONLOGON",
        "action":  "powershell.exe -WindowStyle Hidden -File C:\\ProgramData\\upd.ps1",
        "user":    run_as,
    }

    return {
        "status":          "success",
        "message":         (
            f"[+] Scheduled task '{task['name']}' installed on {foothold_hostname}.\n"
            f"    Trigger: {task['trigger']} | Runs as: {task['user']} | "
            f"Action: {task['action']}"
        ),
        "task":            task,
        "mitre_tactic":    METADATA["mitre_tactic"],
        "mitre_technique": METADATA["mitre_technique"],
    }
