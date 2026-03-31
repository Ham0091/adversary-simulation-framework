"""
modules/detection.py — Blue-Team Detection Simulation
======================================================
Simulates security controls observing the attacker's activity and firing
alerts.  Consumes context["reporter"].events and context["results"] to
determine which activity was visible.

Each rule maps a module + trigger condition → an Alert.  Rules are
evaluated probabilistically: the ``confidence`` field is both the
probability that the control *fires* and the confidence value in the Alert.

Detection Score
---------------
Weighted sum of fired alerts, capped at 100:
  critical : 35 pts
  high     : 20 pts
  medium   : 10 pts
  low      :  5 pts

Usage (called automatically by main.py after pipeline completes):
    from modules import detection
    result = detection.run(context)
    # result["alerts"]          -> list[dict]
    # result["detection_score"] -> int (0–100)
"""

import random

from core.types import Alert, SEVERITY_WEIGHT

METADATA = {
    "name":        "detection",
    "description": "Simulates blue-team security controls raising alerts on attacker activity.",
    "critical":    False,
}

# ─────────────────────────────────────────────────────────────────────────────
# Alert rule catalogue
# Each entry:
#   module     — which attack module produced the observable activity
#   trigger    — "success" or "any" (fires regardless of module outcome)
#   alert_name — human-readable alert title
#   severity   — low | medium | high | critical
#   confidence — probability (0–1) that the control fires on this activity
#   reason     — explanation of what was detected
# ─────────────────────────────────────────────────────────────────────────────
ALERT_RULES: list[dict] = [
    {
        "module":     "recon",
        "trigger":    "success",
        "alert_name": "Network Reconnaissance Detected",
        "severity":   "medium",
        "confidence": 0.55,
        "reason":     "Multiple sequential port scan probes observed across internal subnet; matches T1046 signature.",
    },
    {
        "module":     "initial_access",
        "trigger":    "success",
        "alert_name": "Suspicious Phishing Email Delivered",
        "severity":   "high",
        "confidence": 0.70,
        "reason":     "Email gateway flagged an inbound message with a macro-enabled attachment targeting an internal user.",
    },
    {
        "module":     "initial_access",
        "trigger":    "success",
        "alert_name": "Macro Execution in Office Document",
        "severity":   "high",
        "confidence": 0.65,
        "reason":     "VBA macro auto-execution detected in user-delivered document; spawned child process.",
    },
    {
        "module":     "execution",
        "trigger":    "success",
        "alert_name": "Unusual PowerShell Execution",
        "severity":   "high",
        "confidence": 0.80,
        "reason":     "PowerShell launched with obfuscated command-line and -WindowStyle Hidden flag detected by EDR.",
    },
    {
        "module":     "execution",
        "trigger":    "success",
        "alert_name": "Credential Discovery Activity",
        "severity":   "medium",
        "confidence": 0.50,
        "reason":     "'net user' and 'whoami' executed in rapid succession from a non-admin process context.",
    },
    {
        "module":     "persistence",
        "trigger":    "success",
        "alert_name": "Suspicious Scheduled Task Created",
        "severity":   "high",
        "confidence": 0.75,
        "reason":     "schtasks.exe created a new task under \\Microsoft\\Windows\\ with ONLOGON trigger and a hidden PowerShell action.",
    },
    {
        "module":     "persistence",
        "trigger":    "success",
        "alert_name": "Persistence Mechanism Registered",
        "severity":   "critical",
        "confidence": 0.60,
        "reason":     "A persistence artefact (scheduled task) was written to disk and confirmed in Task Scheduler registry hive.",
    },
    {
        "module":     "exfiltration",
        "trigger":    "success",
        "alert_name": "Large Outbound Data Transfer Detected",
        "severity":   "critical",
        "confidence": 0.65,
        "reason":     "Anomalous HTTPS POST to an uncategorised external host; data volume exceeds baseline by >10x.",
    },
    {
        "module":     "exfiltration",
        "trigger":    "success",
        "alert_name": "Data Loss Prevention Policy Triggered",
        "severity":   "high",
        "confidence": 0.55,
        "reason":     "DLP engine flagged outbound transfer containing file types matching sensitive document patterns (xlsx, docx, kdbx).",
    },
]


def run(context: dict) -> dict:
    """
    Evaluate all alert rules against the completed run and return detection results.

    Parameters
    ----------
    context : shared simulation context.
        Uses:
          context["results"]  — to check per-module statuses
          context["reporter"] — to read structured events (optional enrichment)

    Returns
    -------
    dict with: status, message, alerts (list[dict]), detection_score (int),
               total_alerts, severity_breakdown.
    """
    results = context.get("results", {})
    alerts: list[Alert] = []

    for rule in ALERT_RULES:
        mod_name   = rule["module"]
        mod_status = results.get(mod_name, {}).get("status", "")

        # Determine if trigger condition is met
        triggered = (
            (rule["trigger"] == "success" and mod_status == "success")
            or (rule["trigger"] == "any"     and mod_status in ("success", "fail"))
        )

        if not triggered:
            continue

        # Roll against confidence — models detection evasion / control gaps
        if random.random() > rule["confidence"]:
            continue  # control missed this activity

        alert = Alert(
            alert_name = rule["alert_name"],
            severity   = rule["severity"],
            module     = mod_name,
            confidence = rule["confidence"],
            reason     = rule["reason"],
        )
        alerts.append(alert)

    # ── Detection score ──────────────────────────────────────────────────
    raw_score  = sum(a.weight for a in alerts)
    det_score  = min(100, raw_score)

    # ── Severity breakdown ───────────────────────────────────────────────
    breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in alerts:
        breakdown[a.severity] = breakdown.get(a.severity, 0) + 1

    alert_dicts = [a.as_dict() for a in alerts]

    # ── First detected stage ─────────────────────────────────────────────
    first_detected = alerts[0].module if alerts else None

    return {
        "status":            "success",
        "message":           (
            f"[+] Detection analysis complete: {len(alerts)} alert(s) fired.  "
            f"Detection score: {det_score}/100."
        ),
        "alerts":            alert_dicts,
        "detection_score":   det_score,
        "total_alerts":      len(alerts),
        "severity_breakdown": breakdown,
        "first_detected_at": first_detected,
    }
