"""
Adversary Simulation Framework — Web Dashboard
================================================
Flask thin visualization layer over existing JSON simulation reports.
Run:  python3 app.py
"""

import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

from flask import Flask, abort, jsonify, redirect, render_template, request, url_for

app = Flask(__name__)

# Reports live in the project root (same directory as app.py)
REPORTS_DIR = pathlib.Path(__file__).parent
REPORT_GLOB = "report_*.json"


# ─── Helper functions ─────────────────────────────────────────────────────────

def load_all_reports() -> list[dict]:
    """Load all simulation reports from disk, newest first."""
    reports = []
    for path in sorted(REPORTS_DIR.glob(REPORT_GLOB), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            data["_file"] = path.name
            reports.append(data)
        except (json.JSONDecodeError, OSError):
            continue
    return reports


def get_report_by_id(run_id: str) -> dict | None:
    """Return a single report matched by run_id, or None."""
    for path in REPORTS_DIR.glob(REPORT_GLOB):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("run_id") == run_id:
                return data
        except (json.JSONDecodeError, OSError):
            continue
    return None


def compare_reports(r1: dict, r2: dict, r3: dict | None = None) -> dict:
    """Build a structured side-by-side comparison of 2–3 reports."""

    def module_map(r: dict) -> dict:
        return {m["module"]: m for m in r.get("modules", [])}

    m1 = module_map(r1)
    m2 = module_map(r2)
    m3 = module_map(r3) if r3 else {}

    all_modules = list(dict.fromkeys(list(m1) + list(m2) + list(m3)))

    rows = []
    for mod in all_modules:
        s1 = m1.get(mod, {}).get("status", "missing")
        s2 = m2.get(mod, {}).get("status", "missing")
        s3 = m3.get(mod, {}).get("status", "missing") if r3 else None
        differs = s1 != s2 or (s3 is not None and (s3 != s1 or s3 != s2))
        rows.append({
            "module":   mod,
            "status_a": s1,
            "status_b": s2,
            "status_c": s3,
            "differs":  differs,
        })

    def sa(r: dict) -> dict:
        return r.get("security_analysis", {})

    result = {
        "modules":         rows,
        "score_a":         sa(r1).get("detection_score", 0),
        "score_b":         sa(r2).get("detection_score", 0),
        "compromised_a":   r1.get("final_state", {}).get("compromised", False),
        "compromised_b":   r2.get("final_state", {}).get("compromised", False),
        "first_detect_a":  sa(r1).get("first_detected_at") or "—",
        "first_detect_b":  sa(r2).get("first_detected_at") or "—",
        "alerts_a":        sa(r1).get("total_alerts", 0),
        "alerts_b":        sa(r2).get("total_alerts", 0),
        "target_a":        r1.get("target", "—"),
        "target_b":        r2.get("target", "—"),
        "dry_run_a":       r1.get("dry_run", False),
        "dry_run_b":       r2.get("dry_run", False),
        "has_third":       r3 is not None,
    }

    if r3:
        result.update({
            "score_c":        sa(r3).get("detection_score", 0),
            "compromised_c":  r3.get("final_state", {}).get("compromised", False),
            "first_detect_c": sa(r3).get("first_detected_at") or "—",
            "alerts_c":       sa(r3).get("total_alerts", 0),
            "target_c":       r3.get("target", "—"),
            "dry_run_c":      r3.get("dry_run", False),
        })

    return result


def _fmt_timestamp(ts: str) -> str:
    """Convert ISO timestamp to a readable string, silently ignoring errors."""
    try:
        dt = datetime.fromisoformat(ts)
        return dt.strftime("%Y-%m-%d  %H:%M:%S UTC")
    except (ValueError, TypeError):
        return ts or "—"


# ─── Template helpers ─────────────────────────────────────────────────────────

@app.template_filter("fmt_ts")
def fmt_ts_filter(value: str) -> str:
    return _fmt_timestamp(value)


@app.template_filter("score_class")
def score_class_filter(score: int) -> str:
    if score >= 70:
        return "score-critical"
    if score >= 40:
        return "score-high"
    return "score-low"


@app.template_filter("severity_class")
def severity_class_filter(sev: str) -> str:
    return {
        "critical": "badge-critical",
        "high":     "badge-red",
        "medium":   "badge-amber",
        "low":      "badge-green",
    }.get((sev or "").lower(), "badge-grey")


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    reports = load_all_reports()

    filter_compromised = request.args.get("compromised") == "1"
    filter_detected    = request.args.get("detected") == "1"
    sort_by            = request.args.get("sort", "date")

    if filter_compromised:
        reports = [r for r in reports if r.get("final_state", {}).get("compromised")]
    if filter_detected:
        reports = [r for r in reports
                   if r.get("security_analysis", {}).get("detection_score", 0) > 0]

    if sort_by == "score_asc":
        reports.sort(key=lambda r: r.get("security_analysis", {}).get("detection_score", 0))
    elif sort_by == "score_desc":
        reports.sort(key=lambda r: r.get("security_analysis", {}).get("detection_score", 0),
                     reverse=True)
    else:  # "date" (default)
        reports.sort(key=lambda r: r.get("timestamp", ""), reverse=True)

    return render_template(
        "index.html",
        reports=reports,
        sort_by=sort_by,
        filter_compromised=filter_compromised,
        filter_detected=filter_detected,
    )


@app.route("/run/<run_id>")
def run_detail(run_id: str):
    report = get_report_by_id(run_id)
    if report is None:
        abort(404)
    return render_template("run_detail.html", report=report)


@app.route("/compare")
def compare():
    all_reports = load_all_reports()
    ids = request.args.getlist("id")

    compared  = None
    selected  = []
    run_a = run_b = run_c = None

    if len(ids) >= 2:
        run_a = get_report_by_id(ids[0])
        run_b = get_report_by_id(ids[1])
        run_c = get_report_by_id(ids[2]) if len(ids) >= 3 else None

        if run_a and run_b:
            selected   = [r for r in [run_a, run_b, run_c] if r]
            compared   = compare_reports(run_a, run_b, run_c)

    return render_template(
        "compare.html",
        all_reports=all_reports,
        selected_ids=ids,
        selected=selected,
        compared=compared,
        run_a=run_a,
        run_b=run_b,
        run_c=run_c,
    )


@app.post("/run")
def trigger_run():
    """Trigger a new simulation from the web UI."""
    data    = request.get_json(silent=True) or {}
    target  = (data.get("target") or "192.168.1.0/24").strip()
    dry_run = bool(data.get("dry_run", True))

    engine  = pathlib.Path(__file__).parent / "main.py"
    cmd     = [sys.executable, str(engine), "--confirm", "--target", target]
    if dry_run:
        cmd.append("--dry-run")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(pathlib.Path(__file__).parent),
        )
    except subprocess.TimeoutExpired:
        return jsonify({"ok": False, "error": "Simulation timed out (120 s)"}), 504

    if proc.returncode != 0:
        return jsonify({"ok": False, "error": proc.stderr or "Non-zero exit code"}), 500

    # Return the newest report created after this run
    reports = load_all_reports()
    newest_id = reports[0].get("run_id") if reports else None
    return jsonify({"ok": True, "run_id": newest_id})


@app.route("/api/report/<run_id>")
def api_report(run_id: str):
    """Return the raw JSON for a single run (useful for debugging / export)."""
    report = get_report_by_id(run_id)
    if report is None:
        abort(404)
    return jsonify(report)


# ─── Error pages ──────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(_err):
    return render_template("404.html"), 404


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("  AdSim Dashboard →  http://127.0.0.1:5050")
    app.run(debug=True, port=5050, use_reloader=True)
