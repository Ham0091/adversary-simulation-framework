"""
modules/reporting.py — Observability & Reporting Layer
======================================================
Collects structured events emitted during a simulation run and produces
a unified JSON report.  Designed to be:
  - backward-compatible: existing modules do NOT need to call it directly.
  - opt-in rich: modules CAN call context["reporter"].log_event() for
    fine-grained intra-module events beyond the single per-module result.

Public API
----------
  reporter = RunReporter(run_id, target, dry_run, scenario)
  reporter.log_event(module, status, message, metadata={})
  reporter.build_final_report(context) -> dict
  reporter.export_json_report(filepath)         -> pathlib.Path
"""

import json
from datetime import datetime, timezone
from pathlib import Path


# ─────────────────────────────────────────────────────────────────────────────
# Event status constants (mirrors module return values)
# ─────────────────────────────────────────────────────────────────────────────
STATUS_SUCCESS  = "success"
STATUS_FAIL     = "fail"
STATUS_SKIPPED  = "skipped"
STATUS_INFO     = "info"      # free-form informational events from any module
STATUS_ERROR    = "error"     # unhandled engine-level error


class RunReporter:
    """
    Central observability object for a single simulation run.
    One instance is created per run and injected into context["reporter"].

    Modules that want fine-grained event emission call::

        context["reporter"].log_event(
            module   = "recon",
            status   = "info",
            message  = "[+] Host discovered: workstation-01",
            metadata = {"ip": "192.168.1.10", "latency_ms": 12},
        )

    The engine itself calls log_event() automatically after every module
    completes, so existing modules work with zero changes.
    """

    def __init__(
        self,
        run_id:   str,
        target:   str,
        dry_run:  bool,
        scenario: list[str],
    ):
        self.run_id   = run_id
        self.target   = target
        self.dry_run  = dry_run
        self.scenario = scenario

        self._started_at: str = datetime.now(timezone.utc).isoformat()
        self._events: list[dict] = []

    # ──────────────────────────────────────────────────────────────────────
    # Core event emitter
    # ──────────────────────────────────────────────────────────────────────
    def log_event(
        self,
        module:   str,
        status:   str,
        message:  str,
        metadata: dict | None = None,
    ) -> dict:
        """
        Append a structured event to the in-memory event log.

        Parameters
        ----------
        module   : name of the emitting module (or "engine" for engine-level events)
        status   : one of success / fail / skipped / info / error
        message  : human-readable description of what happened
        metadata : optional dict with any additional structured data

        Returns the event dict (useful for callers that want to inspect it).
        """
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "module":    module,
            "status":    status,
            "message":   message,
            "metadata":  metadata or {},
        }
        self._events.append(event)
        return event

    # ──────────────────────────────────────────────────────────────────────
    # Report assembly
    # ──────────────────────────────────────────────────────────────────────
    def build_final_report(self, context: dict) -> dict:
        """
        Assemble the complete run report from in-memory state + context.

        The returned dict matches the required schema::

            {
              "run_id":      str,
              "timestamp":   str  (ISO-8601, run start),
              "target":      str,
              "dry_run":     bool,
              "scenario":    [str, ...],
              "modules":     [ {module, status, duration_ms, message, output}, ... ],
              "events":      [ {timestamp, module, status, message, metadata}, ... ],
              "summary": {
                "total":         int,
                "success":       int,
                "failed":        int,
                "skipped":       int,
                "total_duration_ms": float,
              },
              "final_state": {
                "compromised": bool,
                "reason":      str,
              }
            }
        """
        results    = context.get("results", {})
        compromised = context.get("compromised", False)

        # ── Per-module summary rows ──────────────────────────────────────
        module_rows = []
        for mod_name in self.scenario:
            mod_result   = results.get(mod_name, {})
            mod_status   = mod_result.get("status",      "unknown")
            mod_message  = mod_result.get("message",     "")
            mod_duration = mod_result.get("_duration_ms", 0.0)

            # Strip internal keys before embedding output payload
            output = {
                k: v for k, v in mod_result.items()
                if k not in ("status", "message", "_duration_ms")
            }

            module_rows.append({
                "module":      mod_name,
                "status":      mod_status,
                "duration_ms": mod_duration,
                "message":     mod_message,
                "output":      output,
            })

        # ── Summary counts ───────────────────────────────────────────────
        total_ms = sum(r["duration_ms"] for r in module_rows)
        summary  = {
            "total":             len(module_rows),
            "success":           sum(1 for r in module_rows if r["status"] == STATUS_SUCCESS),
            "failed":            sum(1 for r in module_rows if r["status"] == STATUS_FAIL),
            "skipped":           sum(1 for r in module_rows if r["status"] == STATUS_SKIPPED),
            "total_duration_ms": round(total_ms, 2),
        }

        # ── Final-state reason string ────────────────────────────────────
        exec_ok    = results.get("execution",    {}).get("status") == STATUS_SUCCESS
        persist_ok = results.get("persistence",  {}).get("status") == STATUS_SUCCESS
        exfil_ok   = results.get("exfiltration", {}).get("status") == STATUS_SUCCESS

        if compromised:
            reason = "execution succeeded and at least one post-exploitation step succeeded"
        elif not exec_ok:
            reason = "execution module failed or was skipped"
        else:
            reason = "neither persistence nor exfiltration succeeded"

        # ── Security analysis (populated by detection + attack_graph) ───
        det_result   = results.get("detection",    {})
        graph_result = results.get("attack_graph", {})

        security_analysis = {
            "detection_score":    det_result.get("detection_score",    0),
            "total_alerts":       det_result.get("total_alerts",       0),
            "severity_breakdown": det_result.get("severity_breakdown", {}),
            "first_detected_at":  det_result.get("first_detected_at",  None),
            "alerts":             det_result.get("alerts",             []),
            "attack_graph":       graph_result.get("graph",            {"nodes": [], "edges": []}),
        }

        return {
            "run_id":    self.run_id,
            "timestamp": self._started_at,
            "target":    self.target,
            "dry_run":   self.dry_run,
            "scenario":  self.scenario,
            "modules":   module_rows,
            "events":    list(self._events),     # snapshot — never mutate after export
            "summary":   summary,
            "final_state": {
                "compromised": compromised,
                "reason":      reason,
            },
            "security_analysis": security_analysis,
        }

    # ──────────────────────────────────────────────────────────────────────
    # Export
    # ──────────────────────────────────────────────────────────────────────
    def export_json_report(self, context: dict, filepath: str | Path | None = None) -> Path:
        """
        Build the final report and write it to *filepath* as pretty-printed JSON.

        If *filepath* is None the default path ``run_report.json`` is used
        (always in the working directory — easy to find).  A timestamped copy
        is also written alongside it so previous reports are never silently
        overwritten.

        Returns the Path of the timestamped file.
        """
        report       = self.build_final_report(context)
        default_path = Path("run_report.json")
        ts_path      = Path(f"report_{self.run_id}.json")

        target_path  = Path(filepath) if filepath else default_path

        payload = json.dumps(report, indent=2, default=str)

        # Always write the fixed-name "latest" copy
        target_path.write_text(payload, encoding="utf-8")

        # Always write a timestamped archive copy (never overwrite)
        if ts_path != target_path:
            ts_path.write_text(payload, encoding="utf-8")

        return ts_path

    # ──────────────────────────────────────────────────────────────────────
    # Convenience read-only properties
    # ──────────────────────────────────────────────────────────────────────
    @property
    def events(self) -> list[dict]:
        """Read-only snapshot of all collected events."""
        return list(self._events)

    @property
    def event_count(self) -> int:
        return len(self._events)
