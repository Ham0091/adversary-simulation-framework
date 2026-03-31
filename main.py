"""
Adversary Simulation Framework — Engine
========================================
Educational red team simulation tool.
For authorized use in controlled lab environments ONLY.
"""

import argparse
import importlib
import json
import logging
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from modules.reporting import RunReporter


# ─────────────────────────────────────────────
# Colour helpers (works without external deps)
# ─────────────────────────────────────────────
RESET  = "\033[0m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"

def _c(color: str, text: str) -> str:
    """Wrap *text* in an ANSI colour code."""
    return f"{color}{text}{RESET}"


# ─────────────────────────────────────────────
# Safety banner
# ─────────────────────────────────────────────
BANNER = f"""
{BOLD}{RED}╔══════════════════════════════════════════════════════════╗
║          ADVERSARY SIMULATION FRAMEWORK v1.0             ║
║                  ⚠  AUTHORIZED USE ONLY ⚠               ║
╠══════════════════════════════════════════════════════════╣
║  This tool simulates attacker behaviour for EDUCATIONAL  ║
║  and RED TEAM training purposes ONLY.                    ║
║                                                          ║
║  You MUST have explicit written authorization before     ║
║  running this framework against any target or system.    ║
║  Unauthorized use is illegal and unethical.              ║
╚══════════════════════════════════════════════════════════╝{RESET}
"""

def print_banner():
    print(BANNER)


def confirm_authorized_use(auto_confirm: bool) -> bool:
    """
    Ask the operator to confirm authorized use.
    Skipped when --confirm flag is passed (useful in CI / lab scripts).
    """
    if auto_confirm:
        print(_c(YELLOW, "[!] --confirm flag set — skipping interactive authorization check.\n"))
        return True

    answer = input(
        _c(YELLOW, "Do you confirm you are authorized to run this simulation? [yes/no]: ")
    ).strip().lower()

    if answer != "yes":
        print(_c(RED, "\n[ABORTED] Authorization not confirmed. Exiting.\n"))
        return False
    return True


# ─────────────────────────────────────────────
# Logger
# ─────────────────────────────────────────────
class SimLogger:
    """
    Wraps Python's standard logging and maintains an in-memory log list
    that can later be persisted to SQLite.
    """

    def __init__(self):
        self.logs: list[dict] = []

        self._logger = logging.getLogger("adversary-sim")
        self._logger.setLevel(logging.DEBUG)

        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger.addHandler(handler)

    def _record(self, module: str, status: str, message: str, duration_ms: float = 0.0):
        entry = {
            "module":      module,
            "status":      status,
            "timestamp":   datetime.now(timezone.utc).isoformat(),
            "message":     message,
            "duration_ms": round(duration_ms, 2),
        }
        self.logs.append(entry)
        return entry

    def success(self, module: str, message: str, duration_ms: float = 0.0):
        self._record(module, "success", message, duration_ms)
        self._logger.info(
            _c(GREEN, f"  [✔] {module:<20}") + f" {message}"
            + _c(CYAN, f"  ({duration_ms:.0f}ms)")
        )

    def failure(self, module: str, message: str, duration_ms: float = 0.0):
        self._record(module, "fail", message, duration_ms)
        self._logger.error(
            _c(RED, f"  [✘] {module:<20}") + f" {message}"
            + _c(CYAN, f"  ({duration_ms:.0f}ms)")
        )

    def skip(self, module: str, message: str):
        self._record(module, "skipped", message)
        self._logger.warning(
            _c(YELLOW, f"  [~] {module:<20}") + f" {message}"
        )

    def info(self, message: str):
        self._logger.info(message)

    def print_summary(self):
        """Print a structured end-of-run summary table."""
        total    = len(self.logs)
        passed   = sum(1 for e in self.logs if e["status"] == "success")
        failed   = sum(1 for e in self.logs if e["status"] == "fail")
        skipped  = sum(1 for e in self.logs if e["status"] == "skipped")
        total_ms = sum(e["duration_ms"] for e in self.logs)

        print("\n" + BOLD + "─" * 60 + RESET)
        print(BOLD + "  RUN SUMMARY" + RESET)
        print("─" * 60)
        print(f"  {'Module':<22} {'Status':<10} {'Duration':>10}  Technique")
        print("  " + "─" * 56)
        for e in self.logs:
            if e["status"] == "success":
                status_str = _c(GREEN,  "success")
            elif e["status"] == "fail":
                status_str = _c(RED,    "fail   ")
            else:
                status_str = _c(YELLOW, "skipped")

            print(
                f"  {e['module']:<22} {status_str}  "
                f"  {e['duration_ms']:>6.0f}ms"
            )

        print("  " + "─" * 56)
        print(f"  Total: {total}  "
              + _c(GREEN,  f"✔ {passed}") + "  "
              + _c(RED,    f"✘ {failed}") + "  "
              + _c(YELLOW, f"~ {skipped}")
              + f"   ({total_ms:.0f}ms)")
        print("─" * 60 + "\n")


# ─────────────────────────────────────────────
# Scenario loader
# ─────────────────────────────────────────────
DEFAULT_SCENARIO = [
    "recon",
    "initial_access",
    "execution",
    "persistence",
    "exfiltration",
]


def load_scenario(path: str | None) -> list[str]:
    """
    Load a scenario from a JSON or YAML file, or fall back to DEFAULT_SCENARIO.

    JSON scenarios are handled by ScenarioRunner (supports seed + config
    overrides).  This function returns just the ordered module-name list so
    it remains backward-compatible with the rest of main.py; the full
    ScenarioRunner is invoked directly from main() when JSON is detected.
    """
    if path is None:
        return DEFAULT_SCENARIO

    scenario_path = Path(path)
    if not scenario_path.exists():
        print(_c(RED, f"[ERROR] Scenario file not found: {path}"))
        sys.exit(1)

    # ── JSON scenario (rich format) ──────────────────────────────────────
    if scenario_path.suffix.lower() == ".json":
        try:
            from scenario_runner import ScenarioRunner
            runner = ScenarioRunner(scenario_path)
            return runner.module_names
        except Exception as exc:
            print(_c(RED, f"[ERROR] Failed to load JSON scenario: {exc}"))
            sys.exit(1)

    # ── YAML scenario (legacy format) ───────────────────────────────────
    try:
        import yaml  # optional dep
    except ImportError:
        print(_c(RED, "[ERROR] PyYAML is required to load YAML scenarios: pip install pyyaml"))
        sys.exit(1)

    with scenario_path.open() as f:
        data = yaml.safe_load(f)

    modules = data.get("modules", [])
    if not modules:
        print(_c(RED, "[ERROR] Scenario file contains no modules."))
        sys.exit(1)

    # Scenario entries can be plain strings or dicts with a "name" key
    return [m if isinstance(m, str) else m["name"] for m in modules]


# ─────────────────────────────────────────────
# Module loader
# ─────────────────────────────────────────────
class ModuleLoader:
    """Dynamically imports modules from the /modules package."""

    MODULES_PACKAGE = "modules"

    @staticmethod
    def load(name: str):
        """
        Import and return a module object.
        Returns None if the module is missing or has no callable run().
        """
        full_name = f"{ModuleLoader.MODULES_PACKAGE}.{name}"
        try:
            mod = importlib.import_module(full_name)
        except ModuleNotFoundError:
            return None, f"Module file '{full_name}' not found"

        if not callable(getattr(mod, "run", None)):
            return None, f"Module '{name}' has no callable run() function"

        return mod, None


# ─────────────────────────────────────────────
# Execution engine
# ─────────────────────────────────────────────
class ExecutionEngine:
    """
    Iterates through a scenario (ordered list of module names),
    loads each module, passes a shared context dict, and collects results.
    """

    def __init__(self, scenario: list[str], context: dict, logger: SimLogger):
        self.scenario = scenario
        self.context  = context
        self.logger   = logger
        self.reporter: RunReporter = context["reporter"]

    def run(self):
        dry_run = self.context.get("dry_run", False)

        if dry_run:
            self.logger.info(_c(YELLOW, "\n[DRY-RUN MODE] Modules will describe actions without executing them.\n"))
        else:
            self.logger.info(_c(CYAN, "\n[LIVE MODE] Executing simulation scenario...\n"))

        for module_name in self.scenario:
            self._run_module(module_name, dry_run)

        self.logger.print_summary()

        # Compromise requires: execution succeeded AND (persistence OR exfiltration succeeded)
        results      = self.context.get("results", {})
        exec_ok      = results.get("execution",    {}).get("status") == "success"
        persist_ok   = results.get("persistence",  {}).get("status") == "success"
        exfil_ok     = results.get("exfiltration", {}).get("status") == "success"
        compromised  = exec_ok and (persist_ok or exfil_ok)
        self.context["compromised"] = compromised

        if compromised:
            self.logger.info(_c(GREEN,  "  [✔] SIMULATION OUTCOME: Target COMPROMISED\n"))
        else:
            reason = []
            if not exec_ok:
                reason.append("execution failed/skipped")
            elif not (persist_ok or exfil_ok):
                reason.append("neither persistence nor exfiltration succeeded")
            self.logger.info(
                _c(YELLOW, "  [~] SIMULATION OUTCOME: Target NOT fully compromised")
                + (f"  ({', '.join(reason)})" if reason else "") + "\n"
            )

        self._run_analysis_phase()
        self._print_blue_team_summary()
        self._export_report()

    def _run_analysis_phase(self):
        """Run attack_graph and detection modules as post-pipeline analysis."""
        from modules import attack_graph as ag_mod
        from modules import detection   as det_mod

        self.context.setdefault("results", {})

        # Attack graph — always runs; reads context["results"] and reporter
        try:
            ag_result = ag_mod.run(self.context)
        except Exception as exc:
            ag_result = {"status": "fail", "message": f"attack_graph error: {exc}",
                         "graph": {"nodes": [], "edges": []}, "node_count": 0, "edge_count": 0}
        self.context["results"]["attack_graph"] = ag_result
        self.reporter.log_event(
            module   = "attack_graph",
            status   = ag_result.get("status", "unknown"),
            message  = ag_result.get("message", ""),
            metadata = {"node_count": ag_result.get("node_count", 0),
                        "edge_count": ag_result.get("edge_count", 0)},
        )

        # Detection — probabilistic, reads context["results"]
        try:
            det_result = det_mod.run(self.context)
        except Exception as exc:
            det_result = {"status": "fail", "message": f"detection error: {exc}",
                          "alerts": [], "detection_score": 0, "total_alerts": 0,
                          "severity_breakdown": {}, "first_detected_at": None}
        self.context["results"]["detection"] = det_result
        self.reporter.log_event(
            module   = "detection",
            status   = det_result.get("status", "unknown"),
            message  = det_result.get("message", ""),
            metadata = {"detection_score":    det_result.get("detection_score", 0),
                        "total_alerts":       det_result.get("total_alerts", 0),
                        "severity_breakdown": det_result.get("severity_breakdown", {})},
        )

    def _print_blue_team_summary(self):
        """Print the blue-team analysis block to console."""
        det    = self.context["results"].get("detection",    {})
        graph  = self.context["results"].get("attack_graph", {})
        alerts = det.get("alerts", [])
        score  = det.get("detection_score", 0)
        bd     = det.get("severity_breakdown", {})
        first  = det.get("first_detected_at", None)
        compr  = self.context.get("compromised", False)

        # Severity colour map
        sev_color = {
            "critical": RED, "high": RED, "medium": YELLOW, "low": CYAN,
        }

        print(BOLD + "─" * 60 + RESET)
        print(BOLD + "  BLUE TEAM ANALYSIS" + RESET)
        print("─" * 60)

        compr_str = _c(RED, "YES — TARGET COMPROMISED") if compr else _c(GREEN, "NO")
        print(f"  {'Compromised':<22} {compr_str}")

        # Detection score with colour
        if score >= 70:
            score_col = GREEN
        elif score >= 40:
            score_col = YELLOW
        else:
            score_col = RED
        print(f"  {'Detection Score':<22} {_c(score_col, f'{score}/100')}")

        bd_parts = "  ".join(
            f"{_c(sev_color.get(s, RESET), s.upper())}: {n}"
            for s, n in bd.items() if n > 0
        )
        print(f"  {'Alerts Fired':<22} {det.get('total_alerts', 0)}  ({bd_parts if bd_parts else 'none'})")

        if first:
            print(f"  {'First Detected At':<22} {_c(YELLOW, first)}")
        else:
            print(f"  {'First Detected At':<22} {_c(GREEN, 'undetected')}")

        # Top 3 alerts
        if alerts:
            print("")
            print("  Top Alerts:")
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            top = sorted(alerts, key=lambda a: severity_order.get(a.get("severity", "low"), 9))[:3]
            for a in top:
                col = sev_color.get(a.get("severity", "low"), RESET)
                sev = f"[{a.get('severity','?').upper():<8}]"
                print(
                    f"  {_c(col, sev)}  {a.get('module','?'):<18}"
                    f" {a.get('alert_name','')}  "
                    + _c(CYAN, f"(confidence: {a.get('confidence',0):.0%})")
                )
        else:
            print(f"  {_c(GREEN, '  No alerts fired — attack went undetected.')}")

        # Graph summary
        g_nodes = graph.get("graph", {}).get("nodes", [])
        g_edges = graph.get("graph", {}).get("edges", [])
        print(f"\n  {'Attack Graph':<22} {len(g_nodes)} nodes, {len(g_edges)} edges")
        print("─" * 60 + "\n")

    def _run_module(self, name: str, dry_run: bool):
        mod, error = ModuleLoader.load(name)

        if mod is None:
            self.logger.skip(name, error)
            return

        # Ensure per-module result bucket exists in context
        self.context.setdefault("results", {})

        start = time.perf_counter()
        try:
            result = mod.run(self.context)
        except Exception as exc:
            elapsed = (time.perf_counter() - start) * 1000
            self.logger.failure(name, f"Unhandled exception: {exc}", elapsed)
            return

        elapsed = (time.perf_counter() - start) * 1000

        if not isinstance(result, dict):
            self.logger.failure(name, "run() did not return a dict", elapsed)
            return

        # Stamp timing into the result so the reporter can surface it
        result["_duration_ms"] = round(elapsed, 2)

        # Store the module's result in the shared context
        self.context["results"][name] = result

        status  = result.get("status",  "unknown")
        message = result.get("message", "(no message)")

        # A module signals it is critical via METADATA["critical"] = True.
        # Critical failures are noted in the log; compromise is evaluated after the full run.
        is_critical = getattr(mod, "METADATA", {}).get("critical", False)

        if status == "success":
            self.logger.success(name, message, elapsed)
        elif status == "skipped":
            # Module decided at runtime it should not execute (e.g. missing prereq).
            self.logger.skip(name, message)
        else:
            self.logger.failure(name, message, elapsed)
            if is_critical:
                self.logger.info(
                    _c(RED, f"  [!] Critical module '{name}' failed — downstream modules will skip.")
                )

        # ── Auto-log a structured event for every module completion ──────
        mitre_tactic    = result.get("mitre_tactic",    "")
        mitre_technique = result.get("mitre_technique", "")
        self.reporter.log_event(
            module   = name,
            status   = status,
            message  = message,
            metadata = {
                "duration_ms":     round(elapsed, 2),
                "mitre_tactic":    mitre_tactic,
                "mitre_technique": mitre_technique,
                "is_critical":     is_critical,
            },
        )

    def _export_report(self):
        """Use RunReporter to write the unified JSON report."""
        ts_path = self.reporter.export_json_report(self.context)
        self.logger.info(_c(CYAN, f"[+] Report saved → run_report.json  (archive → {ts_path})"))


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
def build_context(args: argparse.Namespace, scenario: list[str]) -> dict:
    """
    Seed the shared context dictionary.
    Modules read from and write to context["results"][module_name].
    context["reporter"] holds the RunReporter instance for this run.
    context["compromised"] is computed by the engine after the full run.
    """
    run_id   = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    reporter = RunReporter(
        run_id   = run_id,
        target   = args.target,
        dry_run  = args.dry_run,
        scenario = scenario,
    )
    return {
        "run_id":      run_id,
        "target":      args.target,
        "dry_run":     args.dry_run,
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "compromised": False,
        "results":     {},
        "reporter":    reporter,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Adversary Simulation Framework — Educational Red Team Tool"
    )
    parser.add_argument(
        "--target", default="192.168.1.0/24",
        help="Simulated target (IP, range, or hostname). Default: 192.168.1.0/24"
    )
    parser.add_argument(
        "--scenario", default=None,
        help=(
            "Path to a scenario file (.json for rich scenarios with seed/config, "
            ".yaml for legacy format). Uses built-in default if omitted."
        ),
    )
    parser.add_argument(
        "--seed", type=int, default=None,
        help="Random seed for deterministic replay. Overrides seed in scenario JSON."
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Describe actions without simulating side effects."
    )
    parser.add_argument(
        "--confirm", action="store_true",
        help="Skip interactive authorization prompt (for lab/CI use)."
    )
    return parser.parse_args()


def main():
    print_banner()
    args   = parse_args()
    logger = SimLogger()

    if not confirm_authorized_use(args.confirm):
        sys.exit(0)

    # ── Resolve effective random seed ────────────────────────────────────
    # CLI --seed always wins; scenario JSON seed is applied inside ScenarioRunner.
    if args.seed is not None:
        random.seed(args.seed)
        logger.info(_c(YELLOW, f"[!] Global seed set to {args.seed} (CLI --seed).\n"))

    # ── JSON scenario: delegate to ScenarioRunner ────────────────────────
    if args.scenario and Path(args.scenario).suffix.lower() == ".json":
        try:
            from scenario_runner import ScenarioRunner, ScenarioValidationError
        except ImportError as exc:
            print(_c(RED, f"[ERROR] Could not import scenario_runner: {exc}"))
            sys.exit(1)

        try:
            runner = ScenarioRunner(args.scenario)
        except (FileNotFoundError, ScenarioValidationError) as exc:
            print(_c(RED, f"[ERROR] {exc}"))
            sys.exit(1)

        # CLI --seed overrides the scenario-level seed
        if args.seed is not None:
            runner.data["seed"] = args.seed

        logger.info(f"{BOLD}  Scenario :{RESET} {runner.name}")
        if runner.description:
            logger.info(f"{BOLD}  Desc     :{RESET} {runner.description}")
        logger.info(f"{BOLD}  Modules  :{RESET} {', '.join(runner.module_names)}")
        seed_str = str(runner.seed) if runner.seed is not None else "none (non-deterministic)"
        logger.info(f"{BOLD}  Seed     :{RESET} {seed_str}")
        if runner.config:
            overrides = ", ".join(
                f"{mod}({', '.join(f'{k}={v}' for k,v in cfg.items())})"
                for mod, cfg in runner.config.items()
            )
            logger.info(f"{BOLD}  Overrides:{RESET} {overrides}")
        logger.info(f"{BOLD}  Dry-run  :{RESET} {args.dry_run}\n")

        runner.run(args, logger)
        return

    # ── YAML / default scenario: original pipeline ───────────────────────
    scenario = load_scenario(args.scenario)
    context  = build_context(args, scenario)

    logger.info(f"{BOLD}  Target   :{RESET} {args.target}")
    logger.info(f"{BOLD}  Scenario :{RESET} {', '.join(scenario)}")
    logger.info(f"{BOLD}  Dry-run  :{RESET} {args.dry_run}\n")

    engine = ExecutionEngine(scenario, context, logger)
    engine.run()


if __name__ == "__main__":
    main()
