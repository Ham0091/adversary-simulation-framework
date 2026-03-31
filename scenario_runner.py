"""
scenario_runner.py — JSON Scenario Runner
==========================================
Loads a JSON scenario file and drives the execution engine with:
  - deterministic replay via random.seed()
  - per-module config overrides (e.g. success_rate)
  - lightweight dependency checking (depends_on list per module)

Public API
----------
  runner = ScenarioRunner("scenarios/basic_attack.json")
  report = runner.run(args, logger)

Called by main.py when --scenario points to a .json file.
"""

import json
import random
import sys
from pathlib import Path


# ─────────────────────────────────────────────
# Schema: required and optional keys
# ─────────────────────────────────────────────
_REQUIRED_KEYS = {"name", "modules"}


class ScenarioValidationError(Exception):
    pass


class ScenarioRunner:
    """
    Loads a JSON scenario definition and orchestrates simulation execution.

    Scenario JSON schema
    --------------------
    {
      "name":        str,            # required — human-readable scenario name
      "description": str,            # optional
      "seed":        int | null,     # optional — set for deterministic replay
      "target":      str,            # optional — overrides --target CLI flag
      "modules":     [str, ...],     # required — ordered list of module names
      "config": {                    # optional — per-module attribute overrides
        "<module_name>": {
          "success_rate": float,     # overrides module-level SUCCESS_RATE
          ...                        # any other module-level attr (lowercase)
        }
      }
    }
    """

    def __init__(self, scenario_path: str | Path):
        self.path = Path(scenario_path)
        self.data = self._load_and_validate()

    # ──────────────────────────────────────────────────────────────────────
    # Properties
    # ──────────────────────────────────────────────────────────────────────

    @property
    def name(self) -> str:
        return self.data.get("name", "unnamed")

    @property
    def description(self) -> str:
        return self.data.get("description", "")

    @property
    def seed(self) -> int | None:
        return self.data.get("seed", None)

    @property
    def module_names(self) -> list[str]:
        return list(self.data["modules"])

    @property
    def config(self) -> dict:
        """Per-module config overrides dict."""
        return self.data.get("config", {})

    @property
    def scenario_target(self) -> str | None:
        """Target defined inside the scenario JSON (lower priority than --target CLI)."""
        return self.data.get("target", None)

    # ──────────────────────────────────────────────────────────────────────
    # Loading & validation
    # ──────────────────────────────────────────────────────────────────────

    def _load_and_validate(self) -> dict:
        if not self.path.exists():
            raise FileNotFoundError(f"Scenario file not found: {self.path}")

        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ScenarioValidationError(f"Invalid JSON in scenario file: {exc}") from exc

        missing = _REQUIRED_KEYS - data.keys()
        if missing:
            raise ScenarioValidationError(
                f"Scenario file missing required keys: {', '.join(sorted(missing))}"
            )

        if not isinstance(data["modules"], list) or not data["modules"]:
            raise ScenarioValidationError("'modules' must be a non-empty list of strings.")

        return data

    # ──────────────────────────────────────────────────────────────────────
    # Seed management
    # ──────────────────────────────────────────────────────────────────────

    def apply_seed(self) -> None:
        """
        Seed the global random state for deterministic replay.
        No-op if the scenario defines no seed.
        """
        if self.seed is not None:
            random.seed(self.seed)

    # ──────────────────────────────────────────────────────────────────────
    # Config override injection
    # ──────────────────────────────────────────────────────────────────────

    def apply_module_config(self, mod, module_name: str) -> dict:
        """
        Apply scenario config overrides to a *loaded* module object by
        setting its module-level attributes directly.

        Config keys are lowercase (e.g. ``"success_rate"``); the
        corresponding module attribute must be UPPERCASE (``SUCCESS_RATE``).

        Returns a dict of {attr: original_value} for all overridden attrs so
        callers can restore them if needed.
        """
        overrides   = self.config.get(module_name, {})
        saved_state = {}

        for key, value in overrides.items():
            attr = key.upper()  # "success_rate" → "SUCCESS_RATE"
            if hasattr(mod, attr):
                saved_state[attr] = getattr(mod, attr)
                setattr(mod, attr, value)

        return saved_state

    # ──────────────────────────────────────────────────────────────────────
    # Dependency resolution (lightweight v1)
    # ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def check_dependencies(mod, module_name: str, results: dict) -> tuple[bool, str]:
        """
        Check whether a module's declared dependencies are satisfied.

        A module declares dependencies via either:
          - METADATA["depends_on"] = ["recon", ...]
          - a top-level DEPENDS_ON = ["recon", ...] list

        Returns (ok: bool, reason: str).  ok=True means all deps are met.
        """
        depends_on: list[str] = (
            getattr(mod, "DEPENDS_ON", None)
            or getattr(mod, "METADATA", {}).get("depends_on", [])
        )

        for dep in depends_on:
            dep_status = results.get(dep, {}).get("status")
            if dep_status != "success":
                pretty = dep_status or "not run"
                return False, (
                    f"[-] Skipping {module_name} — dependency '{dep}' "
                    f"did not succeed (status: {pretty})."
                )

        return True, ""

    # ──────────────────────────────────────────────────────────────────────
    # Main run entry point
    # ──────────────────────────────────────────────────────────────────────

    def run(self, args, logger) -> dict:
        """
        Full simulation lifecycle driven by this scenario:

        1. Apply random seed (deterministic replay).
        2. Resolve effective target (scenario > CLI default).
        3. Build shared context.
        4. Run ExecutionEngine — with per-module config overrides and
           dependency checks injected transparently.
        5. Return the final report dict.

        Parameters
        ----------
        args   : argparse.Namespace from main.py's parse_args()
        logger : SimLogger instance

        Returns the final report dict produced by RunReporter.
        """
        # Late imports to avoid circular dependency with main.py
        from main import ExecutionEngine, build_context

        # 1. Seed for deterministic replay
        self.apply_seed()

        # 2. Effective target: CLI --target takes precedence over scenario JSON
        effective_target = args.target
        if args.target == "192.168.1.0/24" and self.scenario_target:
            # Only use scenario target when CLI target is still at its default
            effective_target = self.scenario_target

        # Temporarily override args.target so build_context picks it up
        original_target = args.target
        args.target = effective_target

        # 3. Build context — inject config + scenario metadata
        context = build_context(args, self.module_names)
        context["scenario_name"] = self.name
        context["config"]        = self.config   # modules can read: context["config"]["recon"]

        args.target = original_target  # restore in case caller reuses args

        # 4. Run via engine — we subclass inline via monkey-patching the module runner
        #    to intercept each module load and apply config overrides + dep checks.
        #    We do this by wrapping the engine's _run_module.
        engine = _ScenarioAwareEngine(
            scenario    = self.module_names,
            context     = context,
            logger      = logger,
            runner      = self,
        )
        engine.run()

        # 5. Return report
        return context["reporter"].build_final_report(context)


# ─────────────────────────────────────────────
# Engine subclass: adds config overrides + dependency checking
# ─────────────────────────────────────────────

class _ScenarioAwareEngine:
    """
    Thin wrapper around ExecutionEngine that injects:
      - per-module config overrides (attribute patching before run())
      - lightweight dependency checking (skip if dep didn't succeed)

    Delegates everything else to ExecutionEngine.
    """

    def __init__(self, scenario, context, logger, runner: ScenarioRunner):
        # Import here to avoid top-level circular import
        from main import ExecutionEngine, ModuleLoader, SimLogger, _c, YELLOW, RED, CYAN

        self._engine     = ExecutionEngine(scenario, context, logger)
        self._runner     = runner
        self._logger     = logger
        self._context    = context
        self._ModuleLoader = ModuleLoader
        self._c          = _c
        self._YELLOW     = YELLOW
        self._RED        = RED
        self._CYAN       = CYAN

        # Monkey-patch _run_module so config + deps are applied transparently
        self._engine._run_module = self._run_module_with_scenario

    def run(self):
        self._engine.run()

    def _run_module_with_scenario(self, name: str, dry_run: bool):
        """
        Replacement for ExecutionEngine._run_module that adds:
          1. Dependency satisfaction check before running.
          2. Config-override injection (SUCCESS_RATE etc.) before run().
        """
        from main import ExecutionEngine, ModuleLoader, _c, YELLOW, RED, GREEN, CYAN, BOLD, RESET
        import time

        mod, error = ModuleLoader.load(name)

        if mod is None:
            self._logger.skip(name, error)
            return

        self._context.setdefault("results", {})

        # ── 1. Dependency check ─────────────────────────────────────────
        ok, dep_reason = ScenarioRunner.check_dependencies(
            mod, name, self._context["results"]
        )
        if not ok:
            self._context["results"][name] = {
                "status":  "skipped",
                "message": dep_reason,
                "_duration_ms": 0.0,
            }
            self._logger.skip(name, dep_reason)
            self._context["reporter"].log_event(
                module   = name,
                status   = "skipped",
                message  = dep_reason,
                metadata = {"reason": "dependency_not_satisfied"},
            )
            return

        # ── 2. Apply config overrides ───────────────────────────────────
        self._runner.apply_module_config(mod, name)

        # ── 3. Run the module (identical to base engine) ────────────────
        start = time.perf_counter()
        try:
            result = mod.run(self._context)
        except Exception as exc:
            elapsed = (time.perf_counter() - start) * 1000
            self._logger.failure(name, f"Unhandled exception: {exc}", elapsed)
            return

        elapsed = (time.perf_counter() - start) * 1000

        if not isinstance(result, dict):
            self._logger.failure(name, "run() did not return a dict", elapsed)
            return

        result["_duration_ms"] = round(elapsed, 2)
        self._context["results"][name] = result

        status      = result.get("status",  "unknown")
        message     = result.get("message", "(no message)")
        is_critical = getattr(mod, "METADATA", {}).get("critical", False)

        if status == "success":
            self._logger.success(name, message, elapsed)
        elif status == "skipped":
            self._logger.skip(name, message)
        else:
            self._logger.failure(name, message, elapsed)
            if is_critical:
                self._logger.info(
                    _c(RED, f"  [!] Critical module '{name}' failed — downstream modules will skip.")
                )

        self._context["reporter"].log_event(
            module   = name,
            status   = status,
            message  = message,
            metadata = {
                "duration_ms":     round(elapsed, 2),
                "mitre_tactic":    result.get("mitre_tactic",    ""),
                "mitre_technique": result.get("mitre_technique", ""),
                "is_critical":     is_critical,
                "config_applied":  self._runner.config.get(name, {}),
                "seed":            self._runner.seed,
            },
        )
