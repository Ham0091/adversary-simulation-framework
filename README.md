# Attack Simulation Platform

A Python framework for modeling multi-stage attack chains with realistic timing, probabilistic outcomes, and comprehensive detection simulation.

## Overview

This tool simulates attack behavior across a full kill chain: reconnaissance, initial access, execution, persistence, and data exfiltration. Each stage models specific techniques from the MITRE ATT&CK framework with configurable success rates and timing. Every run generates a structured JSON report with execution timelines, detection alerts, and an attack graph.

**Pipeline**: Load scenario → Execute attack stages sequentially → Track shared context (credentials, C2 agents, pivot points) → Generate blue team detection events → Output JSON report + attack graph

## Features

- **Staged attack simulation**: Recon → Initial Access → Execution → Persistence → Exfiltration
- **Modular design**: Each attack stage is an independent Python module; easy to add new techniques
- **Probabilistic outcomes**: Success/failure and timing are randomized within realistic bounds
- **Shared execution context**: Modules share state (discovered hosts, credentials, C2 channels) across the attack chain
- **Detection simulation**: Blue team alerts with confidence scores based on attack behavior
- **Attack graphs**: Node-and-edge visualization of attack flow (generated per run)
- **Scenario system**: JSON-based reproducible runs with seed control
- **Flask dashboard**: Browse runs, view timelines, compare attack paths
- **Structured reporting**: All results serialized as timestamped JSON files

## Architecture

### Module Structure

Each attack stage lives in `modules/` and implements a standard interface:

- `recon.py` - Passive and active reconnaissance (OSINT, port scans, DNS enumeration)
- `initial_access.py` - Phishing, supply chain, credential harvesting
- `execution.py` - Script execution, shellcode injection, process spawning
- `persistence.py` - Scheduled tasks, registry modification, service installation
- `exfiltration.py` - Data staging, compression, command & control exfil
- `detection.py` - Blue team detection engine (generates alerts)
- `reporting.py` - JSON serialization and report generation

### Execution Flow

```
Scenario (JSON) 
    ↓
main.py loads scenario + seed
    ↓
ExecutionContext created (stores shared state)
    ↓
For each attack stage:
  - Load module
  - Execute with context
  - Update context with results (hosts, creds, etc.)
  - Collect timing + success/failure
    ↓
Detection.simulate() processes all events
    ↓
Report generation (JSON + attack graph)
    ↓
Flask dashboard visualizes results
```

### Core Data Flow

- **ExecutionContext**: Dictionary-like object passed between modules. Stores discovered hosts, credentials, C2 channels, privilege level, and other attack state.
- **AttackResult**: Named tuple containing success flag, timing, execution details, and IOCs (indicators of compromise).
- **Report**: JSON document with metadata, stage results, detection alerts, and attack graph edges.

## Example Output

A run produces a JSON report like:

```json
{
  "run_id": "20260331T034709Z",
  "scenario": "basic_attack.json",
  "seed": 42,
  "timestamp": "2026-03-31T03:47:09Z",
  "stages": {
    "recon": {
      "success": true,
      "duration_seconds": 12.3,
      "discovered_hosts": ["10.0.1.5", "10.0.1.10"],
      "services": {"10.0.1.5": ["ssh", "http"]}
    },
    "initial_access": {
      "success": true,
      "duration_seconds": 45.1,
      "vector": "spear_phishing",
      "target_user": "alice@corp.local"
    }
  },
  "detection": {
    "alerts": [
      {"stage": "recon", "technique": "network_scanning", "confidence": 0.87},
      {"stage": "initial_access", "technique": "suspicious_email", "confidence": 0.65}
    ],
    "overall_score": 0.74
  },
  "attack_graph": {
    "nodes": [...],
    "edges": [...]
  }
}
```

## Getting Started

### Install

```bash
git clone https://github.com/Ham0091/adversary-simulation-framework.git
cd adversary-simulation-framework
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Run a Dry-Run (No Execution)

```bash
python main.py --dry-run
```

Shows what would execute without actually running the attack modules.

### Run a Full Simulation

```bash
python main.py --scenario scenarios/basic_attack.json --seed 42
```

Executes the attack chain. Results saved to `report_<timestamp>.json`.

### Start the Dashboard

```bash
python app.py
```

Opens Flask dashboard at `http://127.0.0.1:5050`. Browse all previous runs, view timelines, compare attack paths.

## Project Structure

```
adversary-simulation-framework/
├── main.py                      # Core engine (loads scenarios, orchestrates stages)
├── app.py                       # Flask dashboard
├── requirements.txt             # Dependencies
├── core/
│   ├── __init__.py
│   └── types.py                 # ExecutionContext, AttackResult definitions
├── modules/
│   ├── __init__.py
│   ├── recon.py                 # Reconnaissance stage
│   ├── initial_access.py        # Initial compromise
│   ├── execution.py             # Code execution
│   ├── persistence.py           # Maintain access
│   ├── exfiltration.py          # Data theft
│   ├── detection.py             # Blue team simulation
│   └── reporting.py             # JSON output
├── scenarios/
│   ├── basic_attack.json        # Example scenario
│   └── default.yaml             # Default config
├── templates/
│   ├── base.html
│   ├── index.html               # Dashboard homepage
│   ├── run_detail.html          # Single run view
│   └── compare.html             # Multi-run comparison
├── static/
│   ├── app.js                   # Frontend logic
│   └── styles.css               # Dashboard styling
└── report_*.json                # Generated reports
```

## Notes

**Educational and authorized testing only.** This framework is designed for:
- Red team training in controlled labs
- Incident response simulation
- Security research and MITRE ATT&CK study
- Building detection logic

Do not use against systems without explicit written authorization. Unauthorized simulated attacks are illegal.

## Future Improvements

- Lateral movement module (network pivoting, credential delegation)
- C2 protocol simulation (HTTP, DNS tunneling)
- Evasion techniques (sleep obfuscation, anti-analysis)
- Real MITRE ATT&CK sub-technique mapping
- Multi-target coordination (distributed attack simulation)
- ML-based detection tuning
