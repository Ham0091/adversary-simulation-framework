"""
modules/attack_graph.py — Attack Graph Generation
==================================================
Builds a directed execution graph from a completed simulation run.

Nodes  — one per module in the executed scenario.
Edges  — directed transitions between consecutive modules that actually ran
         (status is "success" or "fail"; skipped modules are still nodes
         but have no outgoing edges into the next skipped module).

Output shapes match core.types.GraphNode / GraphEdge schemas.

Usage (called automatically by main.py after pipeline completes):
    from modules import attack_graph
    result = attack_graph.run(context)
    # result["graph"] == {"nodes": [...], "edges": [...]}
"""

from datetime import datetime, timezone

from core.types import GraphNode, GraphEdge

METADATA = {
    "name":        "attack_graph",
    "description": "Builds a directed attack execution graph from simulation run results.",
    "critical":    False,
}


def run(context: dict) -> dict:
    """
    Build a directed graph of module execution.

    Parameters
    ----------
    context : shared simulation context dict.
        Uses:
          context["results"]  — module outputs keyed by module name
          context["reporter"] — to read scenario order + per-module timestamps

    Returns
    -------
    dict with keys: status, message, graph{nodes, edges}, node_count, edge_count.
    """
    results  = context.get("results", {})
    reporter = context.get("reporter")

    # Derive ordered scenario from reporter if available, else use results keys
    scenario: list[str] = (
        reporter.scenario
        if reporter is not None
        else list(results.keys())
    )

    # ── Build nodes ──────────────────────────────────────────────────────
    nodes: list[GraphNode] = []
    for mod_name in scenario:
        res       = results.get(mod_name, {})
        status    = res.get("status", "unknown")
        timestamp = _event_timestamp(reporter, mod_name)

        node = GraphNode(
            module    = mod_name,
            status    = status,
            timestamp = timestamp,
            metadata  = {
                "duration_ms":     res.get("_duration_ms", 0.0),
                "mitre_tactic":    res.get("mitre_tactic",    ""),
                "mitre_technique": res.get("mitre_technique", ""),
                "message":         res.get("message", ""),
            },
        )
        nodes.append(node)

    # ── Build edges ──────────────────────────────────────────────────────
    # An edge is drawn from node A → node B when:
    #   - A and B are consecutive in the scenario, AND
    #   - neither A nor B was "skipped" (i.e., both were attempted)
    edges: list[GraphEdge] = []
    for i in range(len(nodes) - 1):
        src = nodes[i]
        dst = nodes[i + 1]

        # Skip edge if BOTH are skipped (nothing meaningful to connect)
        if src.status == "skipped" and dst.status == "skipped":
            continue

        edge = GraphEdge(
            source     = src.module,
            target     = dst.module,
            edge_type  = "execution_flow",
            successful = (src.status == "success" and dst.status == "success"),
        )
        edges.append(edge)

    # ── Serialise ────────────────────────────────────────────────────────
    graph = {
        "nodes": [n.as_dict() for n in nodes],
        "edges": [e.as_dict() for e in edges],
    }

    return {
        "status":     "success",
        "message":    (
            f"[+] Attack graph built: {len(nodes)} nodes, {len(edges)} edges.  "
            f"Successful path length: {sum(1 for n in nodes if n.status == 'success')}."
        ),
        "graph":      graph,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _event_timestamp(reporter, module_name: str) -> str:
    """
    Look up the timestamp of the completion event for *module_name* from the
    reporter's event log.  Falls back to the current time if not found.
    """
    if reporter is not None:
        for event in reversed(reporter.events):
            if event.get("module") == module_name:
                return event.get("timestamp", "")
    return datetime.now(timezone.utc).isoformat()
