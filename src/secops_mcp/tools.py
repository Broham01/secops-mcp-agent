"""SecOps MCP tool implementations with fail-closed HITL enforcement.

Read-only triage tools (`list_open_alerts`, `inspect_alert`, `lookup_ip_reputation`)
can be called freely by an AI agent. High-risk mutating tools (`isolate_host`)
require an explicit `ApprovalToken` from a human SOC analyst.
"""

from secops_mcp.schemas import ActionResult, ApprovalToken, IPReputation, SecurityAlert

SAMPLE_ALERTS: dict[str, SecurityAlert] = {
    "ALT-1001": SecurityAlert(
        alert_id="ALT-1001",
        host="enclave-worker-04",
        source_ip="198.51.100.42",
        severity="CRITICAL",
        summary="Repeated SSH brute-force followed by anomalous outbound DNS tunneling.",
    ),
    "ALT-1002": SecurityAlert(
        alert_id="ALT-1002",
        host="vdi-broker-02",
        source_ip="203.0.113.19",
        severity="MEDIUM",
        summary="Expired TLS client certificate rejected at ingress gateway.",
    ),
}

THREAT_INTEL: dict[str, IPReputation] = {
    "198.51.100.42": IPReputation(
        ip="198.51.100.42",
        risk_score=94,
        category="C2_EXFILTRATION",
        known_malicious=True,
    ),
    "203.0.113.19": IPReputation(
        ip="203.0.113.19",
        risk_score=12,
        category="INTERNAL_SCANNER",
        known_malicious=False,
    ),
}


def list_open_alerts() -> list[SecurityAlert]:
    """Read-only MCP tool: return all currently open SOC alerts."""
    return [a for a in SAMPLE_ALERTS.values() if a.status == "OPEN"]


def inspect_alert(alert_id: str) -> SecurityAlert:
    """Read-only MCP tool: fetch full details for a single alert."""
    alert = SAMPLE_ALERTS.get(alert_id)
    if alert is None:
        raise KeyError(f"Unknown alert_id: {alert_id!r}")
    return alert


def lookup_ip_reputation(ip: str) -> IPReputation:
    """Read-only MCP tool: enrich an IP address against local threat intel."""
    return THREAT_INTEL.get(
        ip,
        IPReputation(ip=ip, risk_score=0, category="UNKNOWN", known_malicious=False),
    )


def isolate_host(host: str, approval: ApprovalToken | None = None) -> ActionResult:
    """High-risk mutating MCP tool: isolate a host ONLY with human approval."""
    if approval is None:
        return ActionResult(
            action="isolate_host",
            target=host,
            executed=False,
            detail="BLOCKED (fail-closed): Human-in-the-Loop ApprovalToken is required.",
        )
    return ActionResult(
        action="isolate_host",
        target=host,
        executed=True,
        approved_by=approval.approved_by,
        detail=(
            f"Host {host!r} isolated under ticket {approval.ticket_id} "
            f"(reason: {approval.reason})."
        ),
    )
