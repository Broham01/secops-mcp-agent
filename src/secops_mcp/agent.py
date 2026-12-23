"""SecOps Incident Triage Agent built on top of read-only MCP tools.

Automates alert inspection and threat-intel enrichment, then recommends either
`monitor` or `isolate_host` — ALWAYS requiring human approval for containment.
"""

from typing import Literal

from pydantic import BaseModel

from secops_mcp.schemas import IPReputation, SecurityAlert
from secops_mcp.tools import inspect_alert, lookup_ip_reputation


class TriageReport(BaseModel):
    alert: SecurityAlert
    ip_reputation: IPReputation
    recommended_action: Literal["monitor", "isolate_host"]
    requires_human_approval: bool
    rationale: str


def triage_alert(alert_id: str) -> TriageReport:
    """Run deterministic read-only MCP triage and produce an action recommendation."""
    alert = inspect_alert(alert_id)
    rep = lookup_ip_reputation(alert.source_ip)

    high_risk = alert.severity in {"HIGH", "CRITICAL"} or rep.known_malicious
    if high_risk:
        return TriageReport(
            alert=alert,
            ip_reputation=rep,
            recommended_action="isolate_host",
            requires_human_approval=True,
            rationale=(
                f"Alert {alert.alert_id} on {alert.host} is {alert.severity} with source IP "
                f"{rep.ip} (risk_score={rep.risk_score}, category={rep.category}). "
                "Recommend host isolation pending human analyst ApprovalToken."
            ),
        )

    return TriageReport(
        alert=alert,
        ip_reputation=rep,
        recommended_action="monitor",
        requires_human_approval=False,
        rationale=(
            f"Alert {alert.alert_id} on {alert.host} is {alert.severity} with benign source IP "
            f"{rep.ip} (risk_score={rep.risk_score}). Continue monitoring."
        ),
    )
