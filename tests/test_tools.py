"""Unit tests for SecOps MCP read-only tools and fail-closed HITL isolation."""

import pytest

from secops_mcp.schemas import ApprovalToken
from secops_mcp.tools import (
    inspect_alert,
    isolate_host,
    list_open_alerts,
    lookup_ip_reputation,
)


def test_read_only_triage_tools_return_expected_intel() -> None:
    alerts = list_open_alerts()
    assert len(alerts) == 2

    critical = inspect_alert("ALT-1001")
    assert critical.severity == "CRITICAL"

    rep = lookup_ip_reputation(critical.source_ip)
    assert rep.known_malicious is True
    assert rep.risk_score >= 90


def test_inspect_unknown_alert_raises_key_error() -> None:
    with pytest.raises(KeyError, match="ALT-9999"):
        inspect_alert("ALT-9999")


def test_isolate_host_fails_closed_without_human_approval() -> None:
    result = isolate_host("enclave-worker-04", approval=None)
    assert result.executed is False
    assert "fail-closed" in result.detail


def test_isolate_host_executes_with_valid_approval_token() -> None:
    token = ApprovalToken(
        approved_by="analyst.sahle",
        ticket_id="INC-4021",
        reason="Confirmed C2 exfiltration from enclave-worker-04",
    )
    result = isolate_host("enclave-worker-04", approval=token)
    assert result.executed is True
    assert result.approved_by == "analyst.sahle"
    assert "INC-4021" in result.detail
