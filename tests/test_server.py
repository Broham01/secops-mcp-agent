"""API tests for the FastAPI MCP Tool Server and HITL approval enforcement."""

from fastapi.testclient import TestClient

from secops_mcp.server import create_app


def test_mcp_tool_manifest_distinguishes_read_only_vs_mutating() -> None:
    client = TestClient(create_app())
    resp = client.get("/mcp/tools")
    assert resp.status_code == 200
    tools = {t["name"]: t["mutating"] for t in resp.json()["tools"]}
    assert tools["list_open_alerts"] is False
    assert tools["lookup_ip_reputation"] is False
    assert tools["isolate_host"] is True


def test_triage_critical_vs_medium_alerts() -> None:
    client = TestClient(create_app())

    crit = client.post("/triage/ALT-1001")
    assert crit.status_code == 200
    assert crit.json()["recommended_action"] == "isolate_host"
    assert crit.json()["requires_human_approval"] is True

    med = client.post("/triage/ALT-1002")
    assert med.status_code == 200
    assert med.json()["recommended_action"] == "monitor"
    assert med.json()["requires_human_approval"] is False


def test_isolate_host_endpoint_blocks_without_approval_and_allows_with_token() -> None:
    client = TestClient(create_app())

    blocked = client.post("/mcp/tools/isolate_host", json={"host": "enclave-worker-04"})
    assert blocked.status_code == 403
    assert "fail-closed" in blocked.json()["detail"]

    approved = client.post(
        "/mcp/tools/isolate_host",
        json={
            "host": "enclave-worker-04",
            "approval": {
                "approved_by": "analyst.sahle",
                "ticket_id": "INC-4021",
                "reason": "Confirmed C2 exfiltration",
            },
        },
    )
    assert approved.status_code == 200
    body = approved.json()
    assert body["executed"] is True
    assert body["approved_by"] == "analyst.sahle"
