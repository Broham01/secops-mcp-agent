"""FastAPI MCP Tool Server with Human-in-the-Loop (HITL) enforcement."""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from secops_mcp import __version__
from secops_mcp.agent import TriageReport, triage_alert
from secops_mcp.schemas import ActionResult, ApprovalToken, SecurityAlert
from secops_mcp.tools import isolate_host, list_open_alerts

MCP_TOOL_MANIFEST = [
    {
        "name": "list_open_alerts",
        "description": "List all currently open SOC security alerts.",
        "mutating": False,
    },
    {
        "name": "inspect_alert",
        "description": "Inspect full metadata for a specific alert_id.",
        "mutating": False,
    },
    {
        "name": "lookup_ip_reputation",
        "description": "Enrich a source IP address against local threat intelligence.",
        "mutating": False,
    },
    {
        "name": "isolate_host",
        "description": "Quarantine a compromised host (requires human ApprovalToken).",
        "mutating": True,
    },
]


class IsolateHostRequest(BaseModel):
    host: str = Field(min_length=2)
    approval: ApprovalToken | None = None


def create_app() -> FastAPI:
    app = FastAPI(
        title="SecOps MCP Agent",
        version=__version__,
        description="MCP tool server & HITL incident triage agent for cleared SOCs.",
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/mcp/tools")
    async def get_mcp_tools() -> dict[str, object]:
        return {"tools": MCP_TOOL_MANIFEST}

    @app.get("/alerts", response_model=list[SecurityAlert])
    async def get_alerts() -> list[SecurityAlert]:
        return list_open_alerts()

    @app.post("/triage/{alert_id}", response_model=TriageReport)
    async def run_triage(alert_id: str) -> TriageReport:
        try:
            return triage_alert(alert_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/mcp/tools/isolate_host", response_model=ActionResult)
    async def execute_isolate_host(req: IsolateHostRequest) -> ActionResult:
        result = isolate_host(req.host, approval=req.approval)
        if not result.executed:
            raise HTTPException(status_code=403, detail=result.detail)
        return result

    return app


app = create_app()
