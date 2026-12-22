"""Strict Pydantic v2 schemas for SecOps alerts, MCP tools, and HITL approvals."""

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class SecurityAlert(BaseModel):
    alert_id: str
    host: str
    source_ip: str
    severity: Severity
    summary: str
    status: Literal["OPEN", "CONTAINED"] = "OPEN"


class IPReputation(BaseModel):
    ip: str
    risk_score: int = Field(ge=0, le=100)
    category: str
    known_malicious: bool


class ApprovalToken(BaseModel):
    """Explicit human analyst approval required before any mutating SOC action."""

    approved_by: str = Field(min_length=3, description="Analyst ID / EDIPI approving action")
    ticket_id: str = Field(pattern=r"^INC-\d+$", description="Change/Incident ticket ID")
    reason: str = Field(min_length=5)


class ActionResult(BaseModel):
    action: str
    target: str
    executed: bool
    approved_by: str | None = None
    detail: str
