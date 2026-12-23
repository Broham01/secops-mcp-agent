# SecOps MCP Agent (`secops-mcp-agent`)

Model Context Protocol (MCP) tool server and **Human-in-the-Loop (HITL)** incident triage agent for cleared Security Operations Centers (SOCs) — deployed with **hardened non-root Docker**, **Zero-Trust Kubernetes manifests**, and **AWS GovCloud Terraform IaC**.

## Architecture

```mermaid
flowchart LR
    SIEM["SIEM / EDR Webhook<br/>(Splunk / Sentinel)"] -->|POST /triage/ALT-1001| NP["K8s NetworkPolicy<br/>(Zero-Trust Ingress)"]
    NP --> API["FastAPI MCP Server<br/>(Non-Root UID 10001)"]
    API -->|Read-Only Tools<br/>auto-allowed| RO["inspect_alert +<br/>lookup_ip_reputation"]
    RO --> REC["TriageReport:<br/>Recommend isolate_host"]
    REC --> HITL{"Human SOC Analyst<br/>ApprovalToken (INC-####)"}
    HITL -->|Missing Token| DENY["403 Forbidden<br/>(Fail-Closed)"]
    HITL -->|Valid Token| ISO["POST /mcp/tools/isolate_host<br/>200 OK — Host Isolated"]
```

## Key Security & Cloud Engineering Highlights

- **Read-Only vs. Mutating MCP Split (`src/secops_mcp/tools.py`, `server.py`):** Exposes a `/mcp/tools` manifest clearly separating safe read-only triage tools (`mutating: false`) from destructive containment (`isolate_host`, `mutating: true`).
- **Fail-Closed Human-in-the-Loop Gate:** `POST /mcp/tools/isolate_host` returns `403 Forbidden` unless a human analyst supplies a validated `ApprovalToken` (`approved_by`, `INC-####` ticket ID, `reason`).
- **Hardened Kubernetes Deployment (`k8s/`):** `restricted` Pod Security namespace, non-root `UID 10001`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `ClusterIP` internal service, and Zero-Trust `NetworkPolicy`.
- **GovCloud-Ready Terraform IaC (`infra/terraform/`):** Provisions a KMS-encrypted immutable ECR repo (`scan_on_push = true`), 365-day SIEM CloudWatch Log Group, and least-privilege EKS Pod Identity IAM role (`us-gov-west-1` default).
- **Automated CI (`.github/workflows/ci.yml`):** Runs `ruff`, `pytest`, and `docker build` on every PR.

## Quickstart

```bash
# Run linting & unit tests
uv sync
uv run ruff check .
uv run pytest -v

# Build hardened container image
docker build -t secops-mcp-agent:1.0.0 .
```
