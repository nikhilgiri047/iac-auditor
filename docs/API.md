# HTTP API reference

Base path: `/api/v1` · Content type: `application/json` · Interactive docs: `/docs` (OpenAPI).

## Authentication and roles

| Header | Role | Capabilities |
| --- | --- | --- |
| `X-API-Key: <IAC_ADMIN_KEY>` | admin | read, create scans, delete scans, read audit log |
| `X-API-Key: <IAC_VIEWER_KEY>` | viewer | read only |
| none | anonymous viewer | read only, and only while `IAC_ALLOW_ANONYMOUS_READS=true` |

If neither key is configured the service runs in **open development mode**: every request is treated as admin and a warning is logged at startup. Never expose that mode.

Failures: `401` missing/invalid key, `403` insufficient role, `429` rate limit exceeded (see `Retry-After`), `413` body over `IAC_MAX_REQUEST_BYTES`.

## Meta

### `GET /health`
```json
{ "status": "ok", "version": "1.0.0", "rules": 51 }
```

### `GET /meta`
```json
{
  "name": "IaC Intelligence Auditor", "version": "1.0.0",
  "auth_mode": "api-key", "anonymous_reads": true,
  "max_files": 500, "max_file_bytes": 1000000,
  "supported_formats": ["terraform", "kubernetes", "dockerfile"],
  "rule_count": 51
}
```

### `GET /rules`
Optional filters: `format` (`terraform|kubernetes|dockerfile`), `severity`, `category`.
```json
[{
  "id": "TF-005", "title": "Security group open to the internet",
  "severity": "critical", "category": "security",
  "description": "...", "remediation": "...",
  "formats": ["terraform"],
  "controls": ["CIS-AWS-1.5:5.2", "SOC2:CC6.6"],
  "tags": ["network", "exposure"]
}]
```

## Creating a scan

### `POST /scans` — admin
```json
{
  "project": "payments-platform",
  "source": "github:acme/payments@main",
  "commit": "9f1c2ab",
  "files": [
    { "path": "infra/main.tf", "content": "resource \"aws_s3_bucket\" \"b\" { ... }" },
    { "path": "k8s/deploy.yaml", "content": "apiVersion: apps/v1\n..." }
  ]
}
```

Constraints: `project` ≤ 200 chars, `source` ≤ 400, `commit` ≤ 80, 1–500 files, ≤ 1 MB per file, relative paths only (absolute paths and `..` are rejected with `422`).

Response `201`:

```json
{
  "id": "sc_9a86bb1f7d3e4c05", "project": "payments-platform",
  "source": "github:acme/payments@main", "commit_sha": "9f1c2ab",
  "score": 61.4, "grade": "D", "risk_level": "critical",
  "findings_count": 64, "resources_count": 21, "files_count": 2,
  "rules_evaluated": 51, "duration_ms": 6,
  "created_at": "2026-12-08T10:15:02.431000",
  "summary": {
    "total": 64,
    "by_severity": { "critical": 9, "high": 15, "medium": 23, "low": 17, "info": 0 },
    "by_category": { "security": { "...": 0 } },
    "top_rules": [{ "rule_id": "K8S-006", "count": 3 }],
    "by_resource_kind": { "aws_s3_bucket": 5 },
    "files_with_findings": 2
  },
  "category_risk": { "security": 41.2, "compliance": 55.0, "reliability": 62.1, "cost": 78.9 },
  "graph": { "nodes": [...], "edges": [...], "cycles": [], "orphans": [...],
             "exposure_paths": [...], "stats": { "nodes": 21, "edges": 17, "max_fan_out": 3 } },
  "compliance": { "SOC2": { "failing_controls": 7, "controls": [...] } },
  "diagnostics": [], "files": ["infra/main.tf", "k8s/deploy.yaml"]
}
```

### `POST /scans/sample` — admin
Scans the bundled demo corpus (`src/iac_auditor/samples/corpus`). Useful for demos and smoke tests.

## Reading results

| Endpoint | Returns |
| --- | --- |
| `GET /scans?project=&limit=25&offset=0` | scan summaries, newest first |
| `GET /scans/{id}` | full scan detail (shape above) |
| `GET /scans/{id}/findings?severity=&category=&search=&limit=100&offset=0` | paged findings |
| `GET /scans/{id}/graph` | nodes, edges, cycles, orphans, exposure paths |
| `GET /scans/{id}/compliance` | per-framework failing controls |
| `GET /scans/{id}/report.sarif` | SARIF 2.1.0 download (GitHub code scanning) |
| `GET /scans/{id}/report.md` | Markdown posture report |
| `GET /scans/{id}/report.json` | scan + findings bundle |
| `GET /stats` | aggregate counters and top rules |
| `GET /audit?limit=50` | audit trail (admin only) |
| `DELETE /scans/{id}` | `204`, cascade-deletes findings (admin only) |

### Finding shape

```json
{
  "id": 42, "rule_id": "TF-005", "title": "Security group open to the internet",
  "severity": "critical", "category": "security",
  "resource_id": "aws_security_group.api", "resource_kind": "aws_security_group",
  "source": "infra/main.tf", "line": 63,
  "message": "management port reachable from the internet: 22",
  "remediation": "Restrict ingress to known CIDR ranges or a bastion/VPN...",
  "evidence": { "cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22, "exposed_ports": [22] },
  "controls": ["CIS-AWS-1.5:5.2", "SOC2:CC6.6"]
}
```

## Example session

```bash
export BASE=http://127.0.0.1:8000/api/v1
export KEY=$(python -c 'import secrets;print(secrets.token_urlsafe(32))')

# 1. scan the demo corpus
SCAN=$(curl -s -X POST $BASE/scans/sample -H "X-API-Key: $KEY" | python -c 'import sys,json;print(json.load(sys.stdin)["id"])')

# 2. only the critical findings
curl -s "$BASE/scans/$SCAN/findings?severity=critical" -H "X-API-Key: $KEY"

# 3. SARIF for CI
curl -s "$BASE/scans/$SCAN/report.sarif" -H "X-API-Key: $KEY" -o iac.sarif
```

## Errors

```json
{ "detail": "missing or invalid X-API-Key" }
```

Validation errors follow FastAPI's standard `422` body with a `detail` array of `loc`/`msg`/`type` objects. Unknown scan ids return `404 {"detail": "scan not found"}`.

## Operational headers

Every response includes `X-Response-Time-ms`; API responses also include `X-RateLimit-Remaining`. Security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) are set globally.
