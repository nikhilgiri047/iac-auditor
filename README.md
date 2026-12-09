# IaC Intelligence Auditor

Static analysis, risk scoring and compliance mapping for **Terraform**, **Kubernetes** and **Dockerfile** configurations — with a dependency graph, an authenticated REST API, a zero-dependency dashboard and SARIF output for GitHub code scanning.

No cloud credentials, no network calls and no AI APIs: the auditor reads files you give it and reasons about them with 51 deterministic, tested rules.

```
Score 1.0/100  grade F   resources 21   files 5
Rules evaluated 51   duration 1 ms

critical: 10  high: 15  medium: 23  low: 17  info: 1
```

The sample corpus is deliberately hostile (privileged containers, `hostNetwork`, literal
secrets in env vars, a public bucket), so it pins near zero — that is the model working,
not a bug. Well-configured repositories land in the 70–100 range.

---

## Why this exists

Configuration drift is the most common cause of cloud incidents: a bucket opened for a demo, a security group rule added during debugging, a `:latest` tag that silently changes what production runs. Reviewers cannot catch these by eye across hundreds of files, and most scanners stop at "here is a problem" — they do not explain blast radius, map to audit controls, or produce an auditable record.

This project does four things in one pass:

1. **Parses real IaC** with no external parser dependency (own HCL2 subset parser, safe YAML loader, Dockerfile parser).
2. **Applies 51 rules** across security, compliance, reliability and cost, with evidence and remediation for every finding.
3. **Builds a resource graph** so you can see what depends on what, which resources nothing references, and which internet-facing resources reach the data layer.
4. **Maps findings to audit controls** (CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, NIST 800-53) and emits SARIF, Markdown and JSON for pipelines and auditors.

## Feature summary

| Area | What you get |
| --- | --- |
| Parsers | Dependency-free HCL2 subset (blocks, nested blocks, lists, objects, heredocs, interpolation, line numbers); Kubernetes multi-doc YAML; Dockerfile instruction stream |
| Rules | 51 rules: 26 Terraform, 18 Kubernetes, 7 Dockerfile — each with severity, category, evidence and remediation |
| Scoring | Saturating exponential risk model, per-category sub-scores, letter grade, per-rule repetition damping |
| Graph | Reference edges, unresolved references, dependency cycles (Tarjan SCC), orphans, blast radius, internet-exposure reachability |
| Compliance | Per-framework failing-control report with rule attribution |
| API | Versioned REST API, API-key auth with viewer/admin roles, rate limiting, audit log, request validation |
| Reports | SARIF 2.1.0, Markdown, JSON — via API download or CLI |
| Dashboard | Offline single-page app (no CDN, strict CSP): score gauge, findings filters, SVG graph, compliance, rule catalogue, history |
| Ops | Dockerfile (multi-stage, non-root, healthcheck), compose file with read-only root, tests, Makefile |

## Quickstart

### Local (Python 3.10+)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env            # optional; dev runs with auth disabled
PYTHONPATH=src uvicorn iac_auditor.main:app --reload --port 8000
```

Open <http://127.0.0.1:8000>. On first start the bundled demo corpus is scanned automatically so the dashboard is never empty (`IAC_SEED_DEMO=false` disables this).

### Docker

```bash
cp .env.example .env
printf 'IAC_ADMIN_KEY=%s\n' "$(python -c 'import secrets;print(secrets.token_urlsafe(32))')" > .env
docker compose up --build
```

The container runs as UID 10001 with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. SQLite data lives in the `auditor-data` volume.

## CLI

The CLI is the same engine without the HTTP layer — useful in pre-commit hooks and CI.

```bash
# human readable
PYTHONPATH=src python -m iac_auditor.cli scan ./infra

# CI gate: fail the build on any high or critical finding
PYTHONPATH=src python -m iac_auditor.cli scan ./infra --fail-on high

# machine readable
PYTHONPATH=src python -m iac_auditor.cli scan ./infra --format sarif -o iac.sarif
PYTHONPATH=src python -m iac_auditor.cli scan ./infra --format markdown -o posture.md

# list the catalogue
PYTHONPATH=src python -m iac_auditor.cli rules
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (or score below `--min-score`), `2` usage/IO error.

### GitHub Actions

```yaml
- name: IaC audit
  run: |
    pip install -r requirements.txt
    PYTHONPATH=src python -m iac_auditor.cli scan infra --format sarif -o iac.sarif --fail-on critical
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: iac.sarif
```

## API

Full reference: [`docs/API.md`](docs/API.md).

```bash
curl -s localhost:8000/api/v1/meta
curl -s -X POST localhost:8000/api/v1/scans \
  -H "X-API-Key: $IAC_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"project":"payments","files":[{"path":"main.tf","content":"resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}"}]}'
```

Endpoints: `POST /scans`, `POST /scans/sample`, `GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/findings`, `/graph`, `/compliance`, `/report.sarif`, `/report.md`, `/report.json`, `DELETE /scans/{id}`, `GET /stats`, `GET /audit`, `GET /rules`, `GET /meta`, `GET /health`.

## Rules

Rule catalogue and control mapping: [`docs/RULES.md`](docs/RULES.md).

| Prefix | Scope | Count |
| --- | --- | --- |
| `TF-` | Terraform / cloud resources | 26 |
| `K8S-` | Kubernetes workloads and cluster hygiene | 18 |
| `DOCKER-` | Container image build | 7 |

Example: `TF-005` flags a security group open to `0.0.0.0/0`, escalating to *critical* when the exposed span covers 22, 3389, 3306, 5432, 6379, 27017, 9200 or 2375, and reports the exact port span as evidence.

## Scoring

```
penalty = Σ severity_weight(rule) × 0.4^(repetition / 3)
score   = round(100 × e^(-penalty / 110), 1)
```

Weights: critical 26, high 11, medium 4, low 1.4, info 0.4. Repeats of the same rule are damped so one systemic issue cannot mask everything else. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 55, E ≥ 40, F < 40. Category sub-scores use the same function over that category's findings only.

## Security model

- **Authentication**: `X-API-Key`. Admin key can scan and delete; viewer key (or anonymous GET when `IAC_ALLOW_ANONYMOUS_READS=true`) can read.
- **Authorization**: mutating routes require the admin role; constant-time key comparison.
- **Validation**: Pydantic bounds on project/source/commit length, ≤ 500 files, ≤ 1 MB per file, relative paths only (`..` and absolute paths rejected), request size capped before parsing.
- **Abuse control**: per-IP sliding-window rate limit, security headers and a strict CSP on every response.
- **Auditability**: every create/delete writes an `audit_log` row with actor, role, target, IP and timestamp.
- **Secret hygiene**: rules that detect credentials report the attribute name and length only — values never enter findings, reports or logs (covered by tests).

## Testing

```bash
PYTHONPATH=src python -m pytest tests -q
PYTHONPATH=src python -m pytest tests --cov=iac_auditor --cov-report=term-missing
```

The suite covers the HCL tokenizer/parser (including error lines), loader normalization, positive **and negative** cases for every rule family, scoring monotonicity and damping, graph analysis, fault tolerance (a raising rule must not abort a scan), the full API surface (auth, validation, 404s, SARIF/Markdown/JSON downloads), and CLI exit codes.

## Project layout

```
src/iac_auditor/
  parsing/       hcl.py (parser), kubernetes.py, dockerfile.py, loader.py (normalization)
  rules/         base.py (framework + registry), terraform.py, kubernetes.py, dockerfile.py
  engine.py      rule execution, scoring, summary
  graph.py       dependency graph, cycles, blast radius, exposure paths
  compliance.py  control mapping and per-framework reports
  reports.py     SARIF / Markdown / JSON serializers
  api/routes.py  REST API
  main.py        app factory, middleware, demo seeding
  cli.py         command line interface
  static/        offline dashboard (index.html, styles.css, app.js)
  samples/corpus deliberately insecure demo infrastructure
tests/           69 test cases across 7 modules
docs/            API.md, RULES.md
```

## Design decisions

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the reasoning behind the hand-written HCL parser, the normalized resource model, the scoring curve, the rule registry and the deliberate single-instance choices (SQLite, in-process rate limiting) with the seams for scaling out.

## Limitations

- Rules are static heuristics: they reason about declared configuration, not applied state, and cannot know runtime values behind variables.
- HCL support is a subset — no `for` expressions, provider functions or type evaluation.
- Kubernetes findings are reported at document level (line 1) because YAML line numbers are not tracked.
- SQLite and the in-process rate limiter target a single instance; multi-instance deployments need a shared database and cache.

## License

MIT — see [LICENSE](LICENSE).
