# Architecture

## Goals and constraints

The auditor must answer, for any repository of IaC files: *what is wrong, where, why it matters, how to fix it, and which audit control says so* — deterministically, offline, and fast enough to run in a pre-commit hook.

Hard constraints that shaped the design:

- No external SaaS, no LLM calls, no cloud credentials.
- No heavyweight parser dependencies (no `python-hcl2`), so the tool installs anywhere and behaves identically in CI and container.
- Every finding must be reproducible from the input files alone, and must never leak secret values.

## Data flow

```
files (path, content)
        │
        ▼
  parsing/loader.py ──────────────► ParsedProject
   ├─ hcl.py        (Terraform)      · resources[]  (normalized)
   ├─ kubernetes.py (multi-doc YAML) · files[]
   └─ dockerfile.py (instructions)   · diagnostics[]
        │
        ▼
  rules/base.py ScanContext  ◄── rules/{terraform,kubernetes,dockerfile}.py
        │                        (51 rules registered at import)
        ▼
  engine.run_scan
   ├─ per-rule execution with fault isolation
   ├─ dedupe + severity ordering
   ├─ scoring + category sub-scores + grade
   ├─ graph.ResourceGraph  (edges, SCC cycles, orphans, blast radius)
   └─ compliance.report    (framework → control → findings)
        │
        ├──► reports.to_sarif / to_markdown / to_json
        ├──► api/routes.py  → models.Scan + models.Finding (SQLite)
        └──► cli.py         → terminal / files / exit code
```

## The normalized resource model

Everything reduces to `Resource`:

```python
Resource(id="aws_s3_bucket.uploads", kind="aws_s3_bucket", source="main.tf",
         line=24, provider="terraform", fmt="terraform",
         attributes={...}, refs={"aws_s3_bucket.audit_archive"},
         meta={"namespace": "default"})
```

A single normalized shape is what lets one rule engine serve three formats, and what makes the graph possible across formats (a Terraform bucket and a Kubernetes Deployment are comparable nodes).

### Why a hand-written HCL parser

`python-hcl2` is a large dependency and returns untyped dicts without source spans; we need line numbers for every finding and we need to preserve non-literal expressions verbatim (`aws_s3_bucket.logs.arn`) to build the graph. The parser in `parsing/hcl.py` therefore:

- tokenizes with line tracking (comments, escapes, heredocs, `%{`/`${` interpolation),
- decodes literals, and represents anything else as `Expr(str)` so rules can treat it as text while the loader can still regex references,
- flattens nested blocks into lists (`ingress { }` → `attributes["ingress"] = [ {...}, {...} ]`) so rules never need a full HCL type system,
- fails with a line number instead of silently skipping malformed input.

### Reference extraction and the graph

`extract_references` masks string literals and comments before scanning for `type.name` patterns — `instance_type = "m5.24xlarge"` is an attribute value, not a reference — while keeping the contents of `${...}` interpolations, and skips meta scopes (`var`, `local`, `module`, `data`, `path`, …). Kubernetes references come from `valueFrom.secretKeyRef`, `envFrom`, volumes and `serviceAccountName` (resolved to `Secret.namespace/name`), plus `app: <label>` selectors that the graph expands to every workload carrying that label, which is what produces Service → Deployment edges.

`ResourceGraph` then computes:

- **dependencies / dependents** — forward and transitive reverse closure (blast radius),
- **cycles** — Tarjan SCCs over the reference graph, which catches circular module/resource wiring,
- **exposure paths** — BFS from internet-facing kinds to the set of resources they can reach, with hop distance.

## Rule framework

Rules are objects, not functions, so metadata (severity, category, controls, remediation, formats) travels with the logic and can be served over the API (`GET /rules`) and documented from a single source.

Two base classes cover the real cases:

- `ResourceRule` — `applies(resource)` + `inspect(resource, ctx) -> [Issue]`. Issues may override severity or line, which is how `TF-005` reports port 22 as critical but 8080 as high.
- `ProjectRule` — cross-resource logic that cannot be decided per resource (`K8S-017` "namespace has workloads but no NetworkPolicy", `K8S-018` "no matching PodDisruptionBudget").

The registry rejects duplicate ids at import time. Adding a rule is additive: define it, register it, add tests — no changes to the engine, API or reports.

**Fault isolation:** each rule runs inside `try/except`; a crashing rule becomes a scan diagnostic and the remaining rules still produce a report. A scanner that returns nothing because one check threw is worse than useless.

**Provider-agnostic matching:** `kind_matches("aws_s3_bucket", "s3_bucket")` compares suffixes, so Azure/GCP equivalents and provider forks are matched without duplicating rules.

## Scoring

```
penalty_i = weight(severity) × 0.4^(n_i / 3)      n_i = previous occurrences of the rule
score     = round(100 × e^(-Σ penalty / 110), 1)
```

An exponential rather than linear penalty means the score degrades smoothly and never goes negative, while remaining interpretable: one critical finding takes a perfect 100 to ~79; a critical cluster lands in the F band. Repetition damping prevents a single systemic issue applied to 200 resources from rendering the score meaningless — the first occurrence dominates.

Category sub-scores run the same function over that category's findings, so a repository with excellent security posture but no backups shows up as a reliability problem rather than a vague overall number.

## Compliance mapping

Rules carry `FRAMEWORK:CONTROL` strings (`CIS-AWS-1.5:2.1.5`, `SOC2:CC6.1`, `ISO27001:A.8.2`, `NIST-800-53:AC-3`). `compliance.report` inverts the mapping into `framework → control → {rules, findings, max_severity}`, which is the shape an auditor actually asks for ("which controls are failing and what evidence do you have?"). `compliance.FRAMEWORKS` holds the human-readable names and canonical URLs; adding a framework is a data change.

## API and persistence

- **FastAPI** with Pydantic v2 request models; validation is declarative (patterns, lengths, list bounds) and runs before any parsing.
- **Persistence**: `scans` holds the report envelope (score, grade, summary, graph and compliance JSON, counts), `findings` holds queryable rows indexed by `(scan_id, severity)`. Heavy blobs stay as JSON columns — they are read whole and never filtered, so normalizing them would add joins without benefit.
- **Auth**: `X-API-Key` compared with `hmac.compare_digest`; admin vs viewer role gate; anonymous GET allowed only when configured. With no keys set the app runs in explicit open development mode and logs a warning at startup.
- **Audit**: `audit_log` records actor, role, action, target, IP and timestamp for every mutation.
- **Middleware**: request-size cap, per-IP sliding-window limiter, `X-Response-Time-ms`, and a strict CSP/no-sniff/no-frame header set on every response.

## Dashboard

A single static page with vanilla JS: no framework, no CDN, no build step, and no inline script (so the CSP can stay `script-src 'self'`). The graph is laid out client-side with a small force simulation over the top 70 nodes by degree, coloured by the worst severity attached to each resource. It degrades gracefully: if the API denies reads, the page still renders with an error banner.

## Scaling seams

Deliberate single-instance choices, each with one obvious replacement point:

| Concern | Now | Scale-out |
| --- | --- | --- |
| Storage | SQLite (WAL) | `IAC_DATABASE_URL` → PostgreSQL; models are unchanged |
| Rate limiting | in-process deque | `security.RateLimiter` behind Redis |
| Rule execution | sequential | rules are pure functions of `ScanContext`; fan out with a process pool |
| Report blobs | JSON columns | object storage with a signed URL download |
| Auth | static API keys | OIDC/JWT dependency in `security.py` |

## Testing strategy

Tests are behavioural, not coverage-driven: every rule family has a **negative** case (a hardened resource that must not be flagged) alongside the positive one, because a rule that flags everything is as useless as one that flags nothing. Security-sensitive behaviour — that secret values never appear in findings — is asserted directly. Fault isolation, scoring monotonicity, cycle detection and every API route are covered; the CLI is tested through its exit codes, which is what CI actually consumes.
