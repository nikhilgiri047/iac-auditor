# iac-auditor

> **Most IaC scanners find problems. IaC Auditor maps them to compliance controls.**

Offline static analysis and compliance mapping for Terraform, Kubernetes, and Dockerfile configurations: 51 rules, resource graph, and SARIF output. Zero dependencies. Runs entirely offline.

**Who it's for:** DevOps teams managing Terraform and Kubernetes, security engineers auditing infrastructure as code, and teams enforcing CIS, SOC 2, ISO 27001, or NIST 800-53.

<p align="center">
  <a href="https://github.com/nikhilgiri047/iac-auditor/actions/workflows/ci.yml"><img src="https://github.com/nikhilgiri047/iac-auditor/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/nikhilgiri047/iac-auditor/releases"><img src="https://img.shields.io/github/v/release/nikhilgiri047/iac-auditor?color=7c3aed&label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/runtime-Python%203.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/dependencies-zero-0ea5e9" alt="Zero dependencies" />
</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="IaC Auditor dashboard: resource graph, risk scores, and compliance mapping" width="100%" />
</p>

### The 4 analysis features

Scan your IaC and receive:

- **51 rules** — across security, compliance, reliability, and cost
- **Resource graph** — dependencies, unreferenced resources, and internet exposure paths
- **Compliance mapping** — CIS, SOC 2, ISO 27001, NIST 800-53
- **SARIF output** — for GitHub code scanning and CI integration

### What you'll get

Audit your infrastructure and receive:

- **Own HCL2 subset parser** — no external parser dependency
- **Safe YAML loader** — for Kubernetes manifests
- **Dockerfile instruction parser** — for container configs
- **51 rules** — with severity, category, and evidence
- **Resource graph** — dependencies, unreferenced resources, internet exposure paths
- **Compliance mapping** — CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, NIST 800-53
- **SARIF, Markdown, and JSON output**
- **Hostile sample corpus** — for testing and demos
- **Local dashboard** — with risk scores and resource graph
- **Zero runtime dependencies**

## Contents

- [Why iac-auditor?](#why-iac-auditor)
- [Key features](#key-features)
- [Quick start](#quick-start)
- [Example output](#example-output)
- [The 4 analysis features](#the-4-analysis-features)
- [How it works](#how-it-works)
- [API](#api)
- [Dashboard](#dashboard)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Getting help](#getting-help)
- [Contributing](#contributing)
- [License](#license)
- [Roadmap](#roadmap)

## Why iac-auditor?

Reviewers cannot catch cloud misconfigurations by eye across hundreds of files, and most scanners stop at "here is a problem." IaC Auditor parses real IaC, applies 51 rules, builds a resource graph, and maps findings to CIS, SOC 2, ISO 27001, and NIST 800-53 controls.

| | IaC Auditor | Typical alternative |
| --- | :---: | :---: |
| Parses IaC without external parser libraries | Yes | Needs Terraform/Kubectl |
| Maps findings to audit controls | Yes | Separate compliance tool |
| Resource graph and internet exposure paths | Yes | Rarely |
| 51 rules across security, compliance, reliability, cost | Yes | Fewer or paid |

## Key features

- Own HCL2 subset parser, safe YAML loader, and Dockerfile instruction parser — no external parser dependency
- 51 rules across security, compliance, reliability, and cost with severity, category, and evidence
- Resource graph: dependencies, unreferenced resources, and internet exposure paths
- Compliance mapping to CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, and NIST 800-53
- SARIF, Markdown, and JSON output
- Hostile sample corpus for testing and demos
- Local dashboard with risk scores and resource graph

## Quick start

**Requirements:** Python 3.10+. Python standard library only.

1. Install:

   ```bash
   python -m pip install -e ".[dev]"
   ```

2. Scan a directory:

   ```bash
   iac-auditor scan src/iac_auditor/samples/corpus
   ```

3. Start the dashboard:

   ```bash
   uvicorn iac_auditor.main:app --port 8000
   ```

   A rule-by-rule report in the terminal, then a dashboard at http://127.0.0.1:8000.

4. List rules:

   ```bash
   iac-auditor rules
   ```

## Example output

```
IaC Auditor v1.0.0
Scan path: ./infra
Files: 12 (Terraform: 8, Kubernetes: 3, Dockerfile: 1)
Resources: 45

Findings: 18 total (5 critical, 8 high, 5 medium)

Critical:
  1. S3 bucket public read (IAC-001)
     File: main.tf:12
     Control: CIS 2.1.5, SOC 2 CC6.1
  2. Security group allows 0.0.0.0/0 (IAC-003)
     File: network.tf:45
     Control: CIS 5.2, NIST AC-4
  3. Container runs as root (IAC-021)
     File: Dockerfile:1
     Control: CIS Docker 4.1

Compliance summary:
  CIS: 12/51 rules failed
  SOC 2: 8/15 controls affected
  ISO 27001: 6/12 controls affected
  NIST 800-53: 10/20 controls affected

Resource graph:
  Nodes: 45
  Edges: 38
  Internet exposure paths: 3
```

## The 4 analysis features

**51 rules** — across security, compliance, reliability, and cost. Each rule has severity, category, and evidence.

**Resource graph** — dependencies, unreferenced resources, and internet exposure paths. See how resources connect and what is exposed.

**Compliance mapping** — CIS, SOC 2, ISO 27001, NIST 800-53. Every finding maps to audit controls.

**SARIF output** — for GitHub code scanning and CI integration. Upload findings to GitHub Security tab.

## How it works

The analysis is deterministic and explainable. Core building blocks:

- Resource dependency graph analysis
- Policy compliance mapping
- Risk scoring across findings
- HCL2, YAML, and Dockerfile parsing

Every result is computed locally. No cloud calls, no telemetry, no hidden heuristics.

## API

```python
from iac_auditor import audit, get_rules, get_compliance

# Scan a directory
result = audit('./infra')
print(result.findings, result.risk_score)

# Get rules
rules = get_rules()
print(len(rules), 'rules available')

# Compliance mapping
compliance = get_compliance(result)
print(compliance.cis, compliance.soc2, compliance.iso27001, compliance.nist)

# Export SARIF
result.export('report.sarif', format='sarif')
```

Advanced helpers are available on the same instance: `getResourceGraph, getExposurePaths, getUnreferencedResources, getComplianceSummary`.

## Dashboard

The local dashboard (`ui/dashboard.html`) shows risk scores and the resource graph. It supports light and dark themes. It runs fully offline: no CDNs, no network calls.

## Limitations

- Input must be Terraform (HCL2 subset), Kubernetes (YAML), or Dockerfile.
- HCL2 parser supports a subset; some advanced features are not covered.
- Compliance mapping uses rule-to-control mapping; custom mappings are not supported.
- The dashboard shows sample data; scan your own IaC to see real numbers.

## Documentation

- [`docs/`](docs/) — architecture, API, and benchmarks (API.md, RULES.md)
- [PRIOR_ART.md](PRIOR_ART.md) — prior art and where this project adds value
- [SECURITY.md](SECURITY.md) — how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and pull request rules
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards

## FAQ

**Does it run in a browser?** The dashboard is plain HTML/CSS/JS and works offline. The iac-auditor engine runs on Python.

**Can I use it in CI?** Yes. Call the scan command and fail the build on critical findings.

**Does it send data anywhere?** No. All computation runs on your machine.

**Why not just use tfsec or checkov?** tfsec and checkov find problems. IaC Auditor maps findings to compliance controls and builds a resource graph.

## Getting help

- Open an [issue](https://github.com/nikhilgiri047/iac-auditor/issues) for bugs or feature requests.
- Start a [discussion](https://github.com/nikhilgiri047/iac-auditor/discussions) for questions.
- See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, run the test suite, and keep changes focused.

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

## License

MIT &copy; [nikhilgiri047](https://github.com/nikhilgiri047/iac-auditor). See [LICENSE](LICENSE). This project is free to use, modify, and distribute.

## Roadmap

- [ ] GitHub Action for CI IaC checking
- [ ] More compliance frameworks (FedRAMP, HIPAA)
- [ ] VS Code extension with inline findings
- [ ] More IaC formats (CloudFormation, Pulumi)

## Star this repo

If iac-auditor helps you audit your infrastructure, please star the repo. It helps others discover the project.

## Star history

<p align="center">
  <a href="https://star-history.com/#nikhilgiri047/iac-auditor&Date"><img src="https://api.star-history.com/svg?repos=nikhilgiri047/iac-auditor&type=Date" alt="Star history chart" width="600" /></a>
</p>
