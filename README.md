<div align="center">
  <img src="docs/banner.svg" alt="IaC Auditor banner" width="100%" />
</div>

<p align="center">
  <a href="https://github.com/nikhilgiri047/iac-auditor/actions/workflows/ci.yml"><img src="https://github.com/nikhilgiri047/iac-auditor/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/nikhilgiri047/iac-auditor/releases"><img src="https://img.shields.io/github/v/release/nikhilgiri047/iac-auditor?color=7c3aed&label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/runtime-Python%203.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+" />
  <a href="https://github.com/nikhilgiri047/iac-auditor/stargazers"><img src="https://img.shields.io/github/stars/nikhilgiri047/iac-auditor?style=social" alt="GitHub stars" /></a>
</p>

<h3 align="center">Parse Terraform, Kubernetes, and Dockerfiles, apply 51 rules, and map findings to audit controls.</h3>

<p align="center">Offline static analysis and compliance mapping for Terraform, Kubernetes, and Dockerfile configurations with 51 rules, resource graph, and SARIF output.</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &middot;
  <a href="#key-features"><strong>Features</strong></a> &middot;
  <a href="#how-it-works"><strong>How it works</strong></a> &middot;
  <a href="https://github.com/nikhilgiri047/iac-auditor/discussions"><strong>Discussions</strong></a>
</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="IaC Auditor dashboard" width="100%" />
</p>

## Why IaC Auditor?

Reviewers cannot catch cloud misconfigurations by eye across hundreds of files, and most scanners stop at "here is a problem." IaC Auditor parses real IaC, applies 51 rules, builds a resource graph, and maps findings to CIS, SOC 2, ISO 27001, and NIST 800-53 controls.

| | IaC Auditor | Typical alternative |
| --- | :---: | :---: |
| Parses IaC without external parser libraries | Yes | Needs Terraform/Kubectl |
| Maps findings to audit controls | Yes | Separate compliance tool |
| Resource graph and internet exposure paths | Yes | Rarely |

## Who it's for

- DevOps teams managing Terraform and Kubernetes
- Security engineers auditing infrastructure as code
- Teams enforcing CIS, SOC 2, ISO 27001, or NIST 800-53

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

```bash
python -m pip install -e ".[dev]"
iac-auditor scan src/iac_auditor/samples/corpus
uvicorn iac_auditor.main:app --port 8000
```

A rule-by-rule report in the terminal, then a dashboard at http://127.0.0.1:8000.

## Usage

```bash
iac-auditor scan ./infra --format sarif --output report.sarif
iac-auditor rules
```

## How it works

The analysis is deterministic and explainable. Core building blocks:

- Resource dependency graph analysis
- Policy compliance mapping
- Risk scoring across findings

Every result is computed locally. No cloud calls, no telemetry, no hidden heuristics.

## Documentation

- [`docs/`](docs/) — architecture, API, and benchmarks (API.md, RULES.md)
- [PRIOR_ART.md](PRIOR_ART.md) — prior art and where this project adds value
- [SECURITY.md](SECURITY.md) — how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and pull request rules
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, run the test suite, and keep changes focused.

## License

MIT &copy; [nikhilgiri047](https://github.com/nikhilgiri047/iac-auditor). See [LICENSE](LICENSE).
