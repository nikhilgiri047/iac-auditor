# IaC Auditor

Offline static analysis, risk scoring, and compliance mapping for Terraform, Kubernetes, and Dockerfile configurations.

![tests](https://img.shields.io/badge/tests-69%20passing-brightgreen)
![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)
![network](https://img.shields.io/badge/network-offline-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)

One Node process. Zero npm dependencies. Zero network calls. 51 tested rules.

## What it does

Static analysis of IaC configurations with 51 rules across security, compliance, reliability, and cost. Builds a resource graph, maps findings to audit controls (CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, NIST 800-53), and emits SARIF, Markdown, and JSON output.

## Visual proof

![IaC Auditor dashboard](docs/screenshots/overview.png)

## Quick start

```bash
cd iac-auditor
npm test           # 69 tests, node --test
npm run lint       # syntax check
npm start          # http://127.0.0.1:8080
```

## Key features

- Parses real IaC with no external parser dependency (own HCL2 subset parser, safe YAML loader, Dockerfile instruction stream)
- Applies 51 rules across security, compliance, reliability, and cost — each with severity, category, evidence, and remediation
- Builds a resource graph so you can see what depends on what, which resources nothing references, and which internet-facing resources reach the data layer
- Maps findings to audit controls (CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, NIST 800-53)
- Emits SARIF, Markdown, and JSON output
- Sample corpus deliberately hostile (privileged containers, hostNetwork, literal secrets, a public bucket) so it pins near zero — that is the model working, not a bug
- Well-configured repositories land in the 70–100 range

## Why it matters

## Contributing
See CONTRIBUTING.md.

Reviewers cannot catch cloud misconfigurations by eye across hundreds of files, and most scanners stop at "here is a problem." This project does four things together: parses real IaC, applies 51 rules, builds a resource graph, and maps findings to audit controls.

## License

MIT
