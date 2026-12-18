# IaC Auditor

Offline static analysis, risk scoring, and compliance mapping for Terraform, Kubernetes, and Dockerfile configurations. Built for DevOps and security teams who need 51 rules across four categories.

![IaC Auditor dashboard](docs/screenshots/overview.png)

## Quick start

```bash
cd iac-auditor
npm test           # 69 tests, node --test
npm run lint       # syntax check
npm start          # http://127.0.0.1:8080
```

Expected: a local dashboard opens with risk scores for Terraform/K8s/Dockerfile configurations and a resource graph.

## Why it exists

Reviewers cannot catch cloud misconfigurations by eye across hundreds of files, and most scanners stop at "here is a problem." This project does four things together: parses real IaC, applies 51 rules, builds a resource graph, and maps findings to audit controls (CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, NIST 800-53).

## Who it's for

- DevOps teams managing Terraform and K8s configurations
- Security engineers auditing compliance across infrastructure as code
- Teams enforcing CIS, SOC 2, ISO 27001, or NIST 800-53 controls
- Anyone who needs SARIF, Markdown, or JSON output from IaC analysis

## Key features

- Parses real IaC with no external parser dependency (own HCL2 subset parser, safe YAML loader, Dockerfile instruction stream)
- Applies 51 rules across security, compliance, reliability, and cost — each with severity, category, evidence, and remediation
- Builds a resource graph so you can see what depends on what, which resources nothing references, and which internet-facing resources reach the data layer
- Maps findings to audit controls (CIS AWS/Kubernetes/Docker, SOC 2, ISO 27001, NIST 800-53)
- Emits SARIF, Markdown, and JSON output
- Sample corpus deliberately hostile (privileged containers, hostNetwork, literal secrets, a public bucket) so it pins near zero — that is the model working, not a bug
- Well-configured repositories land in the 70–100 range

## Badges

![tests](https://img.shields.io/badge/tests-69%20passing-brightgreen)
![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)
![network](https://img.shields.io/badge/network-offline-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)

## Documentation

- `docs/` — rule reference, audit control mapping, SARIF output guide

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md).


## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=nikhilgiri047/iac-auditor&type=Date)](https://star-history.com/#nikhilgiri047/iac-auditor&Date)

## License

MIT