# Prior Art and Gap Analysis: IaC Auditor

IaC Auditor sits next to established tools in this space. This page describes what common
alternatives cover and where IaC Auditor adds value.

## Capability comparison

| Capability | IaC Auditor | Typical alternative |
| --- | :---: | :---: |
| Parses IaC without external parser libraries | Yes | Needs Terraform/Kubectl |
| Maps findings to audit controls | Yes | Separate compliance tool |
| Resource graph and internet exposure paths | Yes | Rarely |

## The gap this project closes

Reviewers cannot catch cloud misconfigurations by eye across hundreds of files, and most scanners stop at "here is a problem." IaC Auditor parses real IaC, applies 51 rules, builds a resource graph, and maps findings to CIS, SOC 2, ISO 27001, and NIST 800-53 controls.

## What is intentionally out of scope

- No hosted service, user accounts, or cloud sync.
- No telemetry: all analysis runs locally on your machine.
- Input formats and languages are limited to those listed in the README.

## Status

This gap analysis is reviewed with each release. Comments and corrections are welcome in
[Discussions](https://github.com/nikhilgiri047/iac-auditor/discussions).
