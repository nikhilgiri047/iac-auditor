"""Compliance control mapping for findings.

Controls are encoded as ``FRAMEWORK:CONTROL-ID`` strings inside rule metadata.
This module turns them into per-framework coverage reports.
"""

from __future__ import annotations

from typing import Dict, Iterable, List

FRAMEWORKS: Dict[str, Dict[str, str]] = {
    "CIS-AWS-1.5": {
        "name": "CIS Amazon Web Services Foundations Benchmark v1.5",
        "publisher": "Center for Internet Security",
        "url": "https://www.cisecurity.org/benchmark/amazon_web_services",
    },
    "CIS-K8S-1.8": {
        "name": "CIS Kubernetes Benchmark v1.8",
        "publisher": "Center for Internet Security",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-DOCKER-1.6": {
        "name": "CIS Docker Benchmark v1.6",
        "publisher": "Center for Internet Security",
        "url": "https://www.cisecurity.org/benchmark/docker",
    },
    "SOC2": {
        "name": "AICPA SOC 2 Trust Services Criteria (2017, revised 2022)",
        "publisher": "AICPA",
        "url": "https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2",
    },
    "ISO27001": {
        "name": "ISO/IEC 27001:2022 Annex A controls",
        "publisher": "ISO/IEC",
        "url": "https://www.iso.org/standard/27001",
    },
    "NIST-800-53": {
        "name": "NIST SP 800-53 Rev. 5 security controls",
        "publisher": "NIST",
        "url": "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
    },
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def split_control(control: str) -> tuple:
    framework, _, control_id = control.partition(":")
    return framework, control_id


def framework_name(framework: str) -> str:
    return FRAMEWORKS.get(framework, {}).get("name", framework)


def report(findings: Iterable) -> Dict[str, dict]:
    """Build ``framework -> control -> evidence`` coverage from findings."""
    frameworks: Dict[str, dict] = {}
    for framework, meta in FRAMEWORKS.items():
        frameworks[framework] = {**meta, "controls": {}}

    for finding in findings:
        for control in getattr(finding, "controls", []) or []:
            framework, control_id = split_control(control)
            if not control_id:
                continue
            entry = frameworks.setdefault(
                framework,
                {"name": framework_name(framework), "publisher": "unknown", "url": "", "controls": {}},
            )
            bucket = entry["controls"].setdefault(
                control_id, {"control": control_id, "rules": set(), "findings": 0, "max_severity": "info"}
            )
            bucket["rules"].add(finding.rule_id)
            bucket["findings"] += 1
            if SEVERITY_ORDER.index(finding.severity) < SEVERITY_ORDER.index(bucket["max_severity"]):
                bucket["max_severity"] = finding.severity

    out: Dict[str, dict] = {}
    for framework, entry in frameworks.items():
        controls: List[dict] = []
        for bucket in entry["controls"].values():
            controls.append(
                {
                    "control": bucket["control"],
                    "rules": sorted(bucket["rules"]),
                    "findings": bucket["findings"],
                    "max_severity": bucket["max_severity"],
                    "status": "failing",
                }
            )
        controls.sort(key=lambda c: (SEVERITY_ORDER.index(c["max_severity"]), c["control"]))
        out[framework] = {
            "framework": framework,
            "name": entry["name"],
            "publisher": entry.get("publisher", ""),
            "url": entry.get("url", ""),
            "failing_controls": len(controls),
            "controls": controls,
        }
    return out
