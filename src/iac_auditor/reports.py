"""Report serializers: SARIF 2.1.0 (CI/code scanning), Markdown and plain JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .config import settings

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

SARIF_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.5",
}

SEVERITY_EMOJI = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


def to_sarif(result, scan_id: str = "local") -> Dict[str, Any]:
    """Emit a SARIF 2.1.0 log consumable by GitHub code scanning."""
    rules: Dict[str, dict] = {}
    results: List[dict] = []

    for finding in result.findings:
        if finding.rule_id not in rules:
            rules[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(finding.severity, "warning")},
                "properties": {
                    "security-severity": SARIF_SECURITY_SEVERITY.get(finding.severity, "3.0"),
                    "tags": [finding.category, *finding.controls],
                },
            }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": f"{finding.message} (resource: {finding.resource_id})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.source.replace("\\", "/")},
                            "region": {"startLine": max(1, finding.line)},
                        },
                        "logicalLocations": [{"fullyQualifiedName": finding.resource_id}],
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "category": finding.category,
                    "resource": finding.resource_id,
                    "controls": finding.controls,
                    "evidence": finding.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iac-auditor",
                        "informationUri": "https://github.com/",
                        "version": settings.version,
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": scan_id},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    }
                ],
                "results": results,
                "properties": {
                    "score": result.score,
                    "grade": result.grade,
                    "resources": len(result.project.resources),
                },
            }
        ],
    }


def to_markdown(result, title: str = "Infrastructure posture report", resource_count: Optional[int] = None) -> str:
    summary = result.summary
    if resource_count is None:
        resource_count = len(result.project.resources)
    lines: List[str] = []
    lines.append(f"# {title}")
    lines.append("")
    lines.append(f"**Score:** {result.score}/100 (grade {result.grade})  ")
    lines.append(f"**Resources:** {resource_count} across {len(result.project.files)} files  ")
    lines.append(f"**Findings:** {summary.get('total', 0)}  ")
    lines.append(f"**Rules evaluated:** {result.rules_evaluated}  ")
    lines.append(f"**Scan duration:** {result.duration_ms} ms")
    lines.append("")

    by_severity = summary.get("by_severity", {})
    lines.append("## Findings by severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for level in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {level} | {by_severity.get(level, 0)} |")
    lines.append("")

    if result.category_risk:
        lines.append("## Category posture")
        lines.append("")
        lines.append("| Category | Score |")
        lines.append("| --- | --- |")
        for category, score in result.category_risk.items():
            lines.append(f"| {category} | {score} |")
        lines.append("")

    if result.findings:
        lines.append("## Findings")
        lines.append("")
        for finding in result.findings:
            marker = SEVERITY_EMOJI.get(finding.severity, "")
            lines.append(f"### {marker} `{finding.rule_id}` {finding.title}")
            lines.append("")
            lines.append(f"- **Resource:** `{finding.resource_id}` ({finding.resource_kind})")
            lines.append(f"- **Location:** `{finding.source}:{finding.line}`")
            lines.append(f"- **Detail:** {finding.message}")
            lines.append(f"- **Fix:** {finding.remediation}")
            if finding.controls:
                lines.append(f"- **Controls:** {', '.join(finding.controls)}")
            lines.append("")

    failing = [
        (fw, data["failing_controls"])
        for fw, data in result.compliance.items()
        if data.get("failing_controls")
    ]
    if failing:
        lines.append("## Failing controls")
        lines.append("")
        for framework, count in sorted(failing, key=lambda item: -item[1]):
            lines.append(f"- **{framework}**: {count} control(s) failing")
        lines.append("")

    if result.diagnostics:
        lines.append("## Scan diagnostics")
        lines.append("")
        for diag in result.diagnostics:
            lines.append(f"- `{diag.get('file')}:{diag.get('line')}` {diag.get('message')}")
        lines.append("")

    lines.append("---")
    lines.append("Generated by IaC Intelligence Auditor. Findings are static analysis results and require human review.")
    return "\n".join(lines)


def to_json(result, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent, default=str)
