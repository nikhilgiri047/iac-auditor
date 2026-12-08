"""Scan engine: runs rules, scores risk and assembles the report."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence

from . import compliance
from .graph import ResourceGraph
from .parsing.loader import ParsedProject
from .rules import SEVERITIES, ScanContext, all_rules

SEVERITY_WEIGHTS = {"critical": 26.0, "high": 11.0, "medium": 4.0, "low": 1.4, "info": 0.4}
GRADE_BANDS = ((90, "A"), (80, "B"), (70, "C"), (55, "D"), (40, "E"), (0, "F"))


@dataclass
class ScanResult:
    project: ParsedProject
    findings: List = field(default_factory=list)
    score: float = 100.0
    grade: str = "A"
    summary: Dict = field(default_factory=dict)
    category_risk: Dict[str, float] = field(default_factory=dict)
    graph: Dict = field(default_factory=dict)
    compliance: Dict = field(default_factory=dict)
    rules_evaluated: int = 0
    duration_ms: int = 0
    diagnostics: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "grade": self.grade,
            "summary": self.summary,
            "category_risk": self.category_risk,
            "findings": [f.to_dict() for f in self.findings],
            "resources": [r.to_dict() for r in self.project.resources],
            "files": self.project.files,
            "graph": self.graph,
            "compliance": self.compliance,
            "rules_evaluated": self.rules_evaluated,
            "duration_ms": self.duration_ms,
            "diagnostics": self.diagnostics,
        }


def grade_for(score: float) -> str:
    for threshold, letter in GRADE_BANDS:
        if score >= threshold:
            return letter
    return "F"


def score_findings(findings: Sequence) -> float:
    """Map findings to a 0-100 posture score.

    Penalties are additive but saturating (    ``e^{-p/k}`` with ``k = 110``) so a hundred copies of the same low finding
    cannot drive the score to zero, while a single critical finding moves a
    perfect 100 down to ~79 and a cluster of criticals lands in the F band.
    """
    penalty = 0.0
    seen: Dict[str, int] = {}
    for finding in findings:
        base = SEVERITY_WEIGHTS.get(finding.severity, 1.0)
        # Damp repeated findings of the same rule: the 5th occurrence adds 40%.
        repeat = seen.get(finding.rule_id, 0)
        seen[finding.rule_id] = repeat + 1
        penalty += base * (0.4 ** (repeat / 3.0)) if repeat else base
    score = 100.0 * math.exp(-penalty / 110.0)
    return round(max(0.0, min(100.0, score)), 1)


def _summarize(findings: Iterable) -> Dict:
    by_severity = {level: 0 for level in SEVERITIES}
    by_category: Dict[str, Dict[str, int]] = {}
    by_rule: Dict[str, int] = {}
    by_format: Dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        bucket = by_category.setdefault(finding.category, {level: 0 for level in SEVERITIES})
        bucket[finding.severity] += 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        by_format[finding.resource_kind] = by_format.get(finding.resource_kind, 0) + 1
    total = sum(by_severity.values())
    top_rules = sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "total": total,
        "by_severity": by_severity,
        "by_category": by_category,
        "top_rules": [{"rule_id": rid, "count": count} for rid, count in top_rules],
        "by_resource_kind": dict(sorted(by_format.items(), key=lambda kv: -kv[1])[:10]),
        "files_with_findings": len({f.source for f in findings}),
    }


def _dedupe(findings: List) -> List:
    seen = set()
    out = []
    for finding in findings:
        key = (finding.rule_id, finding.resource_id, finding.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out


def run_scan(project: ParsedProject, rule_subset: Optional[Sequence] = None) -> ScanResult:
    """Execute every applicable rule against a parsed project."""
    started = time.perf_counter()
    ctx = ScanContext(project)
    rules = list(rule_subset) if rule_subset is not None else all_rules()

    findings: List = []
    failed_rules: List[dict] = []
    for rule in rules:
        formats = set(rule.meta.formats)
        if formats and not any(r.fmt in formats for r in project.resources):
            continue
        try:
            findings.extend(rule.evaluate(ctx))
        except Exception as exc:  # a broken rule must never abort a scan
            failed_rules.append({"rule_id": rule.meta.id, "error": f"{type(exc).__name__}: {exc}"})

    findings = _dedupe(findings)
    order = {level: idx for idx, level in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order.get(f.severity, 99), f.source, f.line, f.rule_id))

    score = score_findings(findings) if project.resources else 100.0
    summary = _summarize(findings)
    category_risk = {}
    for category in ("security", "compliance", "reliability", "cost"):
        subset = [f for f in findings if f.category == category]
        category_risk[category] = score_findings(subset) if subset else 100.0

    graph = ResourceGraph(project.resources).to_dict()
    diagnostics = list(project.diagnostics) + [
        {"file": "engine", "line": 0, "message": f"rule {item['rule_id']} failed: {item['error']}", "severity": "warning"}
        for item in failed_rules
    ]

    return ScanResult(
        project=project,
        findings=findings,
        score=score,
        grade=grade_for(score),
        summary=summary,
        category_risk=category_risk,
        graph=graph,
        compliance=compliance.report(findings),
        rules_evaluated=len([r for r in rules if not r.meta.formats or any(x.fmt in r.meta.formats for x in project.resources)]),
        duration_ms=int((time.perf_counter() - started) * 1000),
        diagnostics=diagnostics,
    )
