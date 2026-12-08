"""Rule framework: metadata, findings, scan context and the rule base classes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..parsing.loader import ParsedProject, Resource

SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("security", "compliance", "reliability", "cost")


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    formats: Tuple[str, ...]
    controls: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    references: Tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "formats": list(self.formats),
            "controls": list(self.controls),
            "tags": list(self.tags),
            "references": list(self.references),
        }


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    resource_id: str
    resource_kind: str
    source: str
    line: int
    message: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    controls: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "resource_id": self.resource_id,
            "resource_kind": self.resource_kind,
            "source": self.source,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "controls": self.controls,
        }


@dataclass
class Issue:
    """A single problem detected by a rule for one resource."""

    message: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    severity: Optional[str] = None
    line: Optional[int] = None


class ScanContext:
    """Everything a rule may inspect during one scan."""

    def __init__(self, project: ParsedProject) -> None:
        self.project = project
        self.resources: List[Resource] = project.resources
        self.files: List[str] = project.files
        self._by_id = {r.id: r for r in project.resources}

    def get(self, resource_id: str) -> Optional[Resource]:
        return self._by_id.get(resource_id)

    def where(self, predicate) -> List[Resource]:
        return [r for r in self.resources if predicate(r)]

    def of_kind(self, *kinds: str) -> List[Resource]:
        wanted = {k.lower() for k in kinds}
        return [r for r in self.resources if r.kind.lower() in wanted]

    def by_provider(self, provider: str) -> List[Resource]:
        return [r for r in self.resources if r.provider == provider]

    def by_format(self, fmt: str) -> List[Resource]:
        return [r for r in self.resources if r.fmt == fmt]

    def referenced_by(self, resource_id: str) -> List[Resource]:
        return [r for r in self.resources if resource_id in r.refs]


class Rule:
    """Base class. Subclasses must set :attr:`meta` and may override :meth:`evaluate`."""

    meta: RuleMeta

    def evaluate(self, ctx: ScanContext) -> Iterable[Finding]:  # pragma: no cover - abstract
        raise NotImplementedError


class ResourceRule(Rule):
    """Rule that inspects each matching resource independently."""

    def applies(self, resource: Resource) -> bool:
        return True

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:  # pragma: no cover
        raise NotImplementedError

    def evaluate(self, ctx: ScanContext) -> Iterable[Finding]:
        for resource in ctx.resources:
            if resource.fmt not in self.meta.formats:
                continue
            if not self.applies(resource):
                continue
            for issue in self.inspect(resource, ctx):
                yield Finding(
                    rule_id=self.meta.id,
                    title=self.meta.title,
                    severity=issue.severity or self.meta.severity,
                    category=self.meta.category,
                    resource_id=resource.id,
                    resource_kind=resource.kind,
                    source=resource.source,
                    line=issue.line or resource.line,
                    message=issue.message,
                    remediation=self.meta.remediation,
                    evidence=issue.evidence,
                    controls=list(self.meta.controls),
                )


class ProjectRule(Rule):
    """Rule that needs a whole-project view (cross-resource relationships)."""

    def evaluate(self, ctx: ScanContext) -> Iterable[Finding]:  # pragma: no cover
        raise NotImplementedError

    def finding(
        self,
        resource: Resource,
        message: str,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Finding:
        return Finding(
            rule_id=self.meta.id,
            title=self.meta.title,
            severity=self.meta.severity,
            category=self.meta.category,
            resource_id=resource.id,
            resource_kind=resource.kind,
            source=resource.source,
            line=resource.line,
            message=message,
            remediation=self.meta.remediation,
            evidence=evidence or {},
            controls=list(self.meta.controls),
        )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_REGISTRY: Dict[str, Rule] = {}


def register(rule: Rule) -> Rule:
    if rule.meta.id in _REGISTRY:
        raise ValueError(f"duplicate rule id {rule.meta.id}")
    _REGISTRY[rule.meta.id] = rule
    return rule


def all_rules() -> List[Rule]:
    return list(_REGISTRY.values())


def rules_for_format(fmt: str) -> List[Rule]:
    return [r for r in _REGISTRY.values() if fmt in r.meta.formats]


def reset_registry() -> None:  # pragma: no cover - test helper
    _REGISTRY.clear()


def kind_matches(kind: str, *suffixes: str) -> bool:
    """Match ``aws_s3_bucket`` against ``s3_bucket`` across providers."""
    kind = kind.lower()
    for suffix in suffixes:
        suffix = suffix.lower()
        if kind == suffix or kind.endswith("_" + suffix):
            return True
    return False


def as_list(value: Any) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return value
    return (value,)


def as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def is_true(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return False


def is_false(value: Any) -> bool:
    if isinstance(value, bool):
        return value is False
    if isinstance(value, str):
        return value.strip().lower() == "false"
    return False


def numeric(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None
