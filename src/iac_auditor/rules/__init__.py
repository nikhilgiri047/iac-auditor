"""Rule catalogue.

Importing this package registers every built-in rule. Adding a rule means adding a
module here and calling :func:`iac_auditor.rules.base.register`.
"""

from . import dockerfile as _dockerfile  # noqa: F401  (registers rules)
from . import kubernetes as _kubernetes  # noqa: F401
from . import terraform as _terraform  # noqa: F401
from .base import (
    CATEGORIES,
    SEVERITIES,
    Finding,
    Issue,
    ProjectRule,
    ResourceRule,
    Rule,
    RuleMeta,
    ScanContext,
    all_rules,
    register,
    rules_for_format,
)

__all__ = [
    "CATEGORIES",
    "SEVERITIES",
    "Finding",
    "Issue",
    "ProjectRule",
    "ResourceRule",
    "Rule",
    "RuleMeta",
    "ScanContext",
    "all_rules",
    "register",
    "rules_for_format",
]
