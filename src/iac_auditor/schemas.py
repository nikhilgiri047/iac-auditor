"""Pydantic request/response models (the public API contract)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_FILE_CHARS = 1_000_000


class FileInput(BaseModel):
    path: str = Field(min_length=1, max_length=400)
    content: str = Field(max_length=MAX_FILE_CHARS)

    @field_validator("path")
    @classmethod
    def _no_absolute(cls, value: str) -> str:
        cleaned = value.replace("\\", "/").strip()
        if cleaned.startswith("/") or (len(cleaned) > 1 and cleaned[1] == ":"):
            raise ValueError("path must be relative")
        if ".." in cleaned.split("/"):
            raise ValueError("path must not contain '..'")
        return cleaned


class ScanRequest(BaseModel):
    project: str = Field(default="unnamed", max_length=200)
    source: str = Field(default="api", max_length=400)
    commit: str = Field(default="", max_length=80)
    files: List[FileInput] = Field(default_factory=list, max_length=500)

    @field_validator("files")
    @classmethod
    def _non_empty(cls, value: List[FileInput]) -> List[FileInput]:
        if not value:
            raise ValueError("at least one file is required")
        return value


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: Optional[int] = None
    rule_id: str
    title: str
    severity: str
    category: str
    resource_id: str
    resource_kind: str = ""
    source: str = ""
    line: int = 1
    message: str = ""
    remediation: str = ""
    evidence: Dict[str, Any] = Field(default_factory=dict)
    controls: List[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    id: str
    project: str
    source: str
    commit_sha: str = ""
    actor: str = "anonymous"
    score: float
    grade: str
    risk_level: str = "none"
    findings_count: int
    resources_count: int
    files_count: int
    rules_evaluated: int
    duration_ms: int
    created_at: datetime


class ScanDetail(ScanSummary):
    summary: Dict[str, Any] = Field(default_factory=dict)
    category_risk: Dict[str, float] = Field(default_factory=dict)
    graph: Dict[str, Any] = Field(default_factory=dict)
    compliance: Dict[str, Any] = Field(default_factory=dict)
    diagnostics: List[Dict[str, Any]] = Field(default_factory=list)
    files: List[str] = Field(default_factory=list)


class FindingPage(BaseModel):
    scan_id: str
    total: int
    items: List[FindingOut]


class RuleOut(BaseModel):
    id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    formats: List[str]
    controls: List[str]
    tags: List[str]


class StatsOut(BaseModel):
    scans: int
    average_score: float
    findings_by_severity: Dict[str, int]
    top_rules: List[Dict[str, Any]]
    projects: int
    last_scan_at: Optional[datetime] = None


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    actor: str
    role: str
    action: str
    target: str
    detail: str
    ip: str
