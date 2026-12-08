"""SQLAlchemy models for scans, findings and the audit trail."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex[:16]
    return f"{prefix}{raw}" if prefix else raw


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("sc_"))
    project: Mapped[str] = mapped_column(String(200), default="unnamed", nullable=False)
    source: Mapped[str] = mapped_column(String(400), default="api", nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    actor: Mapped[str] = mapped_column(String(120), default="anonymous", nullable=False)
    score: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    grade: Mapped[str] = mapped_column(String(2), default="A", nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="none", nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    resources_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rules_evaluated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    category_risk_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    graph_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    compliance_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    files_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    diagnostics_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    findings: Mapped[List["Finding"]] = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="Finding.id",
        uselist=True,
        lazy="selectin",
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(32), ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    rule_id: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    category: Mapped[str] = mapped_column(String(24), index=True)
    resource_id: Mapped[str] = mapped_column(String(300), index=True)
    resource_kind: Mapped[str] = mapped_column(String(80), default="")
    source: Mapped[str] = mapped_column(String(400), default="")
    line: Mapped[int] = mapped_column(Integer, default=1)
    message: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    controls_json: Mapped[str] = mapped_column(Text, default="[]")

    scan: Mapped[Scan] = relationship("Scan", back_populates="findings")


Index("ix_findings_scan_severity", Finding.scan_id, Finding.severity)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(120), default="anonymous")
    role: Mapped[str] = mapped_column(String(16), default="viewer")
    action: Mapped[str] = mapped_column(String(60), index=True)
    target: Mapped[str] = mapped_column(String(120), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
