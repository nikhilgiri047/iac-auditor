"""HTTP API for the auditor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import reports
from ..config import settings
from ..db import get_session
from ..engine import run_scan
from ..models import AuditLog, Finding, Scan
from ..parsing.loader import parse_files
from ..rules import all_rules
from ..schemas import (
    AuditOut,
    FindingOut,
    FindingPage,
    RuleOut,
    ScanDetail,
    ScanRequest,
    ScanSummary,
    StatsOut,
)
from ..security import Actor, require_admin, require_viewer

router = APIRouter(prefix="/api/v1")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _risk_level(summary: Dict[str, Any]) -> str:
    by_severity = summary.get("by_severity", {})
    for level in ("critical", "high", "medium", "low"):
        if by_severity.get(level):
            return level
    return "none" if not summary.get("total") else "info"


def _audit(session: Session, actor: Actor, action: str, target: str, detail: str, ip: str) -> None:
    session.add(
        AuditLog(actor=actor.name, role=actor.role, action=action, target=target, detail=detail[:2000], ip=ip)
    )


def _summary_of(row: Scan) -> ScanSummary:
    return ScanSummary(
        id=row.id,
        project=row.project,
        source=row.source,
        commit_sha=row.commit_sha,
        actor=row.actor,
        score=row.score,
        grade=row.grade,
        risk_level=row.risk_level,
        findings_count=row.findings_count,
        resources_count=row.resources_count,
        files_count=row.files_count,
        rules_evaluated=row.rules_evaluated,
        duration_ms=row.duration_ms,
        created_at=row.created_at,
    )


def _finding_out(row: Finding) -> FindingOut:
    return FindingOut(
        id=row.id,
        rule_id=row.rule_id,
        title=row.title,
        severity=row.severity,
        category=row.category,
        resource_id=row.resource_id,
        resource_kind=row.resource_kind,
        source=row.source,
        line=row.line,
        message=row.message,
        remediation=row.remediation,
        evidence=json.loads(row.evidence_json or "{}"),
        controls=json.loads(row.controls_json or "[]"),
    )


def _persist(session: Session, result, payload: ScanRequest, actor: Actor) -> Scan:
    row = Scan(
        project=payload.project[:200],
        source=payload.source[:400],
        commit_sha=payload.commit[:80],
        actor=actor.name,
        score=result.score,
        grade=result.grade,
        risk_level=_risk_level(result.summary),
        findings_count=len(result.findings),
        resources_count=len(result.project.resources),
        files_count=len(result.project.files),
        rules_evaluated=result.rules_evaluated,
        duration_ms=result.duration_ms,
        summary_json=json.dumps(result.summary, default=str),
        category_risk_json=json.dumps(result.category_risk, default=str),
        graph_json=json.dumps(result.graph, default=str),
        compliance_json=json.dumps(result.compliance, default=str),
        files_json=json.dumps(result.project.files),
        diagnostics_json=json.dumps(result.diagnostics, default=str),
    )
    session.add(row)
    session.flush()
    for finding in result.findings:
        session.add(
            Finding(
                scan_id=row.id,
                rule_id=finding.rule_id,
                title=finding.title,
                severity=finding.severity,
                category=finding.category,
                resource_id=finding.resource_id,
                resource_kind=finding.resource_kind,
                source=finding.source,
                line=finding.line,
                message=finding.message,
                remediation=finding.remediation,
                evidence_json=json.dumps(finding.evidence, default=str),
                controls_json=json.dumps(finding.controls),
            )
        )
    session.commit()
    session.refresh(row)
    return row


def _detail(row: Scan) -> ScanDetail:
    return ScanDetail(
        **_summary_of(row).model_dump(),
        summary=json.loads(row.summary_json or "{}"),
        category_risk=json.loads(row.category_risk_json or "{}"),
        graph=json.loads(row.graph_json or "{}"),
        compliance=json.loads(row.compliance_json or "{}"),
        diagnostics=json.loads(row.diagnostics_json or "[]"),
        files=json.loads(row.files_json or "[]"),
    )


def _load(session: Session, scan_id: str) -> Scan:
    row = session.get(Scan, scan_id)
    if row is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return row


# ---------------------------------------------------------------------------
# meta
# ---------------------------------------------------------------------------

@router.get("/meta")
def meta() -> Dict[str, Any]:
    return {
        "name": settings.app_name,
        "version": settings.version,
        "auth_mode": "open-dev" if settings.auth_disabled else "api-key",
        "anonymous_reads": settings.allow_anonymous_reads,
        "max_files": settings.max_files,
        "max_file_bytes": settings.max_file_bytes,
        "supported_formats": ["terraform", "kubernetes", "dockerfile"],
        "rule_count": len(all_rules()),
    }


@router.get("/rules", response_model=List[RuleOut])
def list_rules(
    format: Optional[str] = Query(default=None, pattern="^(terraform|kubernetes|dockerfile)$"),
    severity: Optional[str] = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    category: Optional[str] = Query(default=None, pattern="^(security|compliance|reliability|cost)$"),
    actor: Actor = Depends(require_viewer),
) -> List[RuleOut]:
    out: List[RuleOut] = []
    for rule in all_rules():
        meta_rule = rule.meta
        if format and format not in meta_rule.formats:
            continue
        if severity and meta_rule.severity != severity:
            continue
        if category and meta_rule.category != category:
            continue
        out.append(RuleOut(**meta_rule.to_dict()))
    out.sort(key=lambda r: (SEVERITY_RANK.get(r.severity, 9), r.id))
    return out


# ---------------------------------------------------------------------------
# scans
# ---------------------------------------------------------------------------

@router.post("/scans", response_model=ScanDetail, status_code=201)
def create_scan(
    payload: ScanRequest,
    request: Request,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_admin),
) -> ScanDetail:
    files = [(f.path, f.content) for f in payload.files]
    total = sum(len(content) for _, content in files)
    if total > settings.max_request_bytes:
        raise HTTPException(status_code=413, detail="payload too large")

    project = parse_files(files)
    result = run_scan(project)
    row = _persist(session, result, payload, actor)
    _audit(
        session,
        actor,
        "scan.create",
        row.id,
        f"project={payload.project} files={len(files)} score={result.score}",
        request.client.host if request.client else "",
    )
    session.commit()
    return _detail(row)


@router.post("/scans/sample", response_model=ScanDetail, status_code=201)
def create_sample_scan(
    request: Request,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_admin),
) -> ScanDetail:
    corpus = Path(__file__).parent.parent / "samples" / "corpus"
    if not corpus.is_dir():
        raise HTTPException(status_code=500, detail="bundled sample corpus missing")
    files = [
        (str(path.relative_to(corpus)).replace("\\", "/"), path.read_text(encoding="utf-8"))
        for path in sorted(corpus.rglob("*"))
        if path.is_file()
    ]
    payload = ScanRequest(project="demo-payments-platform", source="bundled-sample", files=[{"path": p, "content": c} for p, c in files])
    project = parse_files(files)
    result = run_scan(project)
    row = _persist(session, result, payload, actor)
    _audit(session, actor, "scan.sample", row.id, f"score={result.score}", request.client.host if request.client else "")
    session.commit()
    return _detail(row)


@router.get("/scans", response_model=List[ScanSummary])
def list_scans(
    project: Optional[str] = None,
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> List[ScanSummary]:
    stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit).offset(offset)
    if project:
        stmt = stmt.where(Scan.project == project)
    return [_summary_of(row) for row in session.scalars(stmt)]


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def get_scan(
    scan_id: str,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> ScanDetail:
    return _detail(_load(session, scan_id))


@router.get("/scans/{scan_id}/findings", response_model=FindingPage)
def get_findings(
    scan_id: str,
    severity: Optional[str] = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    category: Optional[str] = Query(default=None, pattern="^(security|compliance|reliability|cost)$"),
    search: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> FindingPage:
    _load(session, scan_id)
    stmt = select(Finding).where(Finding.scan_id == scan_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if category:
        stmt = stmt.where(Finding.category == category)
    if search:
        needle = f"%{search.lower()}%"
        stmt = stmt.where(
            func.lower(Finding.message).like(needle)
            | func.lower(Finding.resource_id).like(needle)
            | func.lower(Finding.rule_id).like(needle)
        )
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    stmt = stmt.order_by(Finding.id).limit(limit).offset(offset)
    return FindingPage(
        scan_id=scan_id,
        total=total,
        items=[_finding_out(row) for row in session.scalars(stmt)],
    )


@router.get("/scans/{scan_id}/graph")
def get_graph(
    scan_id: str,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> Dict[str, Any]:
    return json.loads(_load(session, scan_id).graph_json or "{}")


@router.get("/scans/{scan_id}/compliance")
def get_compliance(
    scan_id: str,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> Dict[str, Any]:
    return json.loads(_load(session, scan_id).compliance_json or "{}")


@router.get("/scans/{scan_id}/report.json")
def download_json(
    scan_id: str,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> Response:
    row = _load(session, scan_id)
    body = json.dumps({"scan": _detail(row).model_dump(), "findings": [f.model_dump() for f in _all_findings(session, scan_id)]}, indent=2, default=str)
    return Response(body, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{scan_id}.json"'})


def _all_findings(session: Session, scan_id: str) -> List[FindingOut]:
    rows = session.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.id))
    return [_finding_out(row) for row in rows]


@router.get("/scans/{scan_id}/report.sarif")
def download_sarif(
    scan_id: str,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> Response:
    row = _load(session, scan_id)
    result = run_scan(parse_files([]))  # empty shell, replaced below
    result.findings = [
        _FindingShim(f) for f in _all_findings(session, scan_id)
    ]
    result.summary = json.loads(row.summary_json or "{}")
    result.score = row.score
    result.grade = row.grade
    result.project.files = json.loads(row.files_json or "[]")
    sarif = reports.to_sarif(result, scan_id)
    return Response(
        json.dumps(sarif, indent=2, default=str),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif"'},
    )


@router.get("/scans/{scan_id}/report.md")
def download_markdown(
    scan_id: str,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> Response:
    row = _load(session, scan_id)
    result = run_scan(parse_files([]))
    result.findings = [_FindingShim(f) for f in _all_findings(session, scan_id)]
    result.summary = json.loads(row.summary_json or "{}")
    result.category_risk = json.loads(row.category_risk_json or "{}")
    result.compliance = json.loads(row.compliance_json or "{}")
    result.diagnostics = json.loads(row.diagnostics_json or "[]")
    result.score = row.score
    result.grade = row.grade
    result.rules_evaluated = row.rules_evaluated
    result.duration_ms = row.duration_ms
    result.project.files = json.loads(row.files_json or "[]")
    markdown = reports.to_markdown(
        result,
        title=f"Infrastructure posture report — {row.project}",
        resource_count=row.resources_count,
    )
    return Response(
        markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}.md"'},
    )


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(
    scan_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_admin),
) -> Response:
    row = _load(session, scan_id)
    session.delete(row)
    _audit(session, actor, "scan.delete", scan_id, f"project={row.project}", request.client.host if request.client else "")
    session.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# analytics
# ---------------------------------------------------------------------------

@router.get("/stats", response_model=StatsOut)
def stats(
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_viewer),
) -> StatsOut:
    total_scans = session.scalar(select(func.count()).select_from(Scan)) or 0
    average = session.scalar(select(func.avg(Scan.score))) or 0.0
    projects = session.scalar(select(func.count(func.distinct(Scan.project)))) or 0
    last = session.scalar(select(func.max(Scan.created_at)))
    severity_rows = session.execute(
        select(Finding.severity, func.count()).join(Scan, Finding.scan_id == Scan.id).group_by(Finding.severity)
    ).all()
    by_severity = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
    for level, count in severity_rows:
        by_severity[level] = count
    rule_rows = session.execute(
        select(Finding.rule_id, Finding.title, func.count()).group_by(Finding.rule_id, Finding.title).order_by(func.count().desc()).limit(5)
    ).all()
    return StatsOut(
        scans=total_scans,
        average_score=round(float(average), 1),
        findings_by_severity=by_severity,
        top_rules=[{"rule_id": rid, "title": title, "count": count} for rid, title, count in rule_rows],
        projects=projects,
        last_scan_at=last,
    )


@router.get("/audit", response_model=List[AuditOut])
def audit_trail(
    limit: int = Query(default=50, ge=1, le=500),
    session: Session = Depends(get_session),
    actor: Actor = Depends(require_admin),
) -> List[AuditOut]:
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))
    return [AuditOut.model_validate(row) for row in rows]


class _FindingShim:
    """Adapts a persisted finding row back into the engine's Finding interface."""

    def __init__(self, finding: FindingOut) -> None:
        self.rule_id = finding.rule_id
        self.title = finding.title
        self.severity = finding.severity
        self.category = finding.category
        self.resource_id = finding.resource_id
        self.resource_kind = finding.resource_kind
        self.source = finding.source
        self.line = finding.line
        self.message = finding.message
        self.remediation = finding.remediation
        self.evidence = finding.evidence
        self.controls = finding.controls
