"""Application factory and ASGI entrypoint."""

from __future__ import annotations

import json
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .api import router
from .config import settings
from .db import SessionFactory, init_db
from .engine import run_scan
from .models import Scan
from .parsing.loader import parse_files
from .rules import all_rules

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("iac_auditor")

SAMPLE_DIR = Path(__file__).parent / "samples" / "corpus"


def _seed_sample_scan() -> None:
    if not settings.seed_demo or not SAMPLE_DIR.is_dir():
        return
    with SessionFactory() as session:
        if session.query(Scan).first() is not None:
            return
        files = [
            (str(path.relative_to(SAMPLE_DIR)).replace("\\", "/"), path.read_text(encoding="utf-8"))
            for path in sorted(SAMPLE_DIR.rglob("*"))
            if path.is_file()
        ]
        if not files:
            return
        project = parse_files(files)
        result = run_scan(project)
        project_files = list(project.files)
        row = Scan(
            project="demo-payments-platform",
            source="bundled-sample",
            actor="system",
            score=result.score,
            grade=result.grade,
            risk_level="critical" if result.summary["by_severity"].get("critical") else "high",
            findings_count=len(result.findings),
            resources_count=len(result.project.resources),
            files_count=len(project_files),
            rules_evaluated=result.rules_evaluated,
            duration_ms=result.duration_ms,
            summary_json=json.dumps(result.summary, default=str),
            category_risk_json=json.dumps(result.category_risk, default=str),
            graph_json=json.dumps(result.graph, default=str),
            compliance_json=json.dumps(result.compliance, default=str),
            files_json=json.dumps(project_files),
            diagnostics_json=json.dumps(result.diagnostics, default=str),
        )
        session.add(row)
        from .models import Finding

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
        log.info("seeded demo scan %s (score %.1f)", row.id, row.score)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    try:
        _seed_sample_scan()
    except Exception as exc:  # seeding must never block startup
        log.warning("demo seeding skipped: %s", exc)
    if settings.auth_disabled:
        log.warning(
            "IAC_ADMIN_KEY/IAC_VIEWER_KEY are unset: running in open development mode. "
            "Set both before exposing this service."
        )
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.version,
        description="Static analysis for Terraform, Kubernetes and Dockerfiles with compliance mapping.",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        started = time.perf_counter()
        path = request.url.path

        if path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
            length = request.headers.get("content-length")
            if length and int(length) > settings.max_request_bytes:
                return JSONResponse({"detail": "payload too large"}, status_code=413)

        if path.startswith("/api/"):
            from .security import limiter

            client = request.client.host if request.client else "unknown"
            allowed, remaining = limiter.check(client)
            if not allowed:
                return JSONResponse(
                    {"detail": "rate limit exceeded"},
                    status_code=429,
                    headers={"Retry-After": "60"},
                )
            response: Response = await call_next(request)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        else:
            response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Response-Time-ms"] = f"{(time.perf_counter() - started) * 1000:.1f}"
        return response

    @app.get("/health", tags=["ops"])
    def health() -> dict:
        return {"status": "ok", "version": settings.version, "rules": len(all_rules())}

    app.include_router(router)

    static_dir = settings.static_dir
    if static_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="static")

    return app


app = create_app()
