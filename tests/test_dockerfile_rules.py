"""Dockerfile parsing and build-hygiene rules."""

from __future__ import annotations

from iac_auditor.engine import run_scan
from iac_auditor.parsing.dockerfile import parse_dockerfile
from iac_auditor.parsing.loader import parse_files

BAD = """FROM node:latest
ENV API_KEY=sk_live_123456
ADD https://example.com/x.tar.gz /tmp/x.tar.gz
RUN apt-get update && apt-get install -y curl
CMD ["node", "server.js"]
"""

GOOD = """FROM node:20.11.1-bookworm-slim@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
WORKDIR /app
COPY . .
RUN npm ci --omit=dev && useradd -r -u 10001 app
USER app
HEALTHCHECK --interval=30s CMD node health.js
CMD ["node", "server.js"]
"""


def scan(text: str):
    return run_scan(parse_files([("Dockerfile", text)]))


def ids(result):
    return {f.rule_id for f in result.findings}


def test_parse_extracts_metadata():
    image = parse_dockerfile(BAD)
    assert image["base_images"] == ["node:latest"]
    assert image["user"] is None
    assert image["healthcheck"] is False
    assert len(image["run_commands"]) == 1


def test_bad_dockerfile_triggers_rules():
    found = ids(scan(BAD))
    assert {"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-005", "DOCKER-006", "DOCKER-007"} <= found


def test_good_dockerfile_is_clean():
    found = ids(scan(GOOD))
    assert not {"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-004", "DOCKER-007"} & found


def test_secret_value_not_in_evidence():
    result = scan(BAD)
    finding = next(f for f in result.findings if f.rule_id == "DOCKER-005")
    assert "sk_live_123456" not in str(finding.to_dict())


def test_missing_from_reports_diagnostic():
    project = parse_files([("Dockerfile", "RUN echo hi\n")])
    assert project.resources == []
    assert project.diagnostics
