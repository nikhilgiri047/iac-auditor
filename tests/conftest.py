"""Shared pytest fixtures. Environment is configured before the app is imported."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

_TMP = Path(tempfile.mkdtemp(prefix="iac-auditor-tests-"))
os.environ.setdefault("IAC_DATABASE_URL", f"sqlite:///{(_TMP / 'test.db').as_posix()}")
os.environ.setdefault("IAC_SEED_DEMO", "false")
os.environ.setdefault("IAC_ALLOW_ANONYMOUS_READS", "true")
os.environ.setdefault("IAC_ADMIN_KEY", "")
os.environ.setdefault("IAC_VIEWER_KEY", "")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from iac_auditor.db import init_db  # noqa: E402
from iac_auditor.main import create_app  # noqa: E402

CORPUS = ROOT / "src" / "iac_auditor" / "samples" / "corpus"


@pytest.fixture(scope="session", autouse=True)
def _database():
    init_db()


@pytest.fixture()
def client():
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def corpus_files():
    return [
        (str(path.relative_to(CORPUS)).replace("\\", "/"), path.read_text(encoding="utf-8"))
        for path in sorted(CORPUS.rglob("*"))
        if path.is_file()
    ]


@pytest.fixture()
def sample_tf():
    return (CORPUS / "main.tf").read_text(encoding="utf-8")
