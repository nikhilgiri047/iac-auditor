"""CLI exit-code and output tests."""

from __future__ import annotations

import json

from iac_auditor.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def _write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


INSECURE = """resource "aws_s3_bucket" "b" {
  acl = "public-read"
}
"""

SECURE = """resource "aws_s3_bucket" "b" {
  acl = "private"

  server_side_encryption_configuration {
    rule {}
  }

  versioning {
    enabled = true
  }

  lifecycle_rule {
    enabled = true
  }

  tags = {
    owner       = "team"
    environment = "prod"
  }
}
"""


def test_scan_reports_findings_and_fails_gate(tmp_path, capsys):
    _write(tmp_path, "main.tf", INSECURE)
    code = main(["scan", str(tmp_path), "--fail-on", "critical", "--no-color"])
    assert code == EXIT_FINDINGS
    assert "TF-001" in capsys.readouterr().out


def test_secure_config_passes_gate(tmp_path):
    _write(tmp_path, "main.tf", SECURE)
    assert main(["scan", str(tmp_path), "--fail-on", "critical", "--no-color"]) == EXIT_OK


def test_json_output_is_machine_readable(tmp_path, capsys):
    _write(tmp_path, "main.tf", INSECURE)
    main(["scan", str(tmp_path), "--format", "json", "--no-color"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] < 100
    assert payload["findings"][0]["rule_id"].startswith("TF-")


def test_sarif_output(tmp_path, capsys):
    _write(tmp_path, "main.tf", INSECURE)
    main(["scan", str(tmp_path), "--format", "sarif", "--no-color"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"


def test_output_file_written(tmp_path):
    _write(tmp_path, "main.tf", INSECURE)
    target = tmp_path / "report.md"
    main(["scan", str(tmp_path), "--format", "markdown", "--output", str(target), "--no-color"])
    assert target.exists() and "Infrastructure posture report" in target.read_text(encoding="utf-8")


def test_missing_path_returns_error():
    assert main(["scan", "definitely-missing-path", "--no-color"]) == EXIT_ERROR


def test_rules_command_lists_catalogue(capsys):
    assert main(["rules"]) == EXIT_OK
    assert "TF-001" in capsys.readouterr().out


def test_min_score_gate(tmp_path):
    _write(tmp_path, "main.tf", INSECURE)
    assert main(["scan", str(tmp_path), "--min-score", "99", "--no-color"]) == EXIT_FINDINGS
