"""Terraform rule behaviour: positive and negative cases."""

from __future__ import annotations

from iac_auditor.engine import run_scan
from iac_auditor.parsing.loader import parse_files


def scan(tf: str):
    return run_scan(parse_files([("main.tf", tf)]))


def rule_ids(result, resource_id=None):
    return {
        f.rule_id
        for f in result.findings
        if resource_id is None or f.resource_id == resource_id
    }


PUBLIC_BUCKET = """
resource "aws_s3_bucket" "b" {
  bucket = "b"
  acl    = "public-read"
}
"""

PRIVATE_BUCKET = """
resource "aws_s3_bucket" "b" {
  bucket = "b"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }

  versioning {
    enabled = true
  }

  lifecycle_rule {
    id      = "expire"
    enabled = true
  }

  tags = {
    owner       = "team"
    environment = "prod"
  }
}
"""


def test_public_acl_is_critical():
    result = scan(PUBLIC_BUCKET)
    findings = [f for f in result.findings if f.rule_id == "TF-001"]
    assert findings and findings[0].severity == "critical"


def test_hardened_bucket_passes_storage_rules():
    result = scan(PRIVATE_BUCKET)
    assert "TF-001" not in rule_ids(result)
    assert "TF-002" not in rule_ids(result)
    assert "TF-004" not in rule_ids(result)
    assert "TF-019" not in rule_ids(result)


def test_open_ssh_is_flagged_as_management_port():
    result = scan(
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = [f for f in result.findings if f.rule_id == "TF-005"]
    assert findings[0].severity == "critical"
    assert findings[0].evidence["exposed_ports"] == [22]


def test_open_high_port_is_high_not_critical():
    result = scan(
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 8080
            to_port     = 8080
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
    )
    findings = [f for f in result.findings if f.rule_id == "TF-005"]
    assert findings[0].severity == "high"


def test_private_cidr_is_ignored():
    result = scan(
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 22
            to_port     = 22
            cidr_blocks = ["10.0.0.0/8"]
          }
        }
        """
    )
    assert "TF-005" not in rule_ids(result)


def test_hardcoded_password_never_leaks_value():
    result = scan(
        """
        resource "aws_db_instance" "db" {
          password = "SuperSecret123!"
        }
        """
    )
    finding = next(f for f in result.findings if f.rule_id == "TF-012")
    assert "SuperSecret123!" not in str(finding.to_dict())


def test_variable_reference_is_not_a_hardcoded_secret():
    result = scan(
        """
        resource "aws_db_instance" "db" {
          password = var.db_password
        }
        """
    )
    assert "TF-012" not in rule_ids(result)


def test_wildcard_iam_policy_detected():
    result = scan(
        """
        resource "aws_iam_policy" "p" {
          policy = jsonencode({
            Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
          })
        }
        """
    )
    assert "TF-011" in rule_ids(result)


def test_unpinned_module_source():
    result = scan('module "vpc" {\n  source = "git::https://github.com/example/vpc.git"\n}\n')
    assert "TF-026" in rule_ids(result)


def test_pinned_module_source_passes():
    result = scan(
        'module "vpc" {\n  source = "git::https://github.com/example/vpc.git?ref=1a2b3c4d"\n}\n'
    )
    assert "TF-026" not in rule_ids(result)


def test_rds_public_and_unencrypted():
    result = scan(
        """
        resource "aws_db_instance" "db" {
          publicly_accessible     = true
          storage_encrypted       = false
          backup_retention_period = 0
          deletion_protection     = false
        }
        """
    )
    ids = rule_ids(result)
    assert {"TF-006", "TF-007", "TF-008", "TF-009"} <= ids


def test_rds_hardened():
    result = scan(
        """
        resource "aws_db_instance" "db" {
          publicly_accessible     = false
          storage_encrypted       = true
          backup_retention_period = 14
          deletion_protection     = true
        }
        """
    )
    assert not {"TF-006", "TF-007", "TF-008", "TF-009"} & rule_ids(result)
