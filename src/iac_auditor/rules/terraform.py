"""Terraform rules: AWS/Azure/GCP resource hardening, reliability and cost.

Every rule is provider-prefix agnostic: ``aws_s3_bucket`` matches the suffix
``s3_bucket`` so the same logic applies to forks and aliased providers.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

from ..parsing.loader import Resource
from .base import (
    Issue,
    ResourceRule,
    RuleMeta,
    ScanContext,
    as_dict,
    as_list,
    is_true,
    kind_matches,
    numeric,
    register,
)

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
SECRET_NAME_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api_?key|private_?key|access_?key|auth_?key)$"
)
SECRET_LITERAL_RE = re.compile(r"(?i)(password|passwd|secret|token|api_?key|private_?key)")


def _cidrs(block: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_block"):
        out.extend(str(c) for c in as_list(block.get(key)) if c is not None)
    return out


def _port_span(block: Dict[str, Any]) -> tuple:
    start = numeric(block.get("from_port"))
    end = numeric(block.get("to_port"))
    if start is None and end is None:
        # AWS-style "all traffic" or provider-specific port strings.
        raw = str(block.get("port") or block.get("ports") or "")
        if raw in ("", "-1", "all"):
            return (-1.0, -1.0)
        if "-" in raw:
            a, _, b = raw.partition("-")
            return (numeric(a) or 0.0, numeric(b) or 0.0)
        value = numeric(raw)
        return (value if value is not None else 0.0, value if value is not None else 0.0)
    if start is None:
        start = 0.0
    if end is None:
        end = start
    if start == 0 and end == 0:
        return (-1.0, -1.0)
    return (start, end)


def _contains(span: tuple, port: float) -> bool:
    low, high = span
    if low == -1 and high == -1:
        return True
    return low <= port <= high


REFERENCE_CHAIN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_\-]+(\[[^\]]*\])?)+")
CALL_EXPRESSION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\(.*\)$", re.DOTALL)


def _is_literal_secret(value: Any) -> bool:
    """True when the value is a hard-coded string rather than a reference."""
    if not isinstance(value, str) or not value:
        return False
    text = value.strip()
    if len(text) < 3 or text.startswith("${"):
        return False
    # var.db_password, local.x, data.aws_secretsmanager_secret.db.arn, ...
    if REFERENCE_CHAIN_RE.fullmatch(text):
        return False
    # jsonencode({...}), file("..."), random_password.x.result
    if CALL_EXPRESSION_RE.fullmatch(text):
        return False
    return True


def _tags(resource: Resource) -> Dict[str, Any]:
    tags = resource.attributes.get("tags")
    if isinstance(tags, dict):
        return tags
    return as_dict(tags)


class S3PublicAcl(ResourceRule):
    meta = RuleMeta(
        id="TF-001",
        title="S3 bucket allows public access via ACL",
        severity="critical",
        category="security",
        description="Bucket ACLs such as public-read or public-read-write expose every object to the internet.",
        remediation="Remove the public ACL and enable all four S3 Block Public Access settings on the bucket and account.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.1.5", "SOC2:CC6.1", "ISO27001:A.8.2", "NIST-800-53:AC-3"),
        tags=("storage", "exposure"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "s3_bucket") or kind_matches(
            resource.kind, "storage_bucket", "storage_bucket_acl"
        )

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        acl = str(resource.attributes.get("acl") or "").lower()
        if acl in ("public-read", "public-read-write", "authenticated-read"):
            yield Issue(
                message=f"bucket ACL is '{acl}'",
                evidence={"acl": acl},
            )
        policy = resource.attributes.get("policy")
        if isinstance(policy, str) and '"Effect"' in policy and '"*"' in policy and '"Principal"' in policy:
            yield Issue(
                message="bucket policy grants public principal access",
                evidence={"attribute": "policy"},
            )


class S3Encryption(ResourceRule):
    meta = RuleMeta(
        id="TF-002",
        title="S3 bucket without default encryption",
        severity="high",
        category="security",
        description="Objects stored without server-side encryption are readable by anyone who gains raw access to the storage layer.",
        remediation="Add a server_side_encryption_configuration block using AES256 or aws:kms with a customer managed key.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.1.1", "SOC2:CC6.7", "ISO27001:A.10.1"),
        tags=("storage", "encryption"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "s3_bucket")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not resource.attributes.get("server_side_encryption_configuration"):
            yield Issue(
                message="no server_side_encryption_configuration block found",
                evidence={"present": False},
            )


class S3PublicAccessBlock(ResourceRule):
    meta = RuleMeta(
        id="TF-003",
        title="S3 public access block missing or disabled",
        severity="high",
        category="security",
        description="Without all Block Public Access flags, a single misconfigured ACL or policy can expose the bucket.",
        remediation="Set block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets to true.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.1.4", "SOC2:CC6.1"),
        tags=("storage", "exposure"),
    )

    FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "s3_bucket_public_access_block")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        disabled = [flag for flag in self.FLAGS if not is_true(resource.attributes.get(flag))]
        if disabled:
            yield Issue(
                message="public access block flags disabled: " + ", ".join(disabled),
                evidence={"disabled_flags": disabled},
            )


class S3Versioning(ResourceRule):
    meta = RuleMeta(
        id="TF-004",
        title="S3 bucket versioning not enabled",
        severity="medium",
        category="reliability",
        description="Without versioning, overwritten or deleted objects cannot be recovered after an accidental or malicious change.",
        remediation="Enable versioning on the bucket and pair it with a lifecycle rule to expire non-current versions.",
        formats=("terraform",),
        controls=("SOC2:A1.3",),
        tags=("storage", "backup"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "s3_bucket") or kind_matches(
            resource.kind, "s3_bucket_versioning"
        )

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if kind_matches(resource.kind, "s3_bucket_versioning"):
            config = as_dict(resource.attributes.get("versioning_configuration"))
            if str(config.get("status", "")).lower() != "enabled":
                yield Issue(message="versioning_configuration status is not Enabled", evidence=dict(config))
            return
        versioning = resource.attributes.get("versioning")
        if not versioning:
            yield Issue(message="versioning block absent", evidence={"present": False})
        elif isinstance(versioning, list):
            enabled = any(is_true(as_dict(v).get("enabled")) for v in versioning)
            if not enabled:
                yield Issue(message="versioning block present but not enabled", evidence={"enabled": False})


class SecurityGroupOpenIngress(ResourceRule):
    meta = RuleMeta(
        id="TF-005",
        title="Security group open to the internet",
        severity="critical",
        category="security",
        description="Ingress rules allowing 0.0.0.0/0 expose services to the entire internet; management ports are exploited continuously.",
        remediation="Restrict ingress to known CIDR ranges or a bastion/VPN, and expose public traffic only through a load balancer.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:5.2", "SOC2:CC6.6", "ISO27001:A.13.1", "NIST-800-53:SC-7"),
        tags=("network", "exposure"),
    )

    MANAGEMENT_PORTS = (22.0, 3389.0, 3306.0, 5432.0, 6379.0, 27017.0, 9200.0, 2375.0)

    def applies(self, resource: Resource) -> bool:
        return kind_matches(
            resource.kind,
            "security_group",
            "security_group_rule",
            "network_security_rule",
            "network_security_group",
            "firewall_rule",
        )

    def _ingress_blocks(self, resource: Resource) -> List[Dict[str, Any]]:
        blocks: List[Dict[str, Any]] = []
        for key in ("ingress", "inbound", "rule"):
            for item in as_list(resource.attributes.get(key)):
                if isinstance(item, dict):
                    blocks.append(item)
        if "from_port" in resource.attributes or "cidr_blocks" in resource.attributes:
            blocks.append(dict(resource.attributes))
        return blocks

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for block in self._ingress_blocks(resource):
            if str(block.get("type", "")).lower() == "egress":
                continue
            open_cidrs = [c for c in _cidrs(block) if c in OPEN_CIDRS]
            if not open_cidrs:
                continue
            span = _port_span(block)
            exposed = [port for port in self.MANAGEMENT_PORTS if _contains(span, port)]
            if exposed:
                yield Issue(
                    message="management port reachable from the internet: " + ", ".join(str(int(p)) for p in exposed),
                    evidence={
                        "cidr_blocks": open_cidrs,
                        "from_port": span[0],
                        "to_port": span[1],
                        "exposed_ports": [int(p) for p in exposed],
                    },
                    severity="critical",
                )
            else:
                yield Issue(
                    message="ingress rule allows all addresses",
                    evidence={
                        "cidr_blocks": open_cidrs,
                        "from_port": span[0],
                        "to_port": span[1],
                    },
                    severity="high",
                )


class RdsPublic(ResourceRule):
    meta = RuleMeta(
        id="TF-006",
        title="Database instance is publicly accessible",
        severity="critical",
        category="security",
        description="A publicly accessible managed database is reachable from the internet and is a common breach vector.",
        remediation="Set publicly_accessible = false and place the database in private subnets.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.3.2", "SOC2:CC6.6", "ISO27001:A.13.1"),
        tags=("database", "exposure"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(
            resource.kind,
            "db_instance",
            "rds_cluster",
            "db_cluster",
            "sql_database_instance",
            "sql_server",
        )

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if is_true(resource.attributes.get("publicly_accessible")):
            yield Issue(message="publicly_accessible = true", evidence={"publicly_accessible": True})
        if str(resource.attributes.get("public_network_access_enabled", "")).lower() == "true":
            yield Issue(
                message="public_network_access_enabled = true",
                evidence={"public_network_access_enabled": True},
            )


class RdsEncryption(ResourceRule):
    meta = RuleMeta(
        id="TF-007",
        title="Database storage is not encrypted",
        severity="high",
        category="security",
        description="Unencrypted database volumes and backups leak data if the underlying storage is compromised.",
        remediation="Set storage_encrypted = true (or a KMS key) for all database instances and clusters.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.3.1", "SOC2:CC6.7", "ISO27001:A.10.1"),
        tags=("database", "encryption"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(
            resource.kind, "db_instance", "rds_cluster", "db_cluster", "sql_database_instance"
        )

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for key in ("storage_encrypted", "encrypted", "kms_key_id"):
            if key in resource.attributes:
                value = resource.attributes[key]
                if key == "kms_key_id" and value:
                    return
                if is_true(value):
                    return
        yield Issue(
            message="no storage encryption attribute is enabled",
            evidence={"storage_encrypted": resource.attributes.get("storage_encrypted", "absent")},
        )


class RdsBackups(ResourceRule):
    meta = RuleMeta(
        id="TF-008",
        title="Database backups disabled",
        severity="high",
        category="reliability",
        description="A backup_retention_period of 0 means there is no point-in-time recovery after data loss.",
        remediation="Set backup_retention_period to at least 7 days and enable copy_tags_to_snapshot.",
        formats=("terraform",),
        controls=("SOC2:A1.3", "ISO27001:A.12.3"),
        tags=("database", "backup"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "db_instance", "rds_cluster", "db_cluster")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        value = resource.attributes.get("backup_retention_period")
        if value is None:
            yield Issue(message="backup_retention_period is not set (defaults to 0)", evidence={"value": None})
            return
        period = numeric(value)
        if period is not None and period <= 0:
            yield Issue(message="backup_retention_period is 0", evidence={"value": str(value)})


class RdsDeletionProtection(ResourceRule):
    meta = RuleMeta(
        id="TF-009",
        title="Database deletion protection disabled",
        severity="medium",
        category="reliability",
        description="Without deletion protection a mistaken apply or console action can destroy production data.",
        remediation="Set deletion_protection = true on production database instances and clusters.",
        formats=("terraform",),
        controls=("SOC2:A1.2",),
        tags=("database",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "db_instance", "rds_cluster", "db_cluster")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not is_true(resource.attributes.get("deletion_protection")):
            yield Issue(message="deletion_protection is not true", evidence={"value": resource.attributes.get("deletion_protection", "absent")})


class EbsUnencrypted(ResourceRule):
    meta = RuleMeta(
        id="TF-010",
        title="EBS volume is not encrypted",
        severity="high",
        category="security",
        description="Unencrypted block storage exposes snapshots and volumes to offline data theft.",
        remediation="Set encrypted = true (or apply an account-level EBS encryption default).",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.2.1", "SOC2:CC6.7"),
        tags=("storage", "encryption"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "ebs_volume", "volume", "disk")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not is_true(resource.attributes.get("encrypted")):
            yield Issue(message="encrypted is not true", evidence={"encrypted": resource.attributes.get("encrypted", "absent")})


class IamWildcardPolicy(ResourceRule):
    meta = RuleMeta(
        id="TF-011",
        title="IAM policy grants wildcard permissions",
        severity="critical",
        category="security",
        description="A policy with Action '*'\u200b and Resource '*'\u200b gives full account access; a compromised principal can read, delete and exfiltrate everything.",
        remediation="Replace wildcards with the specific actions and resource ARNs the workload needs, and add conditions.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:1.16", "SOC2:CC6.3", "ISO27001:A.9.2", "NIST-800-53:AC-6"),
        tags=("iam", "least-privilege"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "iam_policy", "iam_role_policy", "iam_policy_document")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        raw = resource.raw or str(resource.attributes)
        statements = resource.attributes.get("statement")
        candidates: List[Dict[str, Any]] = []
        for item in as_list(statements):
            if isinstance(item, dict):
                candidates.append(item)
        if not candidates:
            # jsonencode({...}) / file("policy.json") style policies stay as raw text.
            policy = resource.attributes.get("policy")
            text = policy if isinstance(policy, str) else raw
            if re.search(r"\bStatement\b", text or ""):
                candidates.append({"raw": text})
        for stmt in candidates:
            if isinstance(stmt.get("0"), dict):  # pragma: no cover - defensive
                stmt = stmt["0"]
            if "raw" in stmt:
                # Covers both JSON ("Action": "*") and HCL (Action = "*") forms.
                wildcard_action = re.search(r'Action"?\s*[=:]\s*\[?\s*"\*"', raw)
                wildcard_resource = re.search(r'Resource"?\s*[=:]\s*\[?\s*"\*"', raw)
                if wildcard_action and wildcard_resource:
                    yield Issue(
                        message="statement allows Action '*' on Resource '*'",
                        evidence={"attribute": "policy"},
                    )
                continue
            actions = [str(a) for a in as_list(stmt.get("actions") or stmt.get("action"))]
            resources = [str(r) for r in as_list(stmt.get("resources") or stmt.get("resource"))]
            if "*" in actions and "*" in resources:
                yield Issue(
                    message="statement allows Action '*' on Resource '*' with effect Allow",
                    evidence={"actions": actions, "resources": resources},
                )
            elif "*" in actions:
                yield Issue(
                    message="statement allows every action on a resource",
                    evidence={"actions": actions, "resources": resources},
                    severity="high",
                )


class HardcodedSecret(ResourceRule):
    meta = RuleMeta(
        id="TF-012",
        title="Hard-coded credential in configuration",
        severity="critical",
        category="security",
        description="Passwords and keys committed to version control persist in git history and are readable by everyone with repository access.",
        remediation="Read the value from a secrets manager or environment variable (e.g. var.db_password with a sensitive variable, or AWS Secrets Manager).",
        formats=("terraform",),
        controls=("SOC2:CC6.1", "ISO27001:A.9.4", "NIST-800-53:IA-5"),
        tags=("secrets", "exposure"),
    )

    def applies(self, resource: Resource) -> bool:
        return bool(resource.attributes)

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for name, value in resource.attributes.items():
            if not isinstance(name, str) or not SECRET_NAME_RE.search(name):
                continue
            if _is_literal_secret(value):
                # Never echo the secret itself into findings or logs.
                yield Issue(
                    message=f"attribute '{name}' contains a literal credential",
                    evidence={"attribute": name, "length": len(str(value))},
                )


class KmsRotation(ResourceRule):
    meta = RuleMeta(
        id="TF-013",
        title="KMS key rotation disabled",
        severity="medium",
        category="compliance",
        description="Keys that never rotate increase the blast radius of a single key compromise.",
        remediation="Set enable_key_rotation = true on every customer managed KMS key.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:3.6", "SOC2:CC6.1"),
        tags=("encryption",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "kms_key", "key_vault_key")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not is_true(resource.attributes.get("enable_key_rotation")):
            yield Issue(message="enable_key_rotation is not true", evidence={"value": resource.attributes.get("enable_key_rotation", "absent")})


class CloudTrailConfig(ResourceRule):
    meta = RuleMeta(
        id="TF-014",
        title="CloudTrail is not multi-region with log validation",
        severity="high",
        category="compliance",
        description="Non multi-region trails and missing log-file validation leave API activity unaudited and tamperable.",
        remediation="Set is_multi_region_trail = true and enable_log_file_validation = true, delivering to an encrypted, access-logged bucket.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:3.1", "SOC2:CC7.2", "ISO27001:A.12.4", "NIST-800-53:AU-2"),
        tags=("audit",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "cloudtrail")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not is_true(resource.attributes.get("is_multi_region_trail")):
            yield Issue(message="is_multi_region_trail is not true", evidence={"is_multi_region_trail": resource.attributes.get("is_multi_region_trail", "absent")})
        if not is_true(resource.attributes.get("enable_log_file_validation")):
            yield Issue(message="enable_log_file_validation is not true", evidence={"enable_log_file_validation": resource.attributes.get("enable_log_file_validation", "absent")})


class Ec2PublicIp(ResourceRule):
    meta = RuleMeta(
        id="TF-015",
        title="Compute instance receives a public IP",
        severity="medium",
        category="security",
        description="Instances with public addresses are directly scannable from the internet and bypass network segmentation.",
        remediation="Set associate_public_ip_address = false and route outbound traffic through a NAT gateway.",
        formats=("terraform",),
        controls=("SOC2:CC6.6", "ISO27001:A.13.1"),
        tags=("network", "exposure"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "instance", "vm", "virtual_machine")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if is_true(resource.attributes.get("associate_public_ip_address")):
            yield Issue(message="associate_public_ip_address = true", evidence={"value": True})


class Ec2DetailedMonitoring(ResourceRule):
    meta = RuleMeta(
        id="TF-016",
        title="EC2 instance monitoring not enabled",
        severity="low",
        category="reliability",
        description="Basic monitoring gives 5-minute metrics, which is too coarse to detect short CPU, network or status-check incidents.",
        remediation="Set monitoring = true so detailed 1-minute CloudWatch metrics are collected.",
        formats=("terraform",),
        controls=("SOC2:A1.2",),
        tags=("observability",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "instance") and resource.provider == "terraform"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not is_true(resource.attributes.get("monitoring")):
            yield Issue(message="monitoring is not true", evidence={"monitoring": resource.attributes.get("monitoring", "absent")})


class Ec2SmallInstance(ResourceRule):
    meta = RuleMeta(
        id="TF-017",
        title="Oversized instance type for a non-production workload",
        severity="info",
        category="cost",
        description="Very large instance families cost 8-16x more than t3/m5 equivalents and are frequently over-provisioned.",
        remediation="Right-size with usage data, prefer Graviton (m7g/c7g) instances, and use Savings Plans for steady load.",
        formats=("terraform",),
        controls=(),
        tags=("cost",),
    )

    OVERSIZED = re.compile(r"^(x1|x2|c5n?\.(?:18|24)xlarge|m5n?\.24xlarge|r5\.24xlarge|p3\.|p4)")

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "instance")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        instance_type = str(resource.attributes.get("instance_type") or "")
        if instance_type and self.OVERSIZED.match(instance_type):
            yield Issue(message=f"instance_type {instance_type} is in the largest family tier", evidence={"instance_type": instance_type})


class MissingTags(ResourceRule):
    meta = RuleMeta(
        id="TF-018",
        title="Resource is missing ownership and environment tags",
        severity="low",
        category="compliance",
        description="Untagged resources cannot be attributed to an owner or environment, which blocks cost allocation and incident routing.",
        remediation="Apply the organisation's required tags (owner, environment, project, cost-center) via provider default_tags.",
        formats=("terraform",),
        controls=("SOC2:CC8.1",),
        tags=("governance",),
    )

    REQUIRED = ("owner", "environment")

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "terraform" and resource.kind != "module" and "tags" in resource.attributes

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        tags = {str(k).lower() for k in _tags(resource)}
        missing = [key for key in self.REQUIRED if key not in tags]
        if missing:
            yield Issue(
                message="missing required tags: " + ", ".join(missing),
                evidence={"missing": missing, "present": sorted(tags)},
            )


class S3Lifecycle(ResourceRule):
    meta = RuleMeta(
        id="TF-019",
        title="S3 bucket has no lifecycle policy",
        severity="low",
        category="cost",
        description="Buckets without lifecycle rules accumulate old versions and incomplete multipart uploads indefinitely.",
        remediation="Add a lifecycle_rule that aborts incomplete multipart uploads and expires non-current versions.",
        formats=("terraform",),
        controls=(),
        tags=("cost", "storage"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "s3_bucket")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        rules = as_list(resource.attributes.get("lifecycle_rule"))
        if not rules:
            yield Issue(message="no lifecycle_rule configured", evidence={"lifecycle_rules": 0})


class DynamoDbProvisioned(ResourceRule):
    meta = RuleMeta(
        id="TF-020",
        title="DynamoDB table uses provisioned capacity without autoscaling",
        severity="low",
        category="cost",
        description="Fixed provisioned capacity over-pays during idle periods and throttles during spikes.",
        remediation="Use billing_mode = PAY_PER_REQUEST, or attach an appautoscaling target to the table.",
        formats=("terraform",),
        controls=(),
        tags=("cost", "database"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "dynamodb_table")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        billing = str(resource.attributes.get("billing_mode") or "").upper()
        if billing == "PROVISIONED" or ("read_capacity" in resource.attributes and not billing):
            yield Issue(
                message="provisioned capacity with no autoscaling configuration",
                evidence={"billing_mode": billing or "PROVISIONED"},
            )


class EcrScanOnPush(ResourceRule):
    meta = RuleMeta(
        id="TF-021",
        title="ECR repository does not scan images on push",
        severity="medium",
        category="security",
        description="Vulnerable base layers are only discovered if image scanning is enabled on the repository.",
        remediation="Set image_scanning_configuration { scan_on_push = true } and enable enhanced scanning in production.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:5.1",),
        tags=("supply-chain",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "ecr_repository")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        config = as_list(resource.attributes.get("image_scanning_configuration"))
        enabled = any(is_true(as_dict(item).get("scan_on_push")) for item in config)
        if not enabled:
            yield Issue(message="scan_on_push is not enabled", evidence={"present": bool(config)})


class CacheEncryption(ResourceRule):
    meta = RuleMeta(
        id="TF-022",
        title="Cache cluster is not encrypted at rest",
        severity="medium",
        category="security",
        description="Cached session and customer data sits unencrypted on shared infrastructure.",
        remediation="Set at_rest_encryption_enabled = true and transit_encryption_enabled = true.",
        formats=("terraform",),
        controls=("SOC2:CC6.7",),
        tags=("encryption",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(
            resource.kind, "elasticache_cluster", "elasticache_replication_group", "redis_cache", "redis"
        )

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not is_true(resource.attributes.get("at_rest_encryption_enabled")):
            yield Issue(message="at_rest_encryption_enabled is not true", evidence={"value": resource.attributes.get("at_rest_encryption_enabled", "absent")})


class LoadBalancerTls(ResourceRule):
    meta = RuleMeta(
        id="TF-023",
        title="Load balancer listener accepts unencrypted HTTP",
        severity="high",
        category="security",
        description="Plain HTTP listeners transmit credentials and session tokens in clear text.",
        remediation="Redirect port 80 to 443 and terminate TLS with an ACM certificate.",
        formats=("terraform",),
        controls=("SOC2:CC6.7", "ISO27001:A.14.1"),
        tags=("network", "tls"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "lb_listener", "alb_listener", "listener")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        protocol = str(resource.attributes.get("protocol") or "").upper()
        if protocol == "HTTP" and numeric(resource.attributes.get("port")) == 80:
            yield Issue(message="HTTP listener on port 80 with no TLS", evidence={"protocol": protocol})


class PublicDbSnapshot(ResourceRule):
    meta = RuleMeta(
        id="TF-024",
        title="Database snapshot is shared publicly",
        severity="critical",
        category="security",
        description="Public snapshots can be restored by any AWS account, exposing the full dataset.",
        remediation="Remove public snapshot permissions (ModifyDBSnapshotAttribute) and audit snapshot sharing.",
        formats=("terraform",),
        controls=("CIS-AWS-1.5:2.3.3", "SOC2:CC6.1"),
        tags=("database", "exposure"),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "db_snapshot", "db_cluster_snapshot")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if "all" in [str(x).lower() for x in as_list(resource.attributes.get("shared_accounts"))]:
            yield Issue(message="snapshot shared with all accounts", evidence={"shared_accounts": ["all"]})


class RouteTableOpen(ResourceRule):
    meta = RuleMeta(
        id="TF-025",
        title="Route table sends all traffic to the internet gateway",
        severity="low",
        category="security",
        description="Default routes to an internet gateway on private subnets break the intended network segmentation.",
        remediation="Use a NAT gateway for egress from private subnets and keep the IGW route on public subnets only.",
        formats=("terraform",),
        controls=("SOC2:CC6.6",),
        tags=("network",),
    )

    def applies(self, resource: Resource) -> bool:
        return kind_matches(resource.kind, "route")

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        cidr = str(resource.attributes.get("destination_cidr_block") or "")
        gateway = str(resource.attributes.get("gateway_id") or "")
        if cidr == "0.0.0.0/0" and "igw" in gateway:
            yield Issue(message="0.0.0.0/0 routed to an internet gateway", evidence={"gateway_id": gateway})


class TerraformModulePinned(ResourceRule):
    meta = RuleMeta(
        id="TF-026",
        title="Terraform module source is not pinned",
        severity="medium",
        category="compliance",
        description="Unpinned module sources pull whatever code was last pushed, breaking reproducibility and allowing supply-chain tampering.",
        remediation="Pin module sources to an exact git tag or a version constraint, and add a committed .terraform.lock.hcl.",
        formats=("terraform",),
        controls=("SOC2:CC8.1", "ISO27001:A.14.2"),
        tags=("supply-chain",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind == "module"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        source = str(resource.attributes.get("source") or "")
        version = resource.attributes.get("version")
        if not source:
            yield Issue(message="module has no source", evidence={})
            return
        pinned_ref = re.search(r"\?ref=[0-9a-f]{7,40}", source) or re.search(r"//[^/]*@v?\d+\.\d+", source)
        if source.startswith("git::") or source.startswith("github.com") or "git@" in source:
            if not pinned_ref:
                yield Issue(message="git module source has no pinned ref", evidence={"source": source})
        elif not version and not source.startswith(("./", "../")):
            yield Issue(message="registry module has no version constraint", evidence={"source": source})


for rule in (
    S3PublicAcl(),
    S3Encryption(),
    S3PublicAccessBlock(),
    S3Versioning(),
    SecurityGroupOpenIngress(),
    RdsPublic(),
    RdsEncryption(),
    RdsBackups(),
    RdsDeletionProtection(),
    EbsUnencrypted(),
    IamWildcardPolicy(),
    HardcodedSecret(),
    KmsRotation(),
    CloudTrailConfig(),
    Ec2PublicIp(),
    Ec2DetailedMonitoring(),
    Ec2SmallInstance(),
    MissingTags(),
    S3Lifecycle(),
    DynamoDbProvisioned(),
    EcrScanOnPush(),
    CacheEncryption(),
    LoadBalancerTls(),
    PublicDbSnapshot(),
    RouteTableOpen(),
    TerraformModulePinned(),
):
    register(rule)
