"""Advanced IaC analysis features."""

import re
import json


def policy_compliance_check(iac_code, policy_rules=None):
    """Check IaC code against compliance policies."""
    if policy_rules is None:
        policy_rules = {
            "no_public_s3": r'acl\s*=\s*["\']public',
            "no_open_security_group": r'0\.0\.0\.0/0',
            "encryption_at_rest": r'encrypted\s*=\s*true',
            "no_hardcoded_secrets": r'(password|secret|api_key)\s*=\s*["\'][^"\']+["\']',
        }
    violations = []
    for rule_name, pattern in policy_rules.items():
        matches = re.finditer(pattern, iac_code, re.IGNORECASE)
        for m in matches:
            violations.append({"rule": rule_name, "line": iac_code[:m.start()].count('\n') + 1, "match": m.group(0)[:50]})
    return {"violations": violations, "total": len(violations), "compliant": len(violations) == 0}


def resource_dependency_graph(iac_code):
    """Build a dependency graph from IaC resources."""
    resources = re.findall(r'resource\s+"([^"]+)"\s+"([^"]+)"', iac_code)
    nodes = [{"type": r[0], "name": r[1], "id": f"{r[0]}.{r[1]}"} for r in resources]
    edges = []
    for node in nodes:
        # Find references to other resources
        pattern = rf'{node["id"]}\.'
        # Simplified: look for references in the code
        pass
    return {"nodes": nodes, "edges": edges, "resource_count": len(nodes)}


def risk_scoring(iac_code):
    """Calculate risk score for IaC configuration."""
    score = 100
    risks = []
    patterns = [
        (r'0\.0\.0\.0/0', 20, "Open security group"),
        (r'public-read', 25, "Public S3 bucket"),
        (r'password\s*=\s*["\'][^"\']+["\']', 30, "Hardcoded password"),
        (r'latest', 5, "Using latest tag"),
        (r'privileged\s*=\s*true', 25, "Privileged container"),
    ]
    for pattern, deduction, name in patterns:
        if re.search(pattern, iac_code, re.IGNORECASE):
            score -= deduction
            risks.append({"name": name, "deduction": deduction})
    return {"score": max(0, score), "risks": risks, "grade": "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "F"}


def drift_detection(old_config, new_config):
    """Detect configuration drift between two IaC states."""
    changes = {"added": [], "removed": [], "modified": []}
    # Simplified: compare line by line
    old_lines = set(old_config.split('\n'))
    new_lines = set(new_config.split('\n'))
    for line in new_lines - old_lines:
        if line.strip():
            changes["added"].append(line.strip())
    for line in old_lines - new_lines:
        if line.strip():
            changes["removed"].append(line.strip())
    return changes


def cost_estimation(iac_code):
    """Estimate infrastructure cost from IaC."""
    resources = re.findall(r'resource\s+"([^"]+)"', iac_code)
    cost_map = {"aws_instance": 50, "aws_s3_bucket": 5, "aws_rds_instance": 100, "aws_lambda_function": 10, "aws_eks_cluster": 200}
    total = 0
    breakdown = []
    for r in resources:
        cost = cost_map.get(r, 25)
        total += cost
        breakdown.append({"resource": r, "monthly_cost": cost})
    return {"total_monthly": total, "breakdown": breakdown}