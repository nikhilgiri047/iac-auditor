"""Engine, scoring and graph tests."""

from __future__ import annotations

from iac_auditor.engine import grade_for, run_scan, score_findings
from iac_auditor.graph import ResourceGraph
from iac_auditor.parsing.loader import parse_files
from iac_auditor.rules.base import Finding


def make(severity, rule_id="R-1"):
    return Finding(
        rule_id=rule_id,
        title="t",
        severity=severity,
        category="security",
        resource_id="r",
        resource_kind="k",
        source="f",
        line=1,
        message="m",
        remediation="fix",
    )


def test_grade_bands():
    assert grade_for(100) == "A"
    assert grade_for(90) == "A"
    assert grade_for(85) == "B"
    assert grade_for(72) == "C"
    assert grade_for(60) == "D"
    assert grade_for(45) == "E"
    assert grade_for(10) == "F"


def test_score_is_monotonic_and_bounded():
    assert score_findings([]) == 100.0
    one_low = score_findings([make("low")])
    one_high = score_findings([make("high")])
    one_critical = score_findings([make("critical")])
    assert 100 > one_low > one_high > one_critical >= 0
    assert one_critical > 70


def test_repeated_findings_have_diminishing_impact():
    single = 100 - score_findings([make("medium", "R-1")])
    fifth = 100 - score_findings([make("medium", "R-1") for _ in range(5)])
    assert fifth < single * 5


def test_scan_on_empty_project():
    result = run_scan(parse_files([]))
    assert result.score == 100.0
    assert result.findings == []


def test_scan_reports_summary_and_categories():
    result = run_scan(
        parse_files(
            [
                (
                    "main.tf",
                    'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
                )
            ]
        )
    )
    assert result.summary["total"] == len(result.findings)
    assert result.summary["by_severity"]["critical"] >= 1
    assert result.category_risk["security"] < 100
    assert result.grade in "ABCDEF"
    assert result.rules_evaluated > 0


def test_graph_edges_cycles_and_blast_radius():
    project = parse_files(
        [
            (
                "main.tf",
                """
                resource "aws_vpc" "main" {
                  cidr_block = "10.0.0.0/16"
                }

                resource "aws_subnet" "a" {
                  vpc_id = aws_vpc.main.id
                }

                resource "aws_instance" "web" {
                  subnet_id = aws_subnet.a.id
                }
                """,
            )
        ]
    )
    graph = ResourceGraph(project.resources)
    assert len(graph.edges) == 2
    assert graph.dependencies("aws_instance.web") == {"aws_subnet.a", "aws_vpc.main"}
    assert "aws_instance.web" in graph.dependents("aws_vpc.main")
    payload = graph.to_dict()
    assert payload["stats"]["nodes"] == 3
    assert payload["edges"]


def test_graph_resolves_kubernetes_label_selectors():
    project = parse_files(
        [
            (
                "app.yaml",
                """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: shop
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: c
          image: busybox:1.36
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: shop
spec:
  selector:
    app: api
  ports:
    - port: 80
""",
            )
        ]
    )
    graph = ResourceGraph(project.resources).to_dict()
    pairs = {(edge["source"], edge["target"]) for edge in graph["edges"]}
    assert ("Service.shop/api", "Deployment.shop/api") in pairs
    assert graph["stats"]["edges"] == len(graph["edges"])


def test_duplicate_findings_are_deduplicated():
    text = """
    resource "aws_s3_bucket" "b" {
      acl = "public-read"
    }
    """
    result = run_scan(parse_files([("main.tf", text)]))
    keys = [(f.rule_id, f.resource_id, f.message) for f in result.findings]
    assert len(keys) == len(set(keys))


def test_broken_rule_does_not_abort_scan():
    from iac_auditor.rules.base import Rule, RuleMeta

    class Exploding(Rule):
        meta = RuleMeta(
            id="TEST-999",
            title="boom",
            severity="low",
            category="security",
            description="",
            remediation="",
            formats=("terraform",),
        )

        def evaluate(self, ctx):
            raise RuntimeError("kaboom")

    project = parse_files([("main.tf", 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n')])
    result = run_scan(project, rule_subset=[Exploding()])
    assert result.summary["total"] == 0
    assert any("kaboom" in d["message"] for d in result.diagnostics)
