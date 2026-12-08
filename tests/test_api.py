"""API integration tests (FastAPI TestClient)."""

from __future__ import annotations

import json

TERRAFORM = """
resource "aws_s3_bucket" "b" {
  bucket = "public-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""


def create_scan(client, project="test-project"):
    response = client.post(
        "/api/v1/scans",
        json={"project": project, "files": [{"path": "main.tf", "content": TERRAFORM}]},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_health_and_meta(client):
    assert client.get("/health").json()["status"] == "ok"
    meta = client.get("/api/v1/meta").json()
    assert meta["rule_count"] >= 40
    assert "terraform" in meta["supported_formats"]


def test_rule_catalogue_filters(client):
    rules = client.get("/api/v1/rules").json()
    assert len(rules) >= 40
    critical = client.get("/api/v1/rules?severity=critical").json()
    assert critical and all(r["severity"] == "critical" for r in critical)
    k8s = client.get("/api/v1/rules?format=kubernetes").json()
    assert all("kubernetes" in r["formats"] for r in k8s)


def test_create_scan_and_fetch_findings(client):
    detail = create_scan(client)
    assert detail["score"] < 100
    assert detail["findings_count"] >= 2
    assert detail["resources_count"] == 2

    page = client.get(f"/api/v1/scans/{detail['id']}/findings?severity=critical").json()
    assert page["total"] >= 1
    assert all(item["severity"] == "critical" for item in page["items"])

    search = client.get(f"/api/v1/scans/{detail['id']}/findings?search=s3").json()
    assert search["total"] >= 1


def test_scan_rejects_empty_payload(client):
    response = client.post("/api/v1/scans", json={"project": "x", "files": []})
    assert response.status_code == 422


def test_scan_rejects_path_traversal(client):
    response = client.post(
        "/api/v1/scans",
        json={"project": "x", "files": [{"path": "../../etc/passwd", "content": "x"}]},
    )
    assert response.status_code == 422


def test_reports_are_downloadable(client):
    detail = create_scan(client)
    scan_id = detail["id"]

    sarif = client.get(f"/api/v1/scans/{scan_id}/report.sarif")
    assert sarif.status_code == 200
    assert sarif.headers["content-type"].startswith("application/sarif")
    payload = json.loads(sarif.text)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"]

    markdown = client.get(f"/api/v1/scans/{scan_id}/report.md")
    assert markdown.status_code == 200
    assert "Posture score" in markdown.text or "Score" in markdown.text

    report = client.get(f"/api/v1/scans/{scan_id}/report.json")
    assert report.status_code == 200
    assert report.json()["scan"]["id"] == scan_id


def test_graph_and_compliance_endpoints(client):
    detail = create_scan(client)
    graph = client.get(f"/api/v1/scans/{detail['id']}/graph").json()
    assert graph["stats"]["nodes"] == 2
    compliance = client.get(f"/api/v1/scans/{detail['id']}/compliance").json()
    assert "SOC2" in compliance


def test_unknown_scan_returns_404(client):
    assert client.get("/api/v1/scans/sc_doesnotexist").status_code == 404
    assert client.get("/api/v1/scans/sc_doesnotexist/findings").status_code == 404


def test_sample_scan_endpoint(client):
    response = client.post("/api/v1/scans/sample")
    assert response.status_code == 201, response.text
    detail = response.json()
    assert detail["project"] == "demo-payments-platform"
    assert detail["findings_count"] > 10
    severities = {item["severity"] for item in client.get(f"/api/v1/scans/{detail['id']}/findings?limit=1000").json()["items"]}
    assert {"critical", "high"} <= severities


def test_scan_delete_and_audit_trail(client):
    detail = create_scan(client, project="to-delete")
    delete = client.delete(f"/api/v1/scans/{detail['id']}")
    assert delete.status_code == 204
    assert client.get(f"/api/v1/scans/{detail['id']}").status_code == 404

    audit = client.get("/api/v1/audit").json()
    assert any(entry["action"] in ("scan.create", "scan.delete") for entry in audit)


def test_stats_endpoint(client):
    create_scan(client, project="stats-project")
    stats = client.get("/api/v1/stats").json()
    assert stats["scans"] >= 1
    assert "critical" in stats["findings_by_severity"]


def test_list_scans_filter_by_project(client):
    create_scan(client, project="alpha")
    scans = client.get("/api/v1/scans?project=alpha").json()
    assert scans and all(scan["project"] == "alpha" for scan in scans)


def test_security_headers_present(client):
    response = client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in response.headers["content-security-policy"]


def test_static_dashboard_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "IaC Intelligence Auditor" in response.text
