"""Kubernetes rule behaviour."""

from __future__ import annotations

from iac_auditor.engine import run_scan
from iac_auditor.parsing.loader import parse_files

PRIVILEGED = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 1
  selector:
    matchLabels:
      app: api
  template:
    spec:
      containers:
        - name: api
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
          env:
            - name: DB_PASSWORD
              value: hunter2
"""

HARDENED = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: payments
spec:
  replicas: 3
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: registry.example.com/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 512Mi
          readinessProbe:
            httpGet:
              path: /health
              port: 8080
          livenessProbe:
            httpGet:
              path: /health
              port: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: payments
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: api
  namespace: payments
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: api
"""


def scan(text: str, path: str = "app.yaml"):
    return run_scan(parse_files([(path, text)]))


def ids(result):
    return {f.rule_id for f in result.findings}


def test_privileged_container_is_critical():
    result = scan(PRIVILEGED)
    privileged = [f for f in result.findings if f.rule_id == "K8S-001"]
    assert privileged and privileged[0].severity == "critical"


def test_plaintext_secret_flagged_without_value():
    result = scan(PRIVILEGED)
    finding = next(f for f in result.findings if f.rule_id == "K8S-009")
    assert "hunter2" not in str(finding.to_dict())


def test_hardened_workload_passes_security_rules():
    result = scan(HARDENED)
    assert not {"K8S-001", "K8S-002", "K8S-003", "K8S-005", "K8S-008", "K8S-011", "K8S-015"} & ids(result)


def test_missing_limits_and_requests():
    result = scan(PRIVILEGED)
    assert "K8S-006" in ids(result)
    assert "K8S-007" in ids(result)


def test_network_policy_project_rule():
    without = scan(PRIVILEGED)
    assert "K8S-017" in ids(without)
    with_policy = scan(HARDENED)
    assert "K8S-017" not in ids(with_policy)


def test_pdb_rule_skipped_with_budget():
    result = scan(HARDENED)
    assert "K8S-018" not in ids(result)


def test_host_path_and_host_network():
    result = scan(
        """
        apiVersion: v1
        kind: Pod
        metadata:
          name: p
        spec:
          hostNetwork: true
          containers:
            - name: c
              image: busybox:1.36
              volumeMounts:
                - name: sock
                  mountPath: /sock
          volumes:
            - name: sock
              hostPath:
                path: /var/run/docker.sock
        """
    )
    found = ids(result)
    assert {"K8S-004", "K8S-005"} <= found


def test_secret_refs_create_graph_edges():
    project = parse_files(
        [
            (
                "app.yaml",
                """
apiVersion: v1
kind: Pod
metadata:
  name: p
  namespace: shop
spec:
  containers:
    - name: c
      image: busybox:1.36
      env:
        - name: TOKEN
          valueFrom:
            secretKeyRef:
              name: app-secrets
              key: token
""",
            )
        ]
    )
    pod = next(r for r in project.resources if r.kind == "Pod")
    assert "Secret.shop/app-secrets" in pod.refs


def test_malformed_yaml_reports_diagnostic():
    project = parse_files([("bad.yaml", "kind: [unclosed")])
    assert project.diagnostics and project.diagnostics[0]["severity"] == "error"
