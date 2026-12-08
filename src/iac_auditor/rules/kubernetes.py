"""Kubernetes workload, pod-security and cluster-hygiene rules."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable

from ..parsing import containers_of, pod_spec_of
from ..parsing.loader import Resource
from .base import (
    Issue,
    ProjectRule,
    ResourceRule,
    RuleMeta,
    ScanContext,
    as_dict,
    is_true,
    numeric,
    register,
)

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "Pod"}
SECRET_ENV_RE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)")
K8S = ("kubernetes",)


def _container_name(container: Dict[str, Any]) -> str:
    return str(container.get("name") or "unnamed")


def _images(container: Dict[str, Any]) -> str:
    return str(container.get("image") or "")


class PrivilegedContainer(ResourceRule):
    meta = RuleMeta(
        id="K8S-001",
        title="Container runs in privileged mode",
        severity="critical",
        category="security",
        description="A privileged container has all host capabilities and devices, which is equivalent to root on the node.",
        remediation="Remove privileged: true and grant only the specific capabilities the workload requires.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.1", "SOC2:CC6.1", "NIST-800-53:AC-6"),
        tags=("pod-security",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            security = as_dict(as_dict(container.get("securityContext")))
            if is_true(security.get("privileged")):
                yield Issue(
                    message=f"container '{_container_name(container)}' is privileged",
                    evidence={"container": _container_name(container)},
                )


class PrivilegeEscalation(ResourceRule):
    meta = RuleMeta(
        id="K8S-002",
        title="Container allows privilege escalation",
        severity="high",
        category="security",
        description="Without allowPrivilegeEscalation: false, setuid binaries inside the container can gain extra privileges.",
        remediation="Set securityContext.allowPrivilegeEscalation = false on every container.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.5", "SOC2:CC6.1"),
        tags=("pod-security",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            security = as_dict(container.get("securityContext"))
            if security.get("allowPrivilegeEscalation") is not False:
                yield Issue(
                    message=f"container '{_container_name(container)}' does not set allowPrivilegeEscalation: false",
                    evidence={"container": _container_name(container), "value": security.get("allowPrivilegeEscalation")},
                )


class RunsAsRoot(ResourceRule):
    meta = RuleMeta(
        id="K8S-003",
        title="Pod may run as root",
        severity="high",
        category="security",
        description="Containers running as UID 0 can modify mounted volumes and, combined with other misconfigurations, escape to the host.",
        remediation="Set spec.securityContext.runAsNonRoot: true with a non-zero runAsUser, and enforce it with a Pod Security Admission label.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.6", "SOC2:CC6.1", "ISO27001:A.9.2"),
        tags=("pod-security",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        pod_security = as_dict((pod_spec_of(resource.attributes) or {}).get("securityContext"))
        if is_true(pod_security.get("runAsNonRoot")):
            return
        for container in containers_of(resource.attributes):
            security = as_dict(container.get("securityContext"))
            if is_true(security.get("runAsNonRoot")):
                continue
            user = security.get("runAsUser")
            if user is not None and numeric(user) not in (None, 0):
                continue
            yield Issue(
                message=f"container '{_container_name(container)}' may run as root",
                evidence={"container": _container_name(container), "runAsUser": user},
            )


class HostPathVolume(ResourceRule):
    meta = RuleMeta(
        id="K8S-004",
        title="Pod mounts a hostPath volume",
        severity="high",
        category="security",
        description="hostPath mounts expose node filesystems, including kubelet credentials and other tenants' data.",
        remediation="Use PersistentVolumes, ConfigMaps or Secrets instead of hostPath; if unavoidable, restrict with a readOnly mount and admission policy.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.9", "SOC2:CC6.6"),
        tags=("pod-security", "filesystem"),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for volume in (pod_spec_of(resource.attributes) or {}).get("volumes") or []:
            host_path = as_dict(volume.get("hostPath"))
            if host_path:
                yield Issue(
                    message=f"volume '{volume.get('name')}' mounts host path {host_path.get('path')}",
                    evidence={"volume": volume.get("name"), "path": host_path.get("path")},
                )


class HostNamespaces(ResourceRule):
    meta = RuleMeta(
        id="K8S-005",
        title="Pod shares a host namespace",
        severity="critical",
        category="security",
        description="hostNetwork, hostPID and hostIPC break container isolation and allow reading host processes and traffic.",
        remediation="Remove hostNetwork, hostPID and hostIPC; use a CNI plugin and Services for connectivity.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.3", "SOC2:CC6.6"),
        tags=("pod-security", "network"),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        spec = pod_spec_of(resource.attributes) or {}
        shared = [key for key in ("hostNetwork", "hostPID", "hostIPC") if is_true(spec.get(key))]
        if shared:
            yield Issue(message="host namespaces enabled: " + ", ".join(shared), evidence={"namespaces": shared})


class MissingResourceLimits(ResourceRule):
    meta = RuleMeta(
        id="K8S-006",
        title="Container has no CPU/memory limits",
        severity="medium",
        category="reliability",
        description="A container without limits can consume the whole node and evict neighbours during a memory leak or traffic spike.",
        remediation="Set resources.limits.cpu and resources.limits.memory for every container.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.4", "SOC2:A1.1"),
        tags=("resources",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            limits = as_dict(as_dict(container.get("resources")).get("limits"))
            missing = [key for key in ("cpu", "memory") if key not in limits]
            if missing:
                yield Issue(
                    message=f"container '{_container_name(container)}' is missing limits: " + ", ".join(missing),
                    evidence={"container": _container_name(container), "missing": missing},
                )


class MissingResourceRequests(ResourceRule):
    meta = RuleMeta(
        id="K8S-007",
        title="Container has no CPU/memory requests",
        severity="low",
        category="reliability",
        description="Without requests the scheduler cannot place pods correctly, producing noisy-neighbour effects and poor bin-packing.",
        remediation="Set resources.requests for cpu and memory close to observed steady-state usage.",
        formats=K8S,
        controls=(),
        tags=("resources",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            requests = as_dict(as_dict(container.get("resources")).get("requests"))
            missing = [key for key in ("cpu", "memory") if key not in requests]
            if missing:
                yield Issue(
                    message=f"container '{_container_name(container)}' is missing requests: " + ", ".join(missing),
                    evidence={"container": _container_name(container), "missing": missing},
                )


class MutableImageTag(ResourceRule):
    meta = RuleMeta(
        id="K8S-008",
        title="Image uses a mutable tag",
        severity="medium",
        category="compliance",
        description="Tags such as :latest or an implicit latest resolve to different digests over time, so deployments are not reproducible.",
        remediation="Pin images to an immutable tag or, preferably, a sha256 digest.",
        formats=K8S,
        controls=("SOC2:CC8.1", "ISO27001:A.14.2"),
        tags=("supply-chain",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            image = _images(container)
            if not image:
                continue
            tag = image.rsplit("/", 1)[-1]
            if "@sha256:" in image:
                continue
            if ":" not in tag:
                yield Issue(message=f"image '{image}' has no tag", evidence={"image": image})
            elif tag.endswith(":latest"):
                yield Issue(message=f"image '{image}' uses the mutable 'latest' tag", evidence={"image": image})


class PlaintextSecretEnv(ResourceRule):
    meta = RuleMeta(
        id="K8S-009",
        title="Secret stored in plain-text environment variable",
        severity="critical",
        category="security",
        description="Literal credentials in a pod spec are visible to anyone with read access to the workload, stored in etcd unencrypted, and captured in git.",
        remediation="Use valueFrom.secretKeyRef, or mount a Secret volume; enable etcd encryption at rest.",
        formats=K8S,
        controls=("SOC2:CC6.1", "ISO27001:A.9.4", "NIST-800-53:IA-5"),
        tags=("secrets",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            for env in container.get("env") or []:
                name = str(env.get("name") or "")
                value = env.get("value")
                if value in (None, "") or env.get("valueFrom"):
                    continue
                if SECRET_ENV_RE.search(name):
                    # Value is deliberately excluded from evidence.
                    yield Issue(
                        message=f"env var '{name}' in container '{_container_name(container)}' holds a literal secret",
                        evidence={"container": _container_name(container), "env": name},
                    )


class ServiceAccountToken(ResourceRule):
    meta = RuleMeta(
        id="K8S-010",
        title="Service account token is mounted automatically",
        severity="medium",
        category="security",
        description="Automounted tokens let any process in the container call the Kubernetes API with the pod's RBAC permissions.",
        remediation="Set automountServiceAccountToken: false unless the workload needs API access.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.1.6", "SOC2:CC6.3"),
        tags=("rbac",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        spec = pod_spec_of(resource.attributes) or {}
        if spec.get("automountServiceAccountToken") is not False:
            yield Issue(
                message="automountServiceAccountToken is not false",
                evidence={"value": spec.get("automountServiceAccountToken")},
            )


class WritableRootFilesystem(ResourceRule):
    meta = RuleMeta(
        id="K8S-011",
        title="Root filesystem is writable",
        severity="medium",
        category="security",
        description="A writable root filesystem lets an attacker persist binaries and modify application code inside a running container.",
        remediation="Set securityContext.readOnlyRootFilesystem: true and mount emptyDir volumes for writable paths.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.2.4",),
        tags=("pod-security",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            security = as_dict(container.get("securityContext"))
            if not is_true(security.get("readOnlyRootFilesystem")):
                yield Issue(
                    message=f"container '{_container_name(container)}' has a writable root filesystem",
                    evidence={"container": _container_name(container)},
                )


class MissingProbes(ResourceRule):
    meta = RuleMeta(
        id="K8S-012",
        title="Workload has no liveness or readiness probe",
        severity="medium",
        category="reliability",
        description="Without probes, deadlocked pods keep receiving traffic and traffic is routed to pods that are still starting.",
        remediation="Add readinessProbe and livenessProbe (plus startupProbe for slow boots) using HTTP or exec checks.",
        formats=K8S,
        controls=("SOC2:A1.2",),
        tags=("reliability",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in {"Deployment", "StatefulSet", "DaemonSet"}

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for container in containers_of(resource.attributes):
            missing = [probe for probe in ("readinessProbe", "livenessProbe") if not container.get(probe)]
            if missing:
                yield Issue(
                    message=f"container '{_container_name(container)}' is missing: " + ", ".join(missing),
                    evidence={"container": _container_name(container), "missing": missing},
                )


class SingleReplica(ResourceRule):
    meta = RuleMeta(
        id="K8S-013",
        title="Workload runs a single replica",
        severity="low",
        category="reliability",
        description="A single replica means node drains and rolling updates cause downtime.",
        remediation="Run at least 2 replicas with a PodDisruptionBudget and topology spread constraints.",
        formats=K8S,
        controls=("SOC2:A1.2",),
        tags=("availability",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in {"Deployment", "StatefulSet"}

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        replicas = resource.get("spec", "replicas", default=None)
        if replicas is None:
            return
        value = numeric(replicas)
        if value is not None and value < 2:
            yield Issue(message=f"spec.replicas is {int(value)}", evidence={"replicas": int(value)})


class LoadBalancerService(ResourceRule):
    meta = RuleMeta(
        id="K8S-014",
        title="Service type LoadBalancer provisions a cloud load balancer",
        severity="low",
        category="cost",
        description="Each LoadBalancer service creates a billable cloud load balancer, which is often redundant when an ingress controller already exists.",
        remediation="Use ClusterIP services behind a shared ingress controller, or annotate the service as internal-only.",
        formats=K8S,
        controls=(),
        tags=("cost", "network"),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind == "Service"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if str(resource.get("spec", "type", default="")).lower() == "loadbalancer":
            annotations = resource.get("metadata", "annotations", default={}) or {}
            if not any("internal" in str(k) or "internal" in str(v) for k, v in annotations.items()):
                yield Issue(message="LoadBalancer service without internal-load-balancer annotations", evidence={"type": "LoadBalancer"})


class NoSeccompProfile(ResourceRule):
    meta = RuleMeta(
        id="K8S-015",
        title="Pod has no seccomp profile",
        severity="medium",
        category="security",
        description="Without a seccomp profile, containers can call dangerous kernel syscalls that support container escapes.",
        remediation="Set spec.securityContext.seccompProfile.type: RuntimeDefault.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.7.2", "NIST-800-53:SC-7"),
        tags=("pod-security",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        pod_security = as_dict((pod_spec_of(resource.attributes) or {}).get("securityContext"))
        profile = as_dict(pod_security.get("seccompProfile"))
        if str(profile.get("type") or "") not in ("RuntimeDefault", "Localhost"):
            yield Issue(message="seccompProfile.type is not RuntimeDefault", evidence={"value": profile.get("type")})


class DefaultNamespace(ResourceRule):
    meta = RuleMeta(
        id="K8S-016",
        title="Resource is deployed into the default namespace",
        severity="low",
        category="compliance",
        description="The default namespace usually has the weakest NetworkPolicies, quotas and RBAC bindings.",
        remediation="Create a dedicated namespace per application with ResourceQuota, LimitRange and NetworkPolicy.",
        formats=K8S,
        controls=("SOC2:CC6.3",),
        tags=("governance",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.kind in WORKLOAD_KINDS | {"Service", "ConfigMap", "Secret", "Ingress"}

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        namespace = resource.meta.get("namespace") or "default"
        if namespace == "default" and resource.kind != "Namespace":
            yield Issue(message="resource has no explicit namespace", evidence={"namespace": namespace})


class MissingNetworkPolicy(ProjectRule):
    meta = RuleMeta(
        id="K8S-017",
        title="Namespace has workloads but no NetworkPolicy",
        severity="medium",
        category="security",
        description="Without NetworkPolicies every pod can reach every other pod in the cluster, so one compromised service enables lateral movement.",
        remediation="Adopt a default-deny ingress/egress policy per namespace and allow only required flows.",
        formats=K8S,
        controls=("CIS-K8S-1.8:5.3.2", "SOC2:CC6.6", "NIST-800-53:SC-7"),
        tags=("network",),
    )

    def evaluate(self, ctx: ScanContext) -> Iterable:
        policies = [r for r in ctx.by_format("kubernetes") if r.kind == "NetworkPolicy"]
        covered = {p.meta.get("namespace") for p in policies}
        for resource in ctx.by_format("kubernetes"):
            if resource.kind not in WORKLOAD_KINDS:
                continue
            namespace = resource.meta.get("namespace") or "default"
            if namespace in covered:
                continue
            covered.add(namespace)  # report once per namespace
            yield self.finding(
                resource,
                f"namespace '{namespace}' has no NetworkPolicy",
                {"namespace": namespace},
            )


class MissingPodDisruptionBudget(ProjectRule):
    meta = RuleMeta(
        id="K8S-018",
        title="Multi-replica workload has no PodDisruptionBudget",
        severity="low",
        category="reliability",
        description="Without a PDB, node drains and cluster upgrades can evict every replica at once.",
        remediation="Add a PodDisruptionBudget with minAvailable: 1 for each multi-replica Deployment.",
        formats=K8S,
        controls=("SOC2:A1.2",),
        tags=("availability",),
    )

    def evaluate(self, ctx: ScanContext) -> Iterable:
        budgets = [r for r in ctx.by_format("kubernetes") if r.kind == "PodDisruptionBudget"]
        named = set()
        for budget in budgets:
            selector = as_dict(budget.get("spec", "selector", default={}))
            labels = as_dict(selector.get("matchLabels"))
            if labels.get("app"):
                named.add(str(labels["app"]))
            spec = budget.get("spec", default={}) or {}
            if "selector" in spec and not selector:
                named.add("*")
        if "*" in named:
            return
        for resource in ctx.by_format("kubernetes"):
            if resource.kind != "Deployment":
                continue
            replicas = numeric(resource.get("spec", "replicas", default=1)) or 1
            if replicas < 2:
                continue
            labels = as_dict(resource.get("spec", "selector", "matchLabels", default={}))
            app = str(labels.get("app") or resource.meta.get("name"))
            if app not in named:
                yield self.finding(
                    resource,
                    f"Deployment '{resource.meta.get('name')}' has no matching PodDisruptionBudget",
                    {"app": app, "replicas": int(replicas)},
                )


for rule in (
    PrivilegedContainer(),
    PrivilegeEscalation(),
    RunsAsRoot(),
    HostPathVolume(),
    HostNamespaces(),
    MissingResourceLimits(),
    MissingResourceRequests(),
    MutableImageTag(),
    PlaintextSecretEnv(),
    ServiceAccountToken(),
    WritableRootFilesystem(),
    MissingProbes(),
    SingleReplica(),
    LoadBalancerService(),
    NoSeccompProfile(),
    DefaultNamespace(),
    MissingNetworkPolicy(),
    MissingPodDisruptionBudget(),
):
    register(rule)
