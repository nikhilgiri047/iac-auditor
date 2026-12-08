"""Kubernetes manifest loading and normalization."""

from __future__ import annotations

from typing import Any, Dict, List

import yaml


class ManifestError(Exception):
    pass


class SafeLoader(yaml.SafeLoader):
    """SafeLoader that leaves timestamps as strings so data stays JSON-able."""


def _no_timestamp(loader, node):  # pragma: no cover - trivial
    return loader.construct_scalar(node)


SafeLoader.add_constructor("tag:yaml.org,2002:timestamp", _no_timestamp)


def parse_manifests(text: str) -> List[Dict[str, Any]]:
    """Parse a multi-document YAML stream, skipping empty documents."""
    docs: List[Dict[str, Any]] = []
    try:
        for doc in yaml.load_all(text, Loader=SafeLoader):
            if isinstance(doc, dict) and doc.get("kind"):
                docs.append(doc)
    except yaml.YAMLError as exc:
        raise ManifestError(str(exc)) from exc
    return docs


def pod_spec_of(doc: Dict[str, Any]) -> Dict[str, Any] | None:
    """Return the pod spec for any workload kind, or ``None``."""
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = ((spec.get("jobTemplate") or {}).get("spec") or {})
        return (job.get("template") or {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def containers_of(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    spec = pod_spec_of(doc) or {}
    out: List[Dict[str, Any]] = []
    for key in ("initContainers", "containers"):
        out.extend([c for c in (spec.get(key) or []) if isinstance(c, dict)])
    return out


def containers_of_spec(pod_spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key in ("initContainers", "containers"):
        out.extend([c for c in (pod_spec.get(key) or []) if isinstance(c, dict)])
    return out
