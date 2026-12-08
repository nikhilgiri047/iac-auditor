"""Turns a set of files into a normalized inventory of infrastructure resources."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Tuple

from . import hcl
from .dockerfile import DockerfileError, parse_dockerfile
from .kubernetes import ManifestError, containers_of, parse_manifests, pod_spec_of

TERRAFORM_META_BLOCKS = {
    "terraform",
    "provider",
    "variable",
    "output",
    "locals",
    "data",
    "moved",
    "import",
    "check",
}

SUPPORTED_SUFFIXES = (".tf", ".yaml", ".yml", ".dockerfile")


@dataclass
class Resource:
    id: str
    kind: str
    source: str
    line: int
    provider: str
    fmt: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    raw: str = ""
    refs: set = field(default_factory=set)
    meta: Dict[str, Any] = field(default_factory=dict)

    def get(self, *path: str, default: Any = None) -> Any:
        """Nested getter, e.g. ``resource.get("spec", "replicas")``."""
        cur: Any = self.attributes
        for part in path:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return default
        return cur

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "source": self.source,
            "line": self.line,
            "provider": self.provider,
            "format": self.fmt,
            "attributes": self.attributes,
            "refs": sorted(self.refs),
            "meta": self.meta,
        }


@dataclass
class ParsedProject:
    resources: List[Resource] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    diagnostics: List[Dict[str, Any]] = field(default_factory=list)

    def by_format(self, fmt: str) -> List[Resource]:
        return [r for r in self.resources if r.fmt == fmt]


def _safe_path(path: str) -> str:
    """Strip absolute prefixes and traversal so stored paths stay portable."""
    norm = path.replace("\\", "/")
    norm = re.sub(r"^[A-Za-z]:", "", norm).lstrip("/")
    parts = [p for p in norm.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or "unnamed"


def block_attributes(body: hcl.Body) -> Dict[str, Any]:
    """Flatten a Terraform block body into a JSON-friendly attribute map.

    Nested blocks (``ingress { ... }``) are collected into lists of dicts so
    rules can reason about repeated blocks without a full HCL type system.
    """
    attrs: Dict[str, Any] = {a.name: a.value for a in body.attributes.values()}
    for child in body.blocks:
        if child.type == "dynamic":
            continue
        nested = block_attributes(child.body)
        if child.labels:
            nested["__labels__"] = list(child.labels)
        existing = attrs.get(child.type)
        if existing is None:
            attrs[child.type] = [nested]
        elif isinstance(existing, list):
            existing.append(nested)
        else:
            attrs[child.type] = [existing, nested]
    return attrs


def _terraform_resources(text: str, path: str) -> List[Resource]:
    body = hcl.parse(text, path)
    out: List[Resource] = []
    for block in body.blocks:
        if block.type == "module":
            out.append(
                Resource(
                    id="module." + ".".join(block.labels or ["root"]),
                    kind="module",
                    source=path,
                    line=block.line,
                    provider="terraform",
                    fmt="terraform",
                    attributes=block_attributes(block.body),
                    raw=block.raw,
                    refs=hcl.extract_references(block.raw),
                )
            )
        elif block.type == "resource" and len(block.labels) >= 2:
            # Canonical form: resource "type" "name" { ... }
            kind, name = block.labels[0], block.labels[1]
            out.append(
                Resource(
                    id=f"{kind}.{name}",
                    kind=kind,
                    source=path,
                    line=block.line,
                    provider="terraform",
                    fmt="terraform",
                    attributes=block_attributes(block.body),
                    raw=block.raw,
                    refs=hcl.extract_references(block.raw),
                )
            )
        elif block.type not in TERRAFORM_META_BLOCKS and len(block.labels) >= 2:
            # Alternate form: type "name" { ... } accepted by older modules.
            out.append(
                Resource(
                    id=f"{block.type}.{block.labels[0]}",
                    kind=block.type,
                    source=path,
                    line=block.line,
                    provider="terraform",
                    fmt="terraform",
                    attributes=block_attributes(block.body),
                    raw=block.raw,
                    refs=hcl.extract_references(block.raw),
                )
            )
    return out


def _kubernetes_refs(doc: Dict[str, Any]) -> set:
    refs = set()
    namespace = (doc.get("metadata") or {}).get("namespace") or "default"
    for container in containers_of(doc):
        for env in container.get("env") or []:
            source = (env or {}).get("valueFrom") or {}
            for key, kind in (("configMapKeyRef", "ConfigMap"), ("secretKeyRef", "Secret")):
                ref = (source.get(key) or {}).get("name")
                if ref:
                    refs.add(f"{kind}.{namespace}/{ref}")
        for env_from in container.get("envFrom") or []:
            ref = (env_from.get("configMapRef") or {}).get("name")
            if ref:
                refs.add(f"ConfigMap.{namespace}/{ref}")
            ref = (env_from.get("secretRef") or {}).get("name")
            if ref:
                refs.add(f"Secret.{namespace}/{ref}")
    for volume in (pod_spec_of(doc) or {}).get("volumes") or []:
        ref = (volume.get("configMap") or {}).get("name")
        if ref:
            refs.add(f"ConfigMap.{namespace}/{ref}")
        ref = (volume.get("secret") or {}).get("secretName")
        if ref:
            refs.add(f"Secret.{namespace}/{ref}")
    service_account = (pod_spec_of(doc) or {}).get("serviceAccountName")
    if service_account:
        refs.add(f"ServiceAccount.{namespace}/{service_account}")
    for selector in (
        ((doc.get("spec") or {}).get("selector") or {}).get("matchLabels"),
        ((doc.get("spec") or {}).get("selector") or {}),
    ):
        if isinstance(selector, dict):
            app = selector.get("app")
            if app:
                refs.add(f"app:{app}")
    return refs


def _kubernetes_resources(text: str, path: str) -> List[Resource]:
    out: List[Resource] = []
    for doc in parse_manifests(text):
        kind = str(doc.get("kind"))
        metadata = doc.get("metadata") or {}
        name = metadata.get("name") or "unnamed"
        namespace = metadata.get("namespace") or "default"
        # Workload labels live on the pod template, not the top-level metadata;
        # merge both so label selectors can be resolved to real workloads.
        labels = dict(metadata.get("labels") or {})
        template_labels = (((doc.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("labels")
        if isinstance(template_labels, dict):
            labels.update(template_labels)
        out.append(
            Resource(
                id=f"{kind}.{namespace}/{name}",
                kind=kind,
                source=path,
                line=1,
                provider="kubernetes",
                fmt="kubernetes",
                attributes=doc,
                raw="",
                refs=_kubernetes_refs(doc),
                meta={
                    "name": name,
                    "namespace": namespace,
                    "apiVersion": doc.get("apiVersion", ""),
                    "labels": labels,
                },
            )
        )
    return out


def parse_files(files: Iterable[Tuple[str, str]]) -> ParsedProject:
    """Parse ``(path, content)`` pairs into normalized resources."""
    project = ParsedProject()
    for raw_path, content in files:
        path = _safe_path(raw_path)
        project.files.append(path)
        name = os.path.basename(path).lower()
        try:
            if path.endswith((".tf", ".tfvars")):
                project.resources.extend(_terraform_resources(content, path))
            elif name.startswith("dockerfile") or path.endswith(".dockerfile"):
                image = parse_dockerfile(content, path)
                project.resources.append(
                    Resource(
                        id=f"dockerfile:{path}",
                        kind="Dockerfile",
                        source=path,
                        line=1,
                        provider="docker",
                        fmt="dockerfile",
                        attributes=image,
                        raw=content,
                        refs=set(),
                        meta=image.get("meta", {}),
                    )
                )
            elif path.endswith((".yaml", ".yml")):
                project.resources.extend(_kubernetes_resources(content, path))
        except (hcl.HclError, ManifestError, DockerfileError) as exc:
            project.diagnostics.append(
                {
                    "file": path,
                    "line": getattr(exc, "line", 1),
                    "message": str(exc),
                    "severity": "error",
                }
            )
        except Exception as exc:  # pragma: no cover - defensive
            project.diagnostics.append(
                {"file": path, "line": 1, "message": f"unable to parse: {exc}", "severity": "error"}
            )
    return project


IGNORED_DIRS = {".git", "node_modules", ".terraform", ".venv", "venv", "__pycache__", "dist", "build"}


def load_path(root: str, max_files: int = 500, max_bytes: int = 4_000_000) -> ParsedProject:
    """Walk a directory and parse every supported IaC file within resource limits."""
    if not os.path.isdir(root):
        raise NotADirectoryError(root)
    collected: List[Tuple[str, str]] = []
    total = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for filename in sorted(filenames):
            lower = filename.lower()
            if not (lower.endswith(SUPPORTED_SUFFIXES) or lower.startswith("dockerfile")):
                continue
            if len(collected) >= max_files:
                truncated = True
                break
            full = os.path.join(dirpath, filename)
            try:
                if os.path.getsize(full) > max_bytes:
                    continue
                with open(full, "r", encoding="utf-8", errors="replace") as handle:
                    content = handle.read()
            except OSError:
                continue
            total += len(content)
            collected.append((os.path.relpath(full, root), content))
        if truncated:
            break

    project = parse_files(collected)
    if truncated:
        project.diagnostics.append(
            {
                "file": os.path.basename(root) or root,
                "line": 1,
                "message": f"input truncated at {max_files} files",
                "severity": "warning",
            }
        )
    return project


__all__ = [
    "ParsedProject",
    "Resource",
    "containers_of",
    "load_path",
    "parse_files",
    "pod_spec_of",
    "SUPPORTED_SUFFIXES",
]
