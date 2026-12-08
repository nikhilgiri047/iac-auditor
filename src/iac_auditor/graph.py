"""Resource dependency graph: edges, cycles, blast radius and exposure reachability."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Dict, Iterable, List, Set

from .parsing.loader import Resource

EXPOSURE_KINDS = (
    "s3_bucket_public_access_block",
    "security_group",
    "lb_listener",
    "alb_listener",
    "loadbalancer",
    "ingress",
)


def _is_exposed_resource(kind: str) -> bool:
    kind = kind.lower()
    return any(kind.endswith(suffix) for suffix in ("s3_bucket", "security_group", "lb", "loadbalancer", "instance", "gateway"))


class ResourceGraph:
    def __init__(self, resources: Iterable[Resource]) -> None:
        self.resources: List[Resource] = list(resources)
        self.nodes: Dict[str, Resource] = {r.id: r for r in self.resources}
        self.edges: List[Dict[str, str]] = []
        self.out_edges: Dict[str, Set[str]] = defaultdict(set)
        self.in_edges: Dict[str, Set[str]] = defaultdict(set)
        self._labels: Dict[str, List[str]] = defaultdict(list)
        for resource in self.resources:
            label = (resource.meta.get("labels") or {}).get("app")
            if label:
                self._labels[str(label)].append(resource.id)
        self._build()

    def _resolve(self, ref: str) -> List[tuple]:
        """Resolve one reference to ``(target_id, kind)`` pairs.

        Kubernetes selectors are stored as ``app:<label>``; expand them to every
        workload carrying that label so Service → Deployment edges exist.
        """
        if ref.startswith("app:"):
            return [(target, "label") for target in self._labels.get(ref[4:], [])]
        return [(ref, "reference")]

    def _build(self) -> None:
        seen = set()
        for resource in self.resources:
            for ref in sorted(resource.refs):
                for target_id, kind in self._resolve(ref):
                    if target_id == resource.id:
                        continue
                    key = (resource.id, target_id)
                    if key in seen:
                        continue
                    seen.add(key)
                    resolved = target_id in self.nodes
                    self.edges.append(
                        {
                            "source": resource.id,
                            "target": target_id,
                            "kind": kind,
                            "resolved": "true" if resolved else "false",
                        }
                    )
                    self.out_edges[resource.id].add(target_id)
                    self.in_edges[target_id].add(resource.id)

    # -- analysis ------------------------------------------------------
    def dependents(self, resource_id: str) -> Set[str]:
        """Transitive reverse dependencies (blast radius if this resource changes)."""
        result: Set[str] = set()
        queue = deque(self.in_edges.get(resource_id, ()))
        while queue:
            current = queue.popleft()
            if current in result:
                continue
            result.add(current)
            queue.extend(self.in_edges.get(current, ()))
        return result

    def dependencies(self, resource_id: str) -> Set[str]:
        result: Set[str] = set()
        queue = deque(self.out_edges.get(resource_id, ()))
        while queue:
            current = queue.popleft()
            if current in result:
                continue
            result.add(current)
            queue.extend(self.out_edges.get(current, ()))
        return result

    def cycles(self) -> List[List[str]]:
        """Return strongly connected components with more than one node (Tarjan)."""
        index_counter = 0
        stack: List[str] = []
        lowlink: Dict[str, int] = {}
        index: Dict[str, int] = {}
        on_stack: Dict[str, bool] = {}
        result: List[List[str]] = []

        def strongconnect(node: str) -> None:
            nonlocal index_counter
            index[node] = index_counter
            lowlink[node] = index_counter
            index_counter += 1
            stack.append(node)
            on_stack[node] = True

            for neighbour in self.out_edges.get(node, ()):
                if neighbour not in self.nodes:
                    continue
                if neighbour not in index:
                    strongconnect(neighbour)
                    lowlink[node] = min(lowlink[node], lowlink[neighbour])
                elif on_stack.get(neighbour):
                    lowlink[node] = min(lowlink[node], index[neighbour])

            if lowlink[node] == index[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack[member] = False
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1:
                    result.append(sorted(component))

        original_limit = 2000
        import sys

        sys.setrecursionlimit(max(sys.getrecursionlimit(), original_limit))
        for node in self.nodes:
            if node not in index:
                strongconnect(node)
        return result

    def orphans(self) -> List[str]:
        """Unreferenced, non-exposing resources that nothing depends on."""
        out = []
        for resource in self.resources:
            if resource.kind == "module":
                continue
            if not self.in_edges.get(resource.id) and len(self.out_edges.get(resource.id, ())) == 0:
                out.append(resource.id)
        return sorted(out)

    def unreferenced(self) -> List[str]:
        return sorted(rid for rid in self.nodes if not self.in_edges.get(rid))

    def exposed_paths(self) -> List[dict]:
        """Resources reachable from an internet-facing resource, with hop distance."""
        exposed = [r.id for r in self.resources if _is_exposed_resource(r.kind)]
        paths: List[dict] = []
        for origin in exposed:
            distances = {origin: 0}
            queue = deque([origin])
            while queue:
                current = queue.popleft()
                for neighbour in self.out_edges.get(current, ()):
                    if neighbour in distances:
                        continue
                    distances[neighbour] = distances[current] + 1
                    queue.append(neighbour)
            reachable = {k: v for k, v in distances.items() if k != origin}
            if reachable:
                paths.append(
                    {
                        "origin": origin,
                        "origin_kind": self.nodes[origin].kind,
                        "reachable": sorted(reachable.items(), key=lambda item: item[1])[:25],
                        "count": len(reachable),
                    }
                )
        paths.sort(key=lambda item: item["count"], reverse=True)
        return paths

    def to_dict(self) -> dict:
        nodes = []
        for resource in self.resources:
            nodes.append(
                {
                    "id": resource.id,
                    "kind": resource.kind,
                    "format": resource.fmt,
                    "provider": resource.provider,
                    "source": resource.source,
                    "line": resource.line,
                    "dependents": len(self.in_edges.get(resource.id, ())),
                    "dependencies": len(self.out_edges.get(resource.id, ())),
                }
            )
        resolved = [e for e in self.edges if e["resolved"] == "true"]
        unresolved = [e for e in self.edges if e["resolved"] == "false"]
        return {
            "nodes": nodes,
            "edges": resolved,
            "unresolved_edges": unresolved,
            "cycles": self.cycles(),
            "orphans": self.orphans(),
            "exposure_paths": self.exposed_paths(),
            "stats": {
                "nodes": len(nodes),
                "edges": len(resolved),
                "unresolved_edges": len(unresolved),
                "max_fan_out": max((len(v) for v in self.in_edges.values()), default=0),
            },
        }
