"""Container image build rules (Dockerfiles)."""

from __future__ import annotations

import re
from typing import Iterable

from ..parsing.dockerfile import secret_like_env
from ..parsing.loader import Resource
from .base import Issue, ResourceRule, RuleMeta, ScanContext, register

DOCKER = ("dockerfile",)
APT_CLEANUP_RE = re.compile(r"rm\s+-rf\s+/var/lib/apt/lists", re.IGNORECASE)


class ContainerRunsAsRoot(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-001",
        title="Image runs as root",
        severity="high",
        category="security",
        description="Images without a USER instruction start as UID 0, so a container breakout starts from the most privileged account.",
        remediation="Create a dedicated unprivileged user and add `USER app` after installing dependencies.",
        formats=DOCKER,
        controls=("CIS-DOCKER-1.6:4.1", "SOC2:CC6.1", "NIST-800-53:AC-6"),
        tags=("container",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        user = str(resource.attributes.get("user") or "").strip()
        if not user:
            yield Issue(message="no USER instruction; the container starts as root", evidence={"user": None})
        elif user in ("root", "0", "0:0", "root:root"):
            yield Issue(message=f"container runs as '{user}'", evidence={"user": user})


class MissingHealthcheck(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-002",
        title="Image defines no HEALTHCHECK",
        severity="low",
        category="reliability",
        description="Without a health check the runtime cannot detect a wedged process and will keep routing traffic to it.",
        remediation="Add `HEALTHCHECK --interval=30s CMD curl -f http://localhost/health || exit 1` (or a native health probe).",
        formats=DOCKER,
        controls=(),
        tags=("availability",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        if not resource.attributes.get("healthcheck"):
            yield Issue(message="no HEALTHCHECK instruction", evidence={"healthcheck": False})


class MutableBaseImage(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-003",
        title="Mutable base image tag",
        severity="medium",
        category="compliance",
        description="`latest` or an implicit tag resolves to different content on every build, so the same commit can produce different images.",
        remediation="Pin the base image to a specific version tag and update it deliberately.",
        formats=DOCKER,
        controls=("SOC2:CC8.1", "ISO27001:A.14.2"),
        tags=("supply-chain",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for image in resource.attributes.get("base_images") or []:
            if image in ("scratch",) or image.startswith("${"):
                continue
            last = image.rsplit("/", 1)[-1]
            if "@sha256:" in image:
                continue
            if ":" not in last:
                yield Issue(message=f"base image '{image}' has no tag", evidence={"image": image})
            elif last.endswith(":latest"):
                yield Issue(message=f"base image '{image}' uses 'latest'", evidence={"image": image})


class UnpinnedBaseImageDigest(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-004",
        title="Base image is not pinned by digest",
        severity="low",
        category="compliance",
        description="Even version tags can be re-pushed by the registry owner; digests are immutable.",
        remediation="Pin base images to `image:tag@sha256:<digest>` and refresh them with an automated dependency bot.",
        formats=DOCKER,
        controls=("SOC2:CC8.1",),
        tags=("supply-chain",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for image in resource.attributes.get("base_images") or []:
            if image == "scratch" or "@sha256:" in image or image.startswith("${"):
                continue
            yield Issue(message=f"base image '{image}' is referenced by tag, not digest", evidence={"image": image})


class SecretInEnv(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-005",
        title="Credential baked into the image",
        severity="critical",
        category="security",
        description="ENV/ARG values are stored in image layers and remain readable in the registry and in every container that pulls the image.",
        remediation="Inject credentials at runtime with a secret manager, or use BuildKit `--mount=type=secret`.",
        formats=DOCKER,
        controls=("SOC2:CC6.1", "ISO27001:A.9.4"),
        tags=("secrets",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for item in secret_like_env(resource.attributes):
            # The value itself is never emitted into the finding.
            yield Issue(
                message=f"ENV '{item['key']}' contains a literal secret",
                evidence={"key": item["key"], "length": len(str(item.get("value") or ""))},
            )


class RemoteAdd(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-006",
        title="ADD is used to fetch a remote URL",
        severity="medium",
        category="security",
        description="ADD downloads URLs without integrity verification and can unpack archives unexpectedly.",
        remediation="Use `ADD`/`COPY` from the build context and verify checksums with `RUN curl -fsSL ... && sha256sum -c`.",
        formats=DOCKER,
        controls=("SOC2:CC6.7",),
        tags=("supply-chain",),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for item in resource.attributes.get("add_instructions") or []:
            args = str(item.get("args") or "").split()
            if args and re.match(r"^(https?:|git@)", args[0]):
                yield Issue(
                    message=f"ADD fetches remote content: {args[0]}",
                    evidence={"source": args[0]},
                    line=item.get("line"),
                )


class UncleanedPackageInstall(ResourceRule):
    meta = RuleMeta(
        id="DOCKER-007",
        title="Package install leaves build cache in the image",
        severity="low",
        category="cost",
        description="Apt caches add tens of megabytes per layer, slowing pulls and increasing registry and egress spend.",
        remediation="Combine install and cleanup in one RUN: `apt-get update && apt-get install -y --no-install-recommends pkg && rm -rf /var/lib/apt/lists/*`.",
        formats=DOCKER,
        controls=(),
        tags=("image-size", "cost"),
    )

    def applies(self, resource: Resource) -> bool:
        return resource.fmt == "dockerfile"

    def inspect(self, resource: Resource, ctx: ScanContext) -> Iterable[Issue]:
        for command in resource.attributes.get("run_commands") or []:
            if "apt-get install" in command and not APT_CLEANUP_RE.search(command):
                yield Issue(message="apt-get install without removing /var/lib/apt/lists", evidence={"command": command[:180]})


for rule in (
    ContainerRunsAsRoot(),
    MissingHealthcheck(),
    MutableBaseImage(),
    UnpinnedBaseImageDigest(),
    SecretInEnv(),
    RemoteAdd(),
    UncleanedPackageInstall(),
):
    register(rule)
