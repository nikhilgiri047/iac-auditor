"""Dockerfile parsing for container hardening checks."""

from __future__ import annotations

import re
from typing import Any, Dict, List

SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)"
)


class DockerfileError(Exception):
    def __init__(self, message: str, line: int = 1) -> None:
        super().__init__(message)
        self.line = line


def parse_dockerfile(text: str, path: str = "Dockerfile") -> Dict[str, Any]:
    """Return a normalized description of a Dockerfile."""
    instructions: List[Dict[str, Any]] = []
    buffer = ""
    start_line = 0

    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = number
        if stripped.startswith("#") and not buffer:
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        parts = buffer.split(None, 1)
        if parts:
            instructions.append(
                {"cmd": parts[0].upper(), "args": parts[1] if len(parts) > 1 else "", "line": start_line}
            )
        buffer = ""

    if buffer.strip():
        parts = buffer.split(None, 1)
        instructions.append({"cmd": parts[0].upper(), "args": parts[1] if len(parts) > 1 else "", "line": start_line})

    if not instructions:
        raise DockerfileError("no instructions found", 1)
    if not any(i["cmd"] == "FROM" for i in instructions):
        raise DockerfileError("missing FROM instruction", instructions[0]["line"])

    base_images = [i["args"].strip() for i in instructions if i["cmd"] == "FROM"]
    stages = [b.split()[0] for b in base_images]
    final_image = stages[-1] if stages else ""

    user = None
    healthcheck = False
    env: List[Dict[str, str]] = []
    run_commands: List[str] = []
    add_instructions: List[Dict[str, Any]] = []
    exposes: List[str] = []
    has_multistage = len(stages) > 1

    for inst in instructions:
        cmd, args = inst["cmd"], inst["args"]
        if cmd == "USER":
            user = args.strip()
        elif cmd == "HEALTHCHECK":
            healthcheck = not args.strip().upper().startswith("NONE")
        elif cmd == "ENV":
            for key, value in _parse_env(args):
                env.append({"key": key, "value": value})
        elif cmd == "ARG":
            for key, value in _parse_env(args):
                env.append({"key": key, "value": value, "arg": True})
        elif cmd == "RUN":
            run_commands.append(args)
        elif cmd == "ADD":
            add_instructions.append({"args": args, "line": inst["line"]})
        elif cmd == "EXPOSE":
            exposes.extend(args.split())

    return {
        "instructions": instructions,
        "base_images": stages,
        "final_image": final_image,
        "user": user,
        "healthcheck": healthcheck,
        "env": env,
        "run_commands": run_commands,
        "add_instructions": add_instructions,
        "exposes": exposes,
        "meta": {"multistage": has_multistage, "instruction_count": len(instructions)},
    }


def _parse_env(args: str):
    args = args.strip()
    if "=" in args:
        pairs = []
        for token in re.findall(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S+)', args):
            pairs.append((token[0], token[1].strip("\"'")))
        return pairs
    parts = args.split()
    return [(parts[0], " ".join(parts[1:]))] if parts else []


def secret_like_env(image: Dict[str, Any]) -> List[Dict[str, str]]:
    """Return ENV/ARG entries whose name looks like a credential with a literal value."""
    hits = []
    for item in image.get("env", []):
        if item.get("arg"):
            continue
        if SECRET_KEY_RE.search(item["key"]) and item.get("value"):
            hits.append(item)
    return hits
