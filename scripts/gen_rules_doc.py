"""Generate docs/RULES.md from the live rule registry.

Usage: PYTHONPATH=src python scripts/gen_rules_doc.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from iac_auditor.compliance import FRAMEWORKS  # noqa: E402
from iac_auditor.rules import SEVERITIES, all_rules  # noqa: E402

HEADER = """# Rule catalogue

Generated from the live registry by `scripts/gen_rules_doc.py` — do not edit by hand.

Every rule reports the resource address, file, line, evidence and a remediation.
Severities: `critical`, `high`, `medium`, `low`, `info`.

Control prefixes: `CIS-AWS-1.5`, `CIS-K8S-1.8`, `CIS-DOCKER-1.6`, `SOC2`, `ISO27001`, `NIST-800-53`.

"""


def main() -> int:
    rules = sorted(all_rules(), key=lambda r: (r.meta.id.split("-")[0], SEVERITIES.index(r.meta.severity), r.meta.id))
    counts = {}
    for rule in rules:
        for fmt in rule.meta.formats:
            counts[fmt] = counts.get(fmt, 0) + 1

    lines = [HEADER]
    lines.append("## Summary\n")
    lines.append("| Format | Rules |")
    lines.append("| --- | --- |")
    for fmt, count in sorted(counts.items()):
        lines.append(f"| {fmt} | {count} |")
    lines.append(f"| **total** | **{len(rules)}** |")
    lines.append("")

    by_format = {}
    for rule in rules:
        for fmt in rule.meta.formats:
            by_format.setdefault(fmt, []).append(rule)

    for fmt in ("terraform", "kubernetes", "dockerfile"):
        lines.append(f"## {fmt.capitalize()}\n")
        lines.append("| Rule | Severity | Category | Title | Controls |")
        lines.append("| --- | --- | --- | --- | --- |")
        for rule in by_format.get(fmt, []):
            meta = rule.meta
            controls = ", ".join(meta.controls) if meta.controls else "—"
            lines.append(f"| `{meta.id}` | {meta.severity} | {meta.category} | {meta.title} | {controls} |")
        lines.append("")
        lines.append("<details><summary>Descriptions and remediation</summary>\n")
        for rule in by_format.get(fmt, []):
            meta = rule.meta
            lines.append(f"### `{meta.id}` — {meta.title}\n")
            lines.append(f"**Severity** {meta.severity} · **Category** {meta.category}\n")
            lines.append(meta.description + "\n")
            lines.append(f"**Remediation:** {meta.remediation}\n")
            if meta.controls:
                lines.append("**Controls:** " + ", ".join(f"`{c}`" for c in meta.controls) + "\n")
            lines.append("")
        lines.append("</details>\n")

    lines.append("## Compliance frameworks\n")
    lines.append("| Key | Framework | Publisher |")
    lines.append("| --- | --- | --- |")
    for key, meta in FRAMEWORKS.items():
        lines.append(f"| `{key}` | {meta['name']} | {meta['publisher']} |")
    lines.append("")

    target = ROOT / "docs" / "RULES.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {target.relative_to(ROOT)} with {len(rules)} rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
