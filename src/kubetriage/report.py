"""Turn findings into text or JSON."""

from __future__ import annotations

import json
from typing import Any

from kubetriage.model import Finding, Ref, Snapshot


def as_json(findings: list[Finding], snapshot: Snapshot) -> str:
    def one(f: Finding) -> dict[str, Any]:
        return {
            "rule": f.rule,
            "severity": f.severity.name.lower(),
            "resource": str(f.resource),
            "also": [str(r) for r in f.also],
            "summary": f.summary,
            "evidence": list(f.evidence),
            "next_steps": list(f.next_steps),
            "caused_by": str(f.caused_by) if f.caused_by else None,
        }

    return json.dumps(
        {
            "taken_at": snapshot.taken_at.isoformat(),
            "findings": [one(f) for f in findings],
            "unavailable": snapshot.unavailable,
        },
        indent=2,
    )


def _name(finding: Finding) -> str:
    more = f" (+{len(finding.also)} more)" if finding.also else ""
    return f"{finding.resource}{more}"


def as_text(findings: list[Finding], snapshot: Snapshot) -> str:
    symptoms: dict[Ref, list[Finding]] = {}
    for f in findings:
        if f.caused_by:
            symptoms.setdefault(f.caused_by, []).append(f)
    causes = [f for f in findings if f.caused_by is None]

    lines: list[str] = []
    if causes:
        count = len(causes)
        lines.append(
            f"{count} problem{'s' if count != 1 else ''}, "
            f"{len(findings) - count} knock-on effect{'s' if len(findings) - count != 1 else ''}"
        )
    else:
        lines.append("No problems found.")

    for f in causes:
        lines += ["", f"{f.severity.name}  {_name(f)}", f"  {f.summary} [{f.rule}]"]
        lines += [f"    - {e}" for e in f.evidence]
        lines += [f"    > {s}" for s in f.next_steps]
        # Several findings can share a resource. Print its symptoms once.
        for s in symptoms.pop(f.resource, []):
            lines.append(f"    causes: {_name(s)}: {s.summary}")

    if snapshot.unavailable:
        lines += ["", "Not checked, because these could not be read:"]
        lines += [f"  {kind}: {why}" for kind, why in sorted(snapshot.unavailable.items())]
    return "\n".join(lines)
