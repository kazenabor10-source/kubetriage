"""Run the rules, then separate root causes from their symptoms."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace

from kubetriage.model import Finding, Obj, Ref, Severity, Snapshot, ref
from kubetriage.rules import RULES


def _order(finding: Finding) -> tuple[int, str, Ref, str]:
    return (-finding.severity, finding.rule, finding.resource, finding.summary)


def correlate(findings: Iterable[Finding]) -> list[Finding]:
    """Point every symptom at the object at the end of its chain of blame."""
    found = sorted(findings, key=_order)
    # INFO findings describe normal states, so they never explain a failure.
    by_resource: dict[Ref, list[Finding]] = {}
    for f in found:
        if f.severity > Severity.INFO:
            by_resource.setdefault(f.resource, []).append(f)

    def root(finding: Finding, visited: frozenset[Ref]) -> Ref | None:
        for blamed in finding.blames:
            if blamed in visited or blamed not in by_resource:
                continue
            for next_finding in by_resource[blamed]:
                deeper = root(next_finding, visited | {blamed})
                if deeper:
                    return deeper
            return blamed
        return None

    result = []
    for f in found:
        cause = root(f, frozenset({f.resource}))
        result.append(f.with_cause(cause) if cause else f)
    return result


def _owner(pod: Obj) -> str:
    owners = pod["metadata"].get("ownerReferences") or []
    return str(owners[0].get("uid") or owners[0]["name"]) if owners else ""


def fold_replicas(findings: list[Finding], snapshot: Snapshot) -> list[Finding]:
    """Report one finding when several replicas of a workload fail in the same way."""
    owners = {ref("Pod", p): _owner(p) for p in snapshot.all("Pod")}
    first: dict[tuple[object, ...], int] = {}
    # Symptoms may point at a replica that gets folded away, so remember where it went.
    moved: dict[Ref, Ref] = {}
    result: list[Finding] = []
    for f in findings:
        owner = owners.get(f.resource, "")
        key = (f.rule, f.resource.namespace, owner, f.summary, f.caused_by)
        if owner and key in first:
            lead = result[first[key]]
            result[first[key]] = replace(lead, also=(*lead.also, f.resource))
            if f.caused_by is None:
                moved.setdefault(f.resource, lead.resource)
            continue
        if owner:
            first[key] = len(result)
        result.append(f)

    kept = {f.resource for f in result if f.caused_by is None}
    return [
        f.with_cause(moved[f.caused_by])
        if f.caused_by and f.caused_by not in kept and f.caused_by in moved
        else f
        for f in result
    ]


def diagnose(snapshot: Snapshot) -> list[Finding]:
    raw = [finding for rule in RULES for finding in rule(snapshot)]
    return fold_replicas(correlate(raw), snapshot)


def in_scope(findings: list[Finding], namespace: str) -> list[Finding]:
    """Keep one namespace, plus outside causes such as a failed node."""
    inside = [f for f in findings if f.resource.namespace == namespace]
    causes = {f.caused_by for f in inside if f.caused_by}
    return [f for f in findings if f in inside or (f.resource in causes and f.caused_by is None)]
