"""Label selector, toleration and node affinity matching, as the scheduler does it."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kubetriage.model import Obj


def _expression(labels: Mapping[str, str], expr: Obj) -> bool:
    key, operator, values = expr["key"], expr["operator"], expr.get("values") or []
    present = key in labels
    match operator:
        case "In":
            return present and labels[key] in values
        case "NotIn":
            return not present or labels[key] not in values
        case "Exists":
            return present
        case "DoesNotExist":
            return not present
        case "Gt" | "Lt":
            try:
                actual, bound = int(labels[key]), int(values[0])
            except (KeyError, ValueError, IndexError):
                return False
            return actual > bound if operator == "Gt" else actual < bound
    return False


def matches(selector: Obj | None, labels: Mapping[str, str]) -> bool:
    """Match a LabelSelector. An empty selector matches everything; None matches nothing."""
    if selector is None:
        return False
    exact = selector.get("matchLabels") or {}
    return all(labels.get(k) == v for k, v in exact.items()) and all(
        _expression(labels, e) for e in selector.get("matchExpressions") or []
    )


def tolerates(tolerations: list[Obj], taint: Obj) -> bool:
    for t in tolerations:
        if t.get("effect") and t["effect"] != taint.get("effect"):
            continue
        if t.get("operator", "Equal") == "Exists":
            if not t.get("key") or t["key"] == taint["key"]:
                return True
        elif t.get("key") == taint["key"] and (t.get("value") or "") == (taint.get("value") or ""):
            return True
    return False


def node_matches(pod_spec: Obj, node: Obj) -> bool:
    """Check nodeSelector and required node affinity."""
    labels: dict[str, str] = node["metadata"].get("labels") or {}
    if any(labels.get(k) != v for k, v in (pod_spec.get("nodeSelector") or {}).items()):
        return False

    affinity: Any = (pod_spec.get("affinity") or {}).get("nodeAffinity") or {}
    required = affinity.get("requiredDuringSchedulingIgnoredDuringExecution")
    if not required:
        return True

    fields = {"metadata.name": node["metadata"]["name"]}
    # Terms are ORed. An empty term matches nothing.
    return any(
        (term.get("matchExpressions") or term.get("matchFields"))
        and all(_expression(labels, e) for e in term.get("matchExpressions") or [])
        and all(_expression(fields, e) for e in term.get("matchFields") or [])
        for term in required.get("nodeSelectorTerms") or []
    )
