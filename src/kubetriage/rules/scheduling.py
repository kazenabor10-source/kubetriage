"""Explain why a pod does not fit on any node.

The scheduler's own message counts nodes per reason. This works out the reason for each node,
which shows whether adding nodes would help at all.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from decimal import Decimal

from kubetriage import pods, quantity
from kubetriage.model import Finding, Obj, Ref, Severity, Snapshot, ref
from kubetriage.rules import rule
from kubetriage.selectors import node_matches, tolerates

# Added by the control plane to unhealthy or cordoned nodes. We report the condition instead.
_SYSTEM_TAINT = "node.kubernetes.io/"


class _Capacity:
    """Free capacity per node, computed once per snapshot."""

    def __init__(self, snapshot: Snapshot) -> None:
        self.used: dict[tuple[str, str], Decimal] = {}
        self.count: Counter[str] = Counter()
        for pod in snapshot.all("Pod"):
            node = pod.get("spec", {}).get("nodeName")
            if not node or pods.is_finished(pod):
                continue
            self.count[node] += 1
            for resource in ("cpu", "memory"):
                key = (node, resource)
                self.used[key] = self.used.get(key, Decimal(0)) + pods.request(pod, resource)

    def free(self, node: Obj, resource: str) -> Decimal:
        return allocatable(node, resource) - self.used.get(
            (node["metadata"]["name"], resource), Decimal(0)
        )


def allocatable(node: Obj, resource: str) -> Decimal:
    return quantity.parse((node.get("status", {}).get("allocatable") or {}).get(resource))


def _placement(pod: Obj, node: Obj) -> str | None:
    """Why this node is ruled out no matter how empty it is."""
    spec = pod["spec"]
    if not node_matches(spec, node):
        return "does not match the pod's node selector or affinity"
    for taint in node.get("spec", {}).get("taints") or []:
        if taint.get("effect") == "PreferNoSchedule" or taint["key"].startswith(_SYSTEM_TAINT):
            continue
        if not tolerates(spec.get("tolerations") or [], taint):
            return f"has taint {taint['key']}, which the pod does not tolerate"
    return None


def _shortage(pod: Obj, node: Obj, capacity: _Capacity) -> str | None:
    for resource, show in (("cpu", quantity.show_cpu), ("memory", quantity.show_memory)):
        wanted, free = pods.request(pod, resource), capacity.free(node, resource)
        if wanted > free:
            return f"not enough {resource}: {show(free)} free, {show(wanted)} requested"
    if capacity.count[node["metadata"]["name"]] >= allocatable(node, "pods"):
        return "already runs its maximum number of pods"
    return None


def _unavailable(node: Obj) -> str | None:
    if not pods.is_ready(node):
        return "is not ready"
    if node.get("spec", {}).get("unschedulable"):
        return "is cordoned"
    return None


def _too_big_for_any(pod: Obj, nodes: list[Obj]) -> str | None:
    for resource, show in (("cpu", quantity.show_cpu), ("memory", quantity.show_memory)):
        wanted = pods.request(pod, resource)
        largest = max((allocatable(n, resource) for n in nodes), default=Decimal(0))
        if nodes and wanted > largest:
            return (
                f"{resource} request {show(wanted)} is more than any node offers ({show(largest)})"
            )
    return None


@rule
def unschedulable(snapshot: Snapshot) -> Iterator[Finding]:
    capacity = _Capacity(snapshot)
    nodes = snapshot.all("Node")
    for pod in snapshot.all("Pod"):
        scheduled = pods.condition(pod, "PodScheduled") or {}
        if scheduled.get("status") != "False" or pod["spec"].get("nodeName"):
            continue

        namespace = pod["metadata"]["namespace"]
        claims = [
            v["persistentVolumeClaim"]["claimName"]
            for v in pod["spec"].get("volumes") or []
            if "persistentVolumeClaim" in v
        ]
        unbound = [
            name
            for name in claims
            if (c := snapshot.get("PersistentVolumeClaim", namespace, name))
            and c.get("status", {}).get("phase") != "Bound"
        ]
        reasons: dict[str, str] = {}
        placeable: list[Obj] = []
        blames = [Ref("PersistentVolumeClaim", namespace, name) for name in claims]
        for node in nodes:
            name = node["metadata"]["name"]
            fixed = _placement(pod, node)
            if fixed is None:
                placeable.append(node)
            down, short = _unavailable(node), _shortage(pod, node, capacity)
            reason = fixed or down or short
            if reason:
                reasons[name] = reason
            # The pod would run here if the node were healthy.
            if fixed is None and short is None and down == "is not ready":
                blames.append(Ref("Node", "", name))

        too_big = _too_big_for_any(pod, placeable)
        if not nodes:
            summary, step = "pod cannot be scheduled", "Node details were not readable."
        elif not placeable:
            summary = "no node satisfies the pod's placement rules"
            step = "Adding nodes of the same kind will not help. Fix the selector or tolerations."
        elif too_big:
            summary = too_big
            step = (
                "More nodes of the same size will not help. Lower the request or use larger nodes."
            )
        elif len(reasons) == len(nodes):
            summary = "no node has room for the pod"
            step = "Add a node, or lower requests that are well above real use."
        elif unbound:
            summary = f"pod is waiting for volume claim {', '.join(unbound)}"
            step = "Look at the claim. The nodes have room."
        else:
            summary = "pod is unscheduled for a reason other than capacity, taints or affinity"
            step = "Check volume zones, topology spread and pod anti-affinity."

        message = scheduled.get("message")
        yield Finding(
            rule="unschedulable",
            severity=Severity.CRITICAL,
            resource=ref("Pod", pod),
            summary=summary,
            evidence=(
                *(f"{node}: {why}" for node, why in sorted(reasons.items())),
                *([f"scheduler: {message}"] if message else []),
            ),
            next_steps=(step,),
            blames=tuple(blames),
        )
