"""Node health."""

from __future__ import annotations

from collections.abc import Iterator

from kubetriage import pods
from kubetriage.model import Finding, Severity, Snapshot, ref
from kubetriage.rules import rule

PRESSURE = {
    "MemoryPressure": "Evictions are likely. Check for pods with no memory limit.",
    "DiskPressure": "Image pulls and new pods will fail. Check images, logs and emptyDir use.",
    "PIDPressure": "New processes will fail. Look for a pod that is leaking processes.",
}


@rule
def node_not_ready(snapshot: Snapshot) -> Iterator[Finding]:
    for node in snapshot.all("Node"):
        ready = pods.condition(node, "Ready")
        if ready is None or ready.get("status") == "True":
            continue
        # Unknown means the control plane stopped hearing from the kubelet.
        silent = ready.get("status") == "Unknown"
        name = node["metadata"]["name"]
        yield Finding(
            rule="node-not-ready",
            severity=Severity.CRITICAL,
            resource=ref("Node", node),
            summary="node stopped reporting" if silent else "node reports it is not ready",
            evidence=tuple(filter(None, (ready.get("reason"), ready.get("message")))),
            next_steps=(
                "Check that the instance is running and can reach the API server."
                if silent
                else "Check the kubelet, container runtime and CNI on the node.",
                f"kubectl describe node {name}",
            ),
        )


@rule
def node_pressure(snapshot: Snapshot) -> Iterator[Finding]:
    for node in snapshot.all("Node"):
        for kind, advice in PRESSURE.items():
            found = pods.condition(node, kind)
            if found and found.get("status") == "True":
                yield Finding(
                    rule="node-pressure",
                    severity=Severity.WARNING,
                    resource=ref("Node", node),
                    summary=f"node has {kind}",
                    evidence=tuple(filter(None, (found.get("message"),))),
                    next_steps=(advice,),
                )
