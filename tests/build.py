"""Small builders for Kubernetes objects, so each test shows only what matters."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from kubetriage.model import Finding, Obj, Snapshot

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def snapshot(*objects: Obj, unavailable: dict[str, str] | None = None) -> Snapshot:
    grouped: dict[str, list[Obj]] = {}
    for obj in objects:
        grouped.setdefault(obj["kind"], []).append(obj)
    return Snapshot(NOW, grouped, unavailable or {})


def obj(kind: str, name: str, namespace: str = "shop", **body: Any) -> Obj:
    meta: Obj = {"name": name, "namespace": namespace}
    meta.update(body.pop("metadata", {}))
    return {"kind": kind, "metadata": meta, **body}


def node(
    name: str,
    *,
    ready: str = "True",
    cpu: str = "2",
    memory: str = "8Gi",
    pods: str = "50",
    labels: dict[str, str] | None = None,
    **spec: Any,
) -> Obj:
    return {
        "kind": "Node",
        "metadata": {"name": name, "labels": labels or {}},
        "spec": spec,
        "status": {
            "allocatable": {"cpu": cpu, "memory": memory, "pods": pods},
            "conditions": [{"type": "Ready", "status": ready, "reason": "Test"}],
        },
    }


def pod(
    name: str,
    *,
    on: str | None = "node-a",
    ready: bool = True,
    state: Obj | None = None,
    last: Obj | None = None,
    container: Obj | None = None,
    labels: dict[str, str] | None = None,
    owner: str | None = None,
    namespace: str = "shop",
    message: str = "0/1 nodes are available",
    **spec: Any,
) -> Obj:
    main = {"name": "app", **(container or {})}
    result = obj(
        "Pod",
        name,
        namespace,
        metadata={"labels": labels or {}},
        spec={"containers": [main], **spec},
        status={"phase": "Running", "conditions": []},
    )
    if owner:
        result["metadata"]["ownerReferences"] = [{"name": owner, "uid": owner}]
    if on:
        result["spec"]["nodeName"] = on
        result["status"]["conditions"].append({"type": "Ready", "status": str(ready)})
        result["status"]["containerStatuses"] = [
            {
                "name": "app",
                "image": "example.test/app:1",
                "ready": ready,
                "restartCount": 4,
                "state": state or {"running": {"startedAt": "2026-01-15T11:00:00Z"}},
                "lastState": last or {},
            }
        ]
    else:
        result["status"]["phase"] = "Pending"
        result["status"]["conditions"].append(
            {"type": "PodScheduled", "status": "False", "message": message}
        )
    return result


def crashing(name: str, code: int = 1, reason: str = "Error", **kwargs: Any) -> Obj:
    return pod(
        name,
        ready=False,
        state={"waiting": {"reason": "CrashLoopBackOff"}},
        last={"terminated": {"exitCode": code, "reason": reason}},
        **kwargs,
    )


def service(name: str, selector: dict[str, str] | None, target: str | int = 8080) -> Obj:
    return obj(
        "Service", name, spec={"selector": selector, "ports": [{"port": 80, "targetPort": target}]}
    )


def ingress(name: str, backend: str, port: int = 80, **spec: Any) -> Obj:
    path = {"backend": {"service": {"name": backend, "port": {"number": port}}}}
    return obj("Ingress", name, spec={"rules": [{"http": {"paths": [path]}}], **spec})


def rules(findings: list[Finding]) -> set[str]:
    return {f.rule for f in findings}


def only(findings: list[Finding], rule: str) -> Finding:
    matching = [f for f in findings if f.rule == rule]
    assert len(matching) == 1, f"expected one {rule}, got {[f.rule for f in findings]}"
    return matching[0]
