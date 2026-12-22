"""Facts about pods and nodes that several rules need."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta
from decimal import Decimal

from kubetriage import quantity
from kubetriage.model import Obj, Ref


def condition(obj: Obj, kind: str) -> Obj | None:
    for c in obj.get("status", {}).get("conditions") or []:
        if c.get("type") == kind:
            found: Obj = c
            return found
    return None


def is_ready(obj: Obj) -> bool:
    return (condition(obj, "Ready") or {}).get("status") == "True"


# Kubernetes waits at most five minutes between restarts, so this covers a full cycle.
FLAP_WINDOW = timedelta(minutes=10)
FLAP_RESTARTS = 3


def is_flapping(status: Obj, now: datetime) -> bool:
    """True for a container that is up right now, but only until its next crash.

    A crashing container reports Running, and often Ready, for a moment after each restart. A
    snapshot taken at that moment would make it look healthy.
    """
    last = (status.get("lastState") or {}).get("terminated") or {}
    finished = last.get("finishedAt")
    return bool(
        (status.get("state") or {}).get("running")
        and status.get("restartCount", 0) >= FLAP_RESTARTS
        and finished
        and now - datetime.fromisoformat(finished) < FLAP_WINDOW
    )


def is_dependable(pod: Obj, now: datetime) -> bool:
    """Ready, and not about to crash again."""
    return is_ready(pod) and not any(is_flapping(s, now) for _, s in containers(pod))


def is_finished(pod: Obj) -> bool:
    return pod.get("status", {}).get("phase") in ("Succeeded", "Failed")


def containers(pod: Obj) -> Iterator[tuple[Obj, Obj]]:
    """Yield (spec, status) for every container that has reported a status."""
    spec, status = pod.get("spec", {}), pod.get("status", {})
    for spec_key, status_key in (
        ("initContainers", "initContainerStatuses"),
        ("containers", "containerStatuses"),
    ):
        specs = {c["name"]: c for c in spec.get(spec_key) or []}
        for s in status.get(status_key) or []:
            yield specs.get(s["name"], {}), s


def node_ref(pod: Obj) -> tuple[Ref, ...]:
    name = pod.get("spec", {}).get("nodeName")
    return (Ref("Node", "", name),) if name else ()


def _request(container: Obj, resource: str) -> Decimal:
    resources = container.get("resources") or {}
    # A limit without a request sets the request to the limit.
    value = (resources.get("requests") or {}).get(resource)
    if value is None:
        value = (resources.get("limits") or {}).get(resource)
    return quantity.parse(value)


def request(pod: Obj, resource: str) -> Decimal:
    """Effective request: what the scheduler reserves for this pod."""
    spec = pod.get("spec", {})
    running = sum((_request(c, resource) for c in spec.get("containers") or []), Decimal(0))
    peak = sidecars = Decimal(0)
    for init in spec.get("initContainers") or []:
        if init.get("restartPolicy") == "Always":
            sidecars += _request(init, resource)
            peak = max(peak, sidecars)
        else:
            peak = max(peak, sidecars + _request(init, resource))
    overhead = quantity.parse((spec.get("overhead") or {}).get(resource))
    return max(running + sidecars, peak) + overhead
