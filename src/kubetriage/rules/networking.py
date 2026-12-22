"""Services, ingress, DNS and network policy."""

from __future__ import annotations

from collections.abc import Iterator

from kubetriage import pods
from kubetriage.model import Finding, Obj, Ref, Severity, Snapshot, ref
from kubetriage.rules import rule
from kubetriage.selectors import matches


def _backends(snapshot: Snapshot, service: Obj) -> list[Obj]:
    selector = service.get("spec", {}).get("selector")
    if not selector:
        return []
    return [
        p
        for p in snapshot.in_namespace("Pod", service["metadata"]["namespace"])
        if not pods.is_finished(p)
        and matches({"matchLabels": selector}, p["metadata"].get("labels") or {})
    ]


def _managed(service: Obj) -> bool:
    """Services without a selector have endpoints managed by someone else."""
    spec = service.get("spec", {})
    return bool(spec.get("selector")) and spec.get("type") != "ExternalName"


@rule
def service_without_backends(snapshot: Snapshot) -> Iterator[Finding]:
    for service in filter(_managed, snapshot.all("Service")):
        backends = _backends(snapshot, service)
        selector = ", ".join(f"{k}={v}" for k, v in sorted(service["spec"]["selector"].items()))
        if not backends:
            yield Finding(
                rule="service-no-pods",
                severity=Severity.WARNING,
                resource=ref("Service", service),
                summary="service selects no pods",
                evidence=(f"selector: {selector}",),
                next_steps=(
                    "Compare the selector with the pod labels, and check for zero replicas.",
                ),
            )
        elif not any(pods.is_dependable(p, snapshot.taken_at) for p in backends):
            yield Finding(
                rule="service-no-ready-pods",
                severity=Severity.CRITICAL,
                resource=ref("Service", service),
                summary="service has pods, but none stays ready to take traffic",
                evidence=(f"0 of {len(backends)} pods stay ready",),
                next_steps=("Fix the pods. The service itself looks fine.",),
                # Pods on a dead node may look fine themselves, so blame their nodes as well.
                blames=(
                    *(ref("Pod", p) for p in backends),
                    *(n for p in backends for n in pods.node_ref(p)),
                ),
            )


@rule
def service_port_mismatch(snapshot: Snapshot) -> Iterator[Finding]:
    for service in filter(_managed, snapshot.all("Service")):
        backends = _backends(snapshot, service)
        if not backends:
            continue
        named = {
            port["name"]
            for p in backends
            for c in [*p["spec"].get("containers", []), *(p["spec"].get("initContainers") or [])]
            for port in c.get("ports") or []
            if port.get("name")
        }
        for port in service["spec"].get("ports") or []:
            target = port.get("targetPort")
            # Numeric ports work without being declared, so only names can be proven wrong.
            if isinstance(target, str) and not target.isdigit() and target not in named:
                yield Finding(
                    rule="service-port-mismatch",
                    severity=Severity.CRITICAL,
                    resource=ref("Service", service),
                    summary=f"targetPort {target!r} is not a named port on any selected pod",
                    evidence=(f"named ports: {', '.join(sorted(named)) or 'none'}",),
                    next_steps=("Make targetPort match a containerPort name.",),
                )


def _ingress_backends(ingress: Obj) -> Iterator[Obj]:
    spec = ingress.get("spec", {})
    default = (spec.get("defaultBackend") or {}).get("service")
    if default:
        yield default
    for entry in spec.get("rules") or []:
        for path in (entry.get("http") or {}).get("paths") or []:
            if "service" in path["backend"]:
                yield path["backend"]["service"]


@rule
def ingress_backend(snapshot: Snapshot) -> Iterator[Finding]:
    if not snapshot.readable("Service"):
        return
    for ingress in snapshot.all("Ingress"):
        namespace, target = ingress["metadata"]["namespace"], ref("Ingress", ingress)
        seen: set[tuple[str, str]] = set()
        for backend in _ingress_backends(ingress):
            name, port = backend["name"], backend.get("port") or {}
            wanted = port.get("name") or port.get("number")
            if (name, str(wanted)) in seen:
                continue
            seen.add((name, str(wanted)))

            service = snapshot.get("Service", namespace, name)
            if service is None:
                yield Finding(
                    rule="ingress-missing-service",
                    severity=Severity.CRITICAL,
                    resource=target,
                    summary=f"ingress sends traffic to service {name}, which does not exist",
                    next_steps=(
                        f"An ingress can only use services in its own namespace, {namespace}.",
                    ),
                )
                continue
            ports = service.get("spec", {}).get("ports") or []
            if wanted not in {p.get("name") for p in ports} | {p["port"] for p in ports}:
                yield Finding(
                    rule="ingress-wrong-port",
                    severity=Severity.CRITICAL,
                    resource=target,
                    summary=f"service {name} has no port {wanted}",
                    evidence=(f"service ports: {', '.join(str(p['port']) for p in ports)}",),
                    next_steps=("Use the service's port, not the container's port.",),
                )
            elif _managed(service) and not any(
                pods.is_dependable(p, snapshot.taken_at) for p in _backends(snapshot, service)
            ):
                yield Finding(
                    rule="ingress-backend-down",
                    severity=Severity.CRITICAL,
                    resource=target,
                    summary=f"service {name} has no pod that stays ready, so requests fail",
                    next_steps=("Fix the service's pods.",),
                    blames=(Ref("Service", namespace, name),),
                )


@rule
def ingress_class(snapshot: Snapshot) -> Iterator[Finding]:
    if not snapshot.readable("IngressClass"):
        return
    classes = {c["metadata"]["name"] for c in snapshot.all("IngressClass")}
    for ingress in snapshot.all("Ingress"):
        name = ingress.get("spec", {}).get("ingressClassName")
        if name and name not in classes:
            yield Finding(
                rule="ingress-unknown-class",
                severity=Severity.CRITICAL,
                resource=ref("Ingress", ingress),
                summary=f"no ingress controller handles class {name}",
                evidence=(f"known classes: {', '.join(sorted(classes)) or 'none'}",),
                next_steps=("Install the controller or fix ingressClassName.",),
            )


@rule
def cluster_dns(snapshot: Snapshot) -> Iterator[Finding]:
    servers = [
        p
        for p in snapshot.in_namespace("Pod", "kube-system")
        if (p["metadata"].get("labels") or {}).get("k8s-app") == "kube-dns"
    ]
    if servers and not any(pods.is_dependable(p, snapshot.taken_at) for p in servers):
        yield Finding(
            rule="cluster-dns-down",
            severity=Severity.CRITICAL,
            resource=Ref("Service", "kube-system", "kube-dns"),
            summary="cluster DNS has no ready pods, so name lookups fail everywhere",
            evidence=(f"0 of {len(servers)} DNS pods ready",),
            next_steps=("Fix this before you look at errors in applications.",),
            blames=tuple(ref("Pod", p) for p in servers),
        )


def _restricts_egress(policy: Obj) -> bool:
    spec = policy["spec"]
    types = spec.get("policyTypes")
    return "Egress" in types if types else "egress" in spec


def _may_allow_dns(policy: Obj) -> bool:
    """True if any egress rule opens UDP 53 to anyone. Named ports get the benefit of the doubt."""
    for entry in policy["spec"].get("egress") or []:
        ports = entry.get("ports")
        if not ports:
            return True
        for p in ports:
            if p.get("protocol", "TCP") != "UDP":
                continue
            first = p.get("port")
            if first is None or isinstance(first, str) or first <= 53 <= p.get("endPort", first):
                return True
    return False


@rule
def policy_blocks_dns(snapshot: Snapshot) -> Iterator[Finding]:
    blocked: dict[tuple[Ref, ...], int] = {}
    for pod in snapshot.all("Pod"):
        if pods.is_finished(pod) or pod["spec"].get("hostNetwork"):
            continue
        applied = [
            n
            for n in snapshot.in_namespace("NetworkPolicy", pod["metadata"]["namespace"])
            if _restricts_egress(n)
            and matches(n["spec"].get("podSelector") or {}, pod["metadata"].get("labels") or {})
        ]
        # Policies add up, so one that allows DNS is enough.
        if applied and not any(map(_may_allow_dns, applied)):
            key = tuple(sorted(ref("NetworkPolicy", n) for n in applied))
            blocked[key] = blocked.get(key, 0) + 1

    for policies, count in blocked.items():
        yield Finding(
            rule="policy-blocks-dns",
            severity=Severity.WARNING,
            resource=policies[0],
            summary=f"egress policy blocks DNS for {count} pod{'s' if count != 1 else ''}",
            evidence=(f"policies applied: {', '.join(p.name for p in policies)}",),
            next_steps=("Allow UDP and TCP port 53 to kube-system.",),
        )
