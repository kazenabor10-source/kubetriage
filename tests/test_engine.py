from kubetriage.engine import correlate, diagnose, in_scope
from kubetriage.model import Finding, Ref, Severity
from tests.build import crashing, ingress, node, obj, only, pod, rules, service, snapshot


def test_ingress_failure_is_traced_through_the_service_to_the_pod():
    findings = diagnose(
        snapshot(
            node("node-a"),
            crashing("api-1", labels={"app": "api"}),
            service("api", {"app": "api"}),
            ingress("shop", "api"),
        )
    )
    assert only(findings, "crash-loop").caused_by is None
    for symptom in ("service-no-ready-pods", "ingress-backend-down"):
        assert str(only(findings, symptom).caused_by) == "Pod/shop/api-1"


def test_a_dead_node_explains_an_outage_even_if_its_pods_look_fine():
    stale = pod("api-1", labels={"app": "api"})
    stale["status"]["conditions"] = [{"type": "Ready", "status": "False"}]
    findings = diagnose(
        snapshot(node("node-a", ready="Unknown"), stale, service("api", {"app": "api"}))
    )
    assert only(findings, "service-no-ready-pods").caused_by == Ref("Node", "", "node-a")


def test_replicas_are_folded_and_symptoms_follow_the_one_we_kept():
    replicas = [crashing(f"api-{i}", labels={"app": "api"}, owner="rs") for i in range(3)]
    findings = diagnose(snapshot(node("node-a"), *replicas, service("api", {"app": "api"})))
    crash = only(findings, "crash-loop")
    assert len(crash.also) == 2
    assert only(findings, "service-no-ready-pods").caused_by == crash.resource


def test_circular_blame_terminates():
    a, b = Ref("Pod", "x", "a"), Ref("Pod", "x", "b")
    findings = correlate(
        [
            Finding("r", Severity.WARNING, a, "a", blames=(b,)),
            Finding("r", Severity.WARNING, b, "b", blames=(a,)),
        ]
    )
    assert len(findings) == 2


def test_namespace_scope_keeps_outside_causes():
    findings = diagnose(
        snapshot(
            node("node-a", ready="False"),
            node("node-b", ready="False"),
            crashing("api"),
            crashing("other", namespace="billing", on="node-b"),
        )
    )
    shown = {str(f.resource) for f in in_scope(findings, "shop")}
    assert shown == {"Node/node-a", "Pod/shop/api"}


def test_dns_outage_is_traced_to_its_pods():
    dns = crashing("coredns-1", labels={"k8s-app": "kube-dns"}, namespace="kube-system")
    findings = diagnose(snapshot(node("node-a"), dns, obj("ConfigMap", "unused")))
    assert rules(findings) == {"crash-loop", "cluster-dns-down"}
    assert only(findings, "cluster-dns-down").caused_by == Ref("Pod", "kube-system", "coredns-1")
