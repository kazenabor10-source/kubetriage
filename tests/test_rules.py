import pytest

from kubetriage.engine import diagnose
from kubetriage.model import Severity
from tests.build import crashing, ingress, node, obj, only, pod, rules, service, snapshot


def requests(cpu="100m", memory="64Mi"):
    return {"resources": {"requests": {"cpu": cpu, "memory": memory}}}


def test_a_healthy_cluster_has_no_findings():
    healthy = snapshot(
        node("node-a"),
        pod("web", labels={"app": "web"}),
        service("web", {"app": "web"}),
        ingress("web", "web"),
        obj("NetworkPolicy", "in-only", spec={"podSelector": {}, "policyTypes": ["Ingress"]}),
    )
    assert diagnose(healthy) == []


# Workloads


def test_out_of_memory_is_not_also_reported_as_a_crash_loop():
    p = crashing("api", 137, "OOMKilled", container={"resources": {"limits": {"memory": "256Mi"}}})
    findings = diagnose(snapshot(node("node-a"), p))
    assert rules(findings) == {"out-of-memory"}
    assert "256Mi" in findings[0].evidence[0]
    assert findings[0].severity == Severity.CRITICAL


def test_sigkill_with_a_liveness_probe_points_at_the_probe():
    p = crashing("api", 137, container={"livenessProbe": {}})
    assert "liveness" in only(diagnose(snapshot(p)), "crash-loop").next_steps[0]


def test_exit_zero_crash_loop_is_explained():
    evidence = only(diagnose(snapshot(crashing("job", 0))), "crash-loop").evidence
    assert "finished normally" in evidence[0]


@pytest.mark.parametrize(
    ("message", "hint"),
    [
        ("manifest unknown", "does not exist"),
        ("toomanyrequests: slow down", "rate limiting"),
        ("image is not present with pull policy of Never", "already be on the node"),
        ("401 Unauthorized", "refused access"),
        ("dial tcp: lookup registry: no such host", "cannot reach"),
    ],
)
def test_image_pull_hints(message, hint):
    p = pod(
        "api", ready=False, state={"waiting": {"reason": "ImagePullBackOff", "message": message}}
    )
    assert hint in only(diagnose(snapshot(p)), "image-pull").next_steps[0]


def stuck_on(source):
    waiting = {"waiting": {"reason": "CreateContainerConfigError"}}
    return pod("api", ready=False, state=waiting, container={"envFrom": [source]})


def test_missing_secret_is_named():
    finding = only(diagnose(snapshot(stuck_on({"secretRef": {"name": "db"}}))), "missing-config")
    assert "Secret db" in finding.summary


def test_optional_config_is_not_reported():
    p = stuck_on({"configMapRef": {"name": "extras", "optional": True}})
    assert diagnose(snapshot(p)) == []


def test_secrets_we_cannot_list_are_never_called_missing():
    p = stuck_on({"secretRef": {"name": "db"}})
    assert diagnose(snapshot(p, unavailable={"Secret": "forbidden"})) == []


def test_readiness_failures_get_a_grace_period():
    probe = {"readinessProbe": {}}
    old = pod("old", ready=False, container=probe)
    new = pod(
        "new",
        ready=False,
        container=probe,
        state={"running": {"startedAt": "2026-01-15T11:59:00Z"}},
    )
    assert only(diagnose(snapshot(old, new)), "not-ready").resource.name == "old"


def between_crashes(name, finished="2026-01-15T11:58:00Z", **kwargs):
    """Seen on a real cluster: Running and Ready for a moment, in the middle of a crash loop."""
    last = {"terminated": {"exitCode": 1, "reason": "Error", "finishedAt": finished}}
    return pod(name, last=last, **kwargs)


def test_a_crash_loop_is_caught_even_while_the_container_is_briefly_up():
    labels = {"app": "api"}
    s = snapshot(node("node-a"), between_crashes("api", labels=labels), service("api", labels))
    findings = diagnose(s)
    assert only(findings, "crash-loop").severity == Severity.CRITICAL
    assert only(findings, "service-no-ready-pods").caused_by.name == "api"


def test_a_container_that_crashed_long_ago_has_recovered():
    assert diagnose(snapshot(between_crashes("api", finished="2026-01-15T09:00:00Z"))) == []


# Scheduling


def test_every_node_gets_its_own_reason():
    findings = diagnose(
        snapshot(
            node("full", cpu="1"),
            node("cordoned", unschedulable=True),
            node("tainted", taints=[{"key": "gpu", "effect": "NoSchedule"}]),
            pod("busy", on="full", container=requests(cpu="800m")),
            pod("new", on=None, container=requests(cpu="500m")),
        )
    )
    evidence = " | ".join(only(findings, "unschedulable").evidence)
    assert "full: not enough cpu: 200m free, 500m requested" in evidence
    assert "cordoned: is cordoned" in evidence
    assert "tainted: has taint gpu" in evidence


def test_finished_pods_free_their_capacity():
    done = pod("done", container=requests(cpu="2"))
    done["status"]["phase"] = "Succeeded"
    findings = diagnose(
        snapshot(node("node-a"), done, pod("new", on=None, container=requests(cpu="1")))
    )
    assert "other than capacity" in only(findings, "unschedulable").summary


def test_a_request_larger_than_any_node_says_more_nodes_will_not_help():
    findings = diagnose(
        snapshot(node("node-a"), pod("huge", on=None, container=requests(memory="32Gi")))
    )
    finding = only(findings, "unschedulable")
    assert "more than any node offers" in finding.summary
    assert "will not help" in finding.next_steps[0]


def test_an_impossible_node_selector_is_not_a_capacity_problem():
    findings = diagnose(snapshot(node("node-a"), pod("api", on=None, nodeSelector={"disk": "ssd"})))
    assert "placement rules" in only(findings, "unschedulable").summary


# Storage


def claim(storage_class):
    return obj(
        "PersistentVolumeClaim",
        "data",
        spec={"storageClassName": storage_class},
        status={"phase": "Pending"},
    )


def test_unknown_storage_class_is_the_cause_of_a_pending_pod():
    p = pod("db", on=None, volumes=[{"persistentVolumeClaim": {"claimName": "data"}}])
    findings = diagnose(snapshot(node("node-a"), p, claim("fast")))
    assert "does not exist" in only(findings, "volume-pending").summary
    assert "waiting for volume claim data" in only(findings, "unschedulable").summary
    assert str(only(findings, "unschedulable").caused_by) == "PersistentVolumeClaim/shop/data"


def test_wait_for_first_consumer_is_not_blamed_for_the_pod_it_waits_on():
    p = pod("db", on=None, volumes=[{"persistentVolumeClaim": {"claimName": "data"}}])
    lazy = {
        "kind": "StorageClass",
        "metadata": {"name": "gp3"},
        "volumeBindingMode": "WaitForFirstConsumer",
    }
    findings = diagnose(snapshot(node("node-a"), p, claim("gp3"), lazy))
    assert only(findings, "volume-pending").severity == Severity.INFO
    assert only(findings, "unschedulable").caused_by is None


# Networking


def test_service_with_a_wrong_selector():
    s = snapshot(pod("web", labels={"app": "web"}), service("web", {"app": "wbe"}))
    assert only(diagnose(s), "service-no-pods").evidence == ("selector: app=wbe",)


def test_named_target_port_must_exist_but_numbers_may_be_undeclared():
    web = pod("web", labels={"app": "web"}, container={"ports": [{"name": "http"}]})
    selector = {"app": "web"}
    findings = diagnose(
        snapshot(web, service("bad", selector, "htpp"), service("good", selector, 9999))
    )
    assert only(findings, "service-port-mismatch").resource.name == "bad"


def test_ingress_problems():
    web = pod("web", labels={"app": "web"})
    findings = diagnose(
        snapshot(
            web,
            service("web", {"app": "web"}),
            ingress("gone", "nope"),
            ingress("port", "web", 8080),
            ingress("class", "web", ingressClassName="nginx"),
        )
    )
    assert only(findings, "ingress-missing-service").resource.name == "gone"
    assert only(findings, "ingress-wrong-port").resource.name == "port"
    assert only(findings, "ingress-unknown-class").resource.name == "class"


def egress(name, rules_):
    return obj(
        "NetworkPolicy", name, spec={"podSelector": {}, "policyTypes": ["Egress"], "egress": rules_}
    )


HTTPS = {"ports": [{"protocol": "TCP", "port": 443}]}
DNS = {"ports": [{"protocol": "UDP", "port": 53}]}


@pytest.mark.parametrize(
    ("policies", "blocked"),
    [
        ([egress("https", [HTTPS])], True),
        ([egress("deny", [])], True),
        ([egress("https", [HTTPS]), egress("dns", [DNS])], False),
        ([egress("anywhere", [{"to": []}])], False),
        ([egress("range", [{"ports": [{"protocol": "UDP", "port": 1, "endPort": 99}]}])], False),
    ],
)
def test_policies_add_up_for_dns(policies, blocked):
    assert ("policy-blocks-dns" in rules(diagnose(snapshot(pod("web"), *policies)))) is blocked


# Scaling


def test_autoscaler_without_metrics_but_not_when_scaled_to_zero():
    def hpa(name, reason):
        condition = {"type": "ScalingActive", "status": "False", "reason": reason}
        return obj("HorizontalPodAutoscaler", name, status={"conditions": [condition]})

    s = snapshot(hpa("blind", "FailedGetResourceMetric"), hpa("off", "ScalingDisabled"))
    assert only(diagnose(s), "autoscaler-blind").resource.name == "blind"


def test_budget_is_only_reported_when_the_pods_are_healthy():
    def pdb(name, healthy):
        status = {
            "expectedPods": 2,
            "currentHealthy": healthy,
            "desiredHealthy": 2,
            "disruptionsAllowed": 0,
        }
        return obj("PodDisruptionBudget", name, status=status)

    findings = diagnose(snapshot(pdb("strict", 2), pdb("degraded", 1)))
    assert only(findings, "budget-blocks-drain").resource.name == "strict"
