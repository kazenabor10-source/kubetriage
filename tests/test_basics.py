from decimal import Decimal

import pytest

from kubetriage import pods, quantity
from kubetriage.selectors import matches, node_matches, tolerates
from tests.build import node, pod


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("100m", "0.1"),
        ("2", "2"),
        (0.5, "0.5"),
        ("1Gi", str(2**30)),
        ("1G", str(10**9)),
        ("1.5Gi", str(3 * 2**29)),
        ("1e3", "1000"),
        ("2E", str(2 * 10**18)),
        (None, "0"),
    ],
)
def test_quantities(text, expected):
    assert quantity.parse(text) == Decimal(expected)


@pytest.mark.parametrize("bad", ["", "lots", "1 Gi", "1GiB"])
def test_bad_quantities_are_rejected(bad):
    with pytest.raises(ValueError):
        quantity.parse(bad)


def cpu(value, **extra):
    return {"name": "c", "resources": {"requests": {"cpu": value}}, **extra}


def test_init_containers_run_one_at_a_time_so_only_the_largest_counts():
    p = pod("p", container=cpu("500m"), initContainers=[cpu("1"), cpu("2")])
    assert pods.request(p, "cpu") == 2


def test_sidecars_are_added_because_they_keep_running():
    p = pod("p", container=cpu("500m"), initContainers=[cpu("1", restartPolicy="Always")])
    assert pods.request(p, "cpu") == Decimal("1.5")


def test_limit_is_the_request_when_no_request_is_set():
    p = pod("p", container={"resources": {"limits": {"cpu": "1"}}})
    assert pods.request(p, "cpu") == 1


def test_selector_edge_cases():
    assert matches({}, {"a": "b"})
    assert not matches(None, {"a": "b"})
    # Kubernetes treats a missing label as "not in" the list.
    assert matches({"matchExpressions": [{"key": "x", "operator": "NotIn", "values": ["1"]}]}, {})


def test_tolerations():
    taint = {"key": "gpu", "value": "yes", "effect": "NoSchedule"}
    assert tolerates([{"operator": "Exists"}], taint)
    assert tolerates([{"key": "gpu", "value": "yes"}], taint)
    assert not tolerates([{"key": "gpu", "value": "no"}], taint)
    assert not tolerates([{"key": "gpu", "operator": "Exists", "effect": "NoExecute"}], taint)


def test_node_affinity_terms_are_alternatives():
    def term(zone):
        return {"matchExpressions": [{"key": "zone", "operator": "In", "values": [zone]}]}

    required = {
        "requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [term("a"), term("b")]
        }
    }
    spec = {"affinity": {"nodeAffinity": required}}
    assert node_matches(spec, node("n", labels={"zone": "b"}))
    assert not node_matches(spec, node("n", labels={"zone": "c"}))
