import json
from pathlib import Path

import pytest

from kubetriage import cli, collect
from kubetriage.collect import CollectError
from tests.build import NOW, crashing, node, pod, service, snapshot

ROOT = Path(__file__).parent.parent


class FakeKubectl:
    def __init__(self, items=None, fail=()):
        self.items, self.fail, self.calls = items or {}, fail, []

    def __call__(self, args):
        self.calls.append(list(args))
        resource = args[args.index("get") + 1]
        if resource in self.fail:
            raise CollectError("forbidden")
        if resource in ("secrets", "configmaps"):
            return "shop   db-login   Opaque   2   5d\n"
        return json.dumps({"items": self.items.get(resource, [])})


def test_secrets_are_requested_as_a_table_and_only_names_are_kept():
    kubectl = FakeKubectl()
    snap = collect.from_cluster(run=kubectl)
    call = next(c for c in kubectl.calls if "secrets" in c)
    # Any -o format would make kubectl download the secret values.
    assert "-o" not in call
    assert snap.objects["Secret"] == [{"metadata": {"namespace": "shop", "name": "db-login"}}]


def test_literal_env_values_are_dropped():
    p = pod("api", container={"env": [{"name": "PASSWORD", "value": "hunter2"}]})
    snap = collect.from_cluster(run=FakeKubectl({"pods": [p]}))
    assert "hunter2" not in json.dumps(snap.objects)


def test_partial_access_is_reported_not_fatal(capsys, monkeypatch):
    snap = collect.from_cluster(run=FakeKubectl(fail=("nodes",)))
    monkeypatch.setattr(collect, "from_cluster", lambda context: snap)
    assert cli.main([]) == cli.EXIT_OK
    assert "Node: forbidden" in capsys.readouterr().out


def test_no_pod_access_stops_after_one_call():
    kubectl = FakeKubectl(fail=("pods",))
    with pytest.raises(CollectError):
        collect.from_cluster(run=kubectl)
    assert len(kubectl.calls) == 1


def test_context_is_passed_on():
    kubectl = FakeKubectl()
    collect.from_cluster("prod", run=kubectl)
    assert all(c[:2] == ["--context", "prod"] for c in kubectl.calls)


def test_snapshot_round_trip(tmp_path):
    path = tmp_path / "s.json"
    original = snapshot(node("node-a"), pod("web"), unavailable={"Secret": "forbidden"})
    collect.save(original, path)
    assert collect.load(path) == original
    assert collect.load(path).taken_at == NOW


@pytest.mark.parametrize(("fail_on", "code"), [("critical", 0), ("warning", 1), ("never", 0)])
def test_fail_on_threshold(tmp_path, fail_on, code):
    path = tmp_path / "s.json"
    collect.save(snapshot(service("web", {"app": "x"})), path)
    assert cli.main(["--snapshot", str(path), "--fail-on", fail_on]) == code


def test_json_output(tmp_path, capsys):
    path = tmp_path / "s.json"
    collect.save(snapshot(node("node-a"), crashing("api")), path)
    assert cli.main(["--snapshot", str(path), "--format", "json"]) == cli.EXIT_FINDINGS
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule"] == "crash-loop"


def test_bad_snapshot_is_an_error(tmp_path, capsys):
    path = tmp_path / "s.json"
    path.write_text("[]")
    assert cli.main(["--snapshot", str(path)]) == cli.EXIT_ERROR
    assert "not a kubetriage snapshot" in capsys.readouterr().err


def test_readme_example_is_real_output(capsys):
    cli.main(["--snapshot", str(ROOT / "examples" / "checkout-outage.json")])
    assert capsys.readouterr().out.strip() in (ROOT / "README.md").read_text()
