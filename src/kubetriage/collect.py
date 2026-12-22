"""Read cluster state, either live through kubectl or from a saved snapshot."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from kubetriage.model import Obj, Snapshot

# Kind -> resource name passed to kubectl.
RESOURCES = {
    "Pod": "pods",
    "Node": "nodes",
    "Service": "services",
    "Ingress": "ingresses.networking.k8s.io",
    "IngressClass": "ingressclasses.networking.k8s.io",
    "PersistentVolumeClaim": "persistentvolumeclaims",
    "StorageClass": "storageclasses.storage.k8s.io",
    "HorizontalPodAutoscaler": "horizontalpodautoscalers.v2.autoscaling",
    "PodDisruptionBudget": "poddisruptionbudgets.policy",
    "NetworkPolicy": "networkpolicies.networking.k8s.io",
}

# These can hold credentials, so we ask for the server-side table and keep only the names.
NAMES_ONLY = {"Secret": "secrets", "ConfigMap": "configmaps"}

Runner = Callable[[Sequence[str]], str]


class CollectError(RuntimeError):
    """The cluster or the snapshot could not be read at all."""


def run_kubectl(args: Sequence[str]) -> str:
    try:
        done = subprocess.run(
            ["kubectl", *args], capture_output=True, text=True, timeout=60, check=False
        )
    except FileNotFoundError as exc:
        raise CollectError("kubectl is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise CollectError(f"kubectl {' '.join(args)} timed out") from exc
    if done.returncode != 0:
        raise CollectError(done.stderr.strip() or f"kubectl exited with {done.returncode}")
    return done.stdout


def _parse_names(output: str) -> list[Obj]:
    rows = (line.split() for line in output.splitlines())
    return [{"metadata": {"namespace": r[0], "name": r[1]}} for r in rows if len(r) >= 2]


def _strip_environment(pod: Obj) -> None:
    """Drop literal env values. People do put passwords there, and no rule needs them."""
    pod["metadata"].pop("annotations", None)
    spec = pod.get("spec", {})
    for container in [*spec.get("containers", []), *spec.get("initContainers", [])]:
        for env in container.get("env") or []:
            env.pop("value", None)


def from_cluster(context: str | None = None, run: Runner = run_kubectl) -> Snapshot:
    prefix = ["--context", context] if context else []
    snapshot = Snapshot(taken_at=datetime.now(UTC))

    for kind, resource in RESOURCES.items():
        try:
            output = run([*prefix, "get", resource, "-A", "-o", "json"])
            snapshot.objects[kind] = json.loads(output)["items"]
        except CollectError as exc:
            # Pods come first. Without them there is nothing to diagnose, so stop right away.
            if kind == "Pod":
                raise CollectError(f"cannot list pods: {exc}") from exc
            snapshot.unavailable[kind] = str(exc)

    # Do not add "-o" here. Every other format, custom-columns included, makes kubectl download
    # the full objects. The default table is rendered by the API server without the data field.
    for kind, resource in NAMES_ONLY.items():
        try:
            table = run([*prefix, "get", resource, "-A", "--no-headers"])
            snapshot.objects[kind] = _parse_names(table)
        except CollectError as exc:
            snapshot.unavailable[kind] = str(exc)

    for pod in snapshot.all("Pod"):
        _strip_environment(pod)
    return snapshot


def save(snapshot: Snapshot, path: Path) -> None:
    document = {
        "taken_at": snapshot.taken_at.isoformat(),
        "objects": snapshot.objects,
        "unavailable": snapshot.unavailable,
    }
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def load(path: Path) -> Snapshot:
    try:
        document = json.loads(path.read_text())
        return Snapshot(
            taken_at=datetime.fromisoformat(document["taken_at"]),
            objects=document["objects"],
            unavailable=document.get("unavailable", {}),
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CollectError(f"{path} is not a kubetriage snapshot: {exc}") from exc
