"""Containers that do not start or do not stay up."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta

from kubetriage import pods
from kubetriage.model import Finding, Obj, Ref, Severity, Snapshot, ref
from kubetriage.rules import rule

EXIT_CODES = {
    1: "the application reported an error",
    2: "the application or shell reported a usage error",
    126: "the command exists but cannot be executed (check permissions and CPU architecture)",
    127: "the command was not found in the image",
    134: "the process aborted (SIGABRT)",
    137: "the process was killed (SIGKILL)",
    139: "the process crashed with a segmentation fault",
    143: "the process was asked to stop (SIGTERM)",
}
PULL_REASONS = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}
# A container gets this long to become ready before we call it a problem.
READY_GRACE = timedelta(minutes=2)


def _terminated(status: Obj) -> Obj:
    """The most recent exit: the current one if stopped, otherwise the previous run's."""
    now = (status.get("state") or {}).get("terminated")
    before = (status.get("lastState") or {}).get("terminated")
    found: Obj = now or before or {}
    return found


def _waiting(status: Obj) -> Obj:
    found: Obj = (status.get("state") or {}).get("waiting") or {}
    return found


def _looping(status: Obj, snapshot: Snapshot) -> bool:
    waiting = _waiting(status).get("reason") == "CrashLoopBackOff"
    return waiting or pods.is_flapping(status, snapshot.taken_at)


def _logs(pod: Ref, container: str) -> str:
    return f"kubectl logs -n {pod.namespace} {pod.name} -c {container} --previous"


@rule
def out_of_memory(snapshot: Snapshot) -> Iterator[Finding]:
    for pod in snapshot.all("Pod"):
        for spec, status in pods.containers(pod):
            if _terminated(status).get("reason") != "OOMKilled":
                continue
            limit = ((spec.get("resources") or {}).get("limits") or {}).get("memory")
            looping = _looping(status, snapshot)
            yield Finding(
                rule="out-of-memory",
                severity=Severity.CRITICAL if looping else Severity.WARNING,
                resource=ref("Pod", pod),
                summary=f"container {status['name']} was killed for running out of memory",
                evidence=(
                    f"memory limit: {limit or 'none, so the node itself ran out'}",
                    f"restarts: {status.get('restartCount', 0)}",
                ),
                next_steps=(
                    "Compare memory use over time with the limit. A steady climb means a leak; "
                    "raising the limit only delays it.",
                    "If use is flat but close to the limit, raise the limit.",
                ),
                blames=pods.node_ref(pod),
            )


@rule
def crash_loop(snapshot: Snapshot) -> Iterator[Finding]:
    for pod in snapshot.all("Pod"):
        for spec, status in pods.containers(pod):
            last = _terminated(status)
            if not _looping(status, snapshot) or last.get("reason") == "OOMKilled":
                continue
            target = ref("Pod", pod)
            code = last.get("exitCode")
            meaning = EXIT_CODES.get(code, "see the logs") if code is not None else "unknown"
            steps = [_logs(target, status["name"])]
            if code in (137, 143) and "livenessProbe" in spec:
                steps.insert(
                    0,
                    "The container was killed from outside and has a liveness probe. Check the pod "
                    "events for 'Liveness probe failed'; a slow start needs a startupProbe.",
                )
            if code == 0:
                meaning = "the process finished normally, but this workload should keep running"
            yield Finding(
                rule="crash-loop",
                severity=Severity.CRITICAL,
                resource=target,
                summary=f"container {status['name']} keeps crashing",
                evidence=(
                    f"exit code {code}: {meaning}",
                    f"restarts: {status.get('restartCount', 0)}",
                ),
                next_steps=tuple(steps),
                blames=pods.node_ref(pod),
            )


def _pull_hint(message: str) -> str:
    text = message.lower()
    if "pull policy of never" in text:
        return "imagePullPolicy is Never, so the image must already be on the node."
    if "toomanyrequests" in text or "rate limit" in text:
        return "The registry is rate limiting. Authenticate, or pull through a cache."
    if any(s in text for s in ("unauthorized", "denied", "authentication", "403", "401")):
        return (
            "The registry refused access. Check imagePullSecrets or the node's registry "
            "permissions. Some registries also answer this way when the image does not exist."
        )
    if "not found" in text or "manifest unknown" in text:
        return "The tag or digest does not exist. Check that CI pushed it."
    if any(s in text for s in ("no such host", "timeout", "connection refused")):
        return "The node cannot reach the registry. Check DNS, NAT and endpoint routing."
    return "Read the pull error in the pod events."


@rule
def image_pull(snapshot: Snapshot) -> Iterator[Finding]:
    for pod in snapshot.all("Pod"):
        for _, status in pods.containers(pod):
            waiting = _waiting(status)
            if waiting.get("reason") not in PULL_REASONS:
                continue
            message = waiting.get("message", "")
            yield Finding(
                rule="image-pull",
                severity=Severity.CRITICAL,
                resource=ref("Pod", pod),
                summary=f"container {status['name']} cannot pull its image",
                evidence=(
                    f"image: {status.get('image', 'unknown')}",
                    *([message] if message else []),
                ),
                next_steps=(_pull_hint(message),),
                blames=pods.node_ref(pod),
            )


def _references(pod: Obj) -> Iterator[tuple[str, str]]:
    """Yield every (kind, name) of ConfigMap and Secret the pod cannot start without."""
    spec = pod.get("spec", {})
    for c in [*(spec.get("initContainers") or []), *(spec.get("containers") or [])]:
        for source in c.get("envFrom") or []:
            for key, kind in (("configMapRef", "ConfigMap"), ("secretRef", "Secret")):
                if key in source and not source[key].get("optional"):
                    yield kind, source[key]["name"]
        for env in c.get("env") or []:
            origin = env.get("valueFrom") or {}
            for key, kind in (("configMapKeyRef", "ConfigMap"), ("secretKeyRef", "Secret")):
                if key in origin and not origin[key].get("optional"):
                    yield kind, origin[key]["name"]
    for volume in spec.get("volumes") or []:
        sources = [volume, *((volume.get("projected") or {}).get("sources") or [])]
        for source in sources:
            config, secret = source.get("configMap"), source.get("secret")
            if config and not config.get("optional"):
                yield "ConfigMap", config["name"]
            if secret and not secret.get("optional"):
                yield "Secret", secret.get("secretName") or secret["name"]


@rule
def missing_config(snapshot: Snapshot) -> Iterator[Finding]:
    for pod in snapshot.all("Pod"):
        # A running pod already has what it needed at start.
        stuck = pod.get("status", {}).get("phase") == "Pending" or any(
            _waiting(s).get("reason") == "CreateContainerConfigError"
            for _, s in pods.containers(pod)
        )
        if not stuck:
            continue
        namespace = pod["metadata"]["namespace"]
        missing = sorted(
            {
                f"{kind} {name}"
                for kind, name in _references(pod)
                if snapshot.readable(kind) and snapshot.get(kind, namespace, name) is None
            }
        )
        if missing:
            yield Finding(
                rule="missing-config",
                severity=Severity.CRITICAL,
                resource=ref("Pod", pod),
                summary=f"pod needs {', '.join(missing)}, which does not exist",
                next_steps=(
                    f"Create it in namespace {namespace}, or fix the name in the workload.",
                    "If an operator creates it, check that operator's logs.",
                ),
            )


@rule
def not_ready(snapshot: Snapshot) -> Iterator[Finding]:
    for pod in snapshot.all("Pod"):
        for spec, status in pods.containers(pod):
            running = (status.get("state") or {}).get("running")
            if not running or status.get("ready") or "readinessProbe" not in spec:
                continue
            started = running.get("startedAt")
            if started and snapshot.taken_at - datetime.fromisoformat(started) < READY_GRACE:
                continue
            target = ref("Pod", pod)
            yield Finding(
                rule="not-ready",
                severity=Severity.WARNING,
                resource=target,
                summary=f"container {status['name']} is running but fails its readiness probe",
                evidence=(f"running since {started or 'unknown'}",),
                next_steps=(
                    f"kubectl describe pod -n {target.namespace} {target.name} "
                    "shows the probe's response.",
                    "If the probe checks a dependency, look at that dependency first.",
                ),
                blames=pods.node_ref(pod),
            )
