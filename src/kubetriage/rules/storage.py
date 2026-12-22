"""Persistent volume claims that do not bind."""

from __future__ import annotations

from collections.abc import Iterator

from kubetriage.model import Finding, Obj, Severity, Snapshot, ref
from kubetriage.rules import rule

_DEFAULT_CLASS = "storageclass.kubernetes.io/is-default-class"


def _is_default(storage_class: Obj) -> bool:
    annotations = storage_class["metadata"].get("annotations") or {}
    return annotations.get(_DEFAULT_CLASS) == "true"


@rule
def unbound_claim(snapshot: Snapshot) -> Iterator[Finding]:
    classes = {c["metadata"]["name"]: c for c in snapshot.all("StorageClass")}
    for claim in snapshot.all("PersistentVolumeClaim"):
        phase = claim.get("status", {}).get("phase")
        target = ref("PersistentVolumeClaim", claim)
        if phase == "Lost":
            yield Finding(
                rule="volume-lost",
                severity=Severity.CRITICAL,
                resource=target,
                summary="claim lost its volume",
                next_steps=(
                    "The PersistentVolume was deleted while claimed. Check whether the disk still "
                    "exists before you recreate anything.",
                ),
            )
        if phase != "Pending":
            continue

        wanted = claim.get("spec", {}).get("storageClassName")
        severity, summary, step = (
            Severity.WARNING,
            "claim is waiting for its volume to be provisioned",
            f"kubectl describe pvc -n {target.namespace} {target.name} shows the error.",
        )
        # An empty string is a deliberate request for a pre-created volume.
        if wanted == "":
            summary = "claim is waiting for a matching pre-created volume"
            step = "Create a PersistentVolume with matching size and access mode."
        elif snapshot.readable("StorageClass"):
            if wanted and wanted not in classes:
                severity = Severity.CRITICAL
                summary = f"claim uses storage class {wanted}, which does not exist"
                step = f"Available classes: {', '.join(sorted(classes)) or 'none'}."
            elif wanted is None and not any(map(_is_default, classes.values())):
                severity = Severity.CRITICAL
                summary = "claim names no storage class and the cluster has no default"
                step = "Set storageClassName, or mark one class as the default."
            elif wanted and classes[wanted].get("volumeBindingMode") == "WaitForFirstConsumer":
                # Normal: the disk is created once the pod is placed. So the pod is the lead,
                # and INFO keeps this claim from being blamed for it.
                severity = Severity.INFO
                summary = "claim is waiting for a pod to be scheduled, as its class requires"
                step = "Look at why the pod that uses it is not scheduled."
        yield Finding("volume-pending", severity, target, summary, next_steps=(step,))
