"""Autoscaling and disruption budgets."""

from __future__ import annotations

from collections.abc import Iterator

from kubetriage import pods
from kubetriage.model import Finding, Severity, Snapshot, ref
from kubetriage.rules import rule


@rule
def autoscaler(snapshot: Snapshot) -> Iterator[Finding]:
    for hpa in snapshot.all("HorizontalPodAutoscaler"):
        target = ref("HorizontalPodAutoscaler", hpa)
        active = pods.condition(hpa, "ScalingActive") or {}
        # ScalingDisabled means someone scaled the target to zero on purpose.
        if active.get("status") == "False" and active.get("reason") != "ScalingDisabled":
            yield Finding(
                rule="autoscaler-blind",
                severity=Severity.WARNING,
                resource=target,
                summary="autoscaler cannot read its metrics, so it will not scale",
                evidence=tuple(filter(None, (active.get("reason"), active.get("message")))),
                next_steps=(
                    "Check that metrics-server is healthy and that every container has a request "
                    "for the scaled resource.",
                ),
            )
        limited = pods.condition(hpa, "ScalingLimited") or {}
        if limited.get("status") == "True" and limited.get("reason") == "TooManyReplicas":
            yield Finding(
                rule="autoscaler-at-max",
                severity=Severity.WARNING,
                resource=target,
                summary=f"autoscaler wants more than its maximum of {hpa['spec']['maxReplicas']}",
                next_steps=("Raise maxReplicas if the nodes and dependencies can take it.",),
            )


@rule
def disruption_budget(snapshot: Snapshot) -> Iterator[Finding]:
    for budget in snapshot.all("PodDisruptionBudget"):
        status = budget.get("status", {})
        expected = status.get("expectedPods", 0)
        # When every pod is healthy and still none may go, the budget itself is the problem.
        if (
            expected > 0
            and status.get("disruptionsAllowed") == 0
            and status.get("currentHealthy", 0) >= expected
        ):
            yield Finding(
                rule="budget-blocks-drain",
                severity=Severity.WARNING,
                resource=ref("PodDisruptionBudget", budget),
                summary="budget never allows an eviction, so node drains and upgrades will hang",
                evidence=(f"{status.get('desiredHealthy')} of {expected} pods must stay up",),
                next_steps=("Add a replica or loosen the budget.",),
            )
