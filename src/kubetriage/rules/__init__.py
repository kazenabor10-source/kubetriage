"""Rule registry. A rule is a function from a snapshot to findings."""

from __future__ import annotations

from collections.abc import Callable, Iterator

from kubetriage.model import Finding, Snapshot

Rule = Callable[[Snapshot], Iterator[Finding]]
RULES: list[Rule] = []


def rule(function: Rule) -> Rule:
    RULES.append(function)
    return function


# Importing a module registers its rules.
from kubetriage.rules import (  # noqa: E402
    networking,
    nodes,
    scaling,
    scheduling,
    storage,
    workloads,
)

__all__ = [
    "RULES",
    "Rule",
    "networking",
    "nodes",
    "rule",
    "scaling",
    "scheduling",
    "storage",
    "workloads",
]
