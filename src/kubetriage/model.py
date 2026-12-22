"""Core types shared by every rule."""

from __future__ import annotations

import enum
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

Obj = dict[str, Any]


class Severity(enum.IntEnum):
    INFO = 1
    WARNING = 2
    CRITICAL = 3


@dataclass(frozen=True, order=True)
class Ref:
    """Identifies one object. Cluster-scoped objects have an empty namespace."""

    kind: str
    namespace: str
    name: str

    def __str__(self) -> str:
        return "/".join(part for part in (self.kind, self.namespace, self.name) if part)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    resource: Ref
    summary: str
    evidence: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = ()
    # Objects whose own findings would explain this one.
    blames: tuple[Ref, ...] = ()
    # Set by correlation. A finding with a cause is a symptom.
    caused_by: Ref | None = None
    # Other replicas with the same problem, folded into this finding.
    also: tuple[Ref, ...] = ()

    def with_cause(self, cause: Ref) -> Finding:
        return replace(self, caused_by=cause)


def ref(kind: str, obj: Obj) -> Ref:
    meta = obj.get("metadata", {})
    return Ref(kind, meta.get("namespace", ""), meta.get("name", ""))


@dataclass
class Snapshot:
    """Everything the rules may look at. Rules never call the cluster themselves."""

    taken_at: datetime
    objects: dict[str, list[Obj]] = field(default_factory=dict)
    # Kinds we failed to read. Rules must not report these objects as missing.
    unavailable: dict[str, str] = field(default_factory=dict)

    def all(self, kind: str) -> list[Obj]:
        return self.objects.get(kind, [])

    def in_namespace(self, kind: str, namespace: str) -> Iterator[Obj]:
        return (o for o in self.all(kind) if o["metadata"].get("namespace", "") == namespace)

    def get(self, kind: str, namespace: str, name: str) -> Obj | None:
        for obj in self.in_namespace(kind, namespace):
            if obj["metadata"]["name"] == name:
                return obj
        return None

    def readable(self, *kinds: str) -> bool:
        return not any(kind in self.unavailable for kind in kinds)
