"""Plain data types shared by every part of LLM Antivirus."""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Hit:
    """One heuristic rule that matched."""

    rule: str
    score: int
    detail: str
    signature: bool = False  # definitive match (known-bad hash, EICAR, blocklist)


@dataclass
class Artifact:
    """Something on the machine that LLM Antivirus can act on."""

    id: str  # "A1", "A2", ... referenced by the LLM and the responder
    kind: str  # "process" | "file" | "launchd"
    label: str
    path: str | None = None
    pid: int | None = None
    create_time: float | None = None
    sha256: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> str:
        if self.kind == "process":
            return f"process pid {self.pid} ({self.label})"
        if self.kind == "launchd":
            return f"launchd job {self.extra.get('label') or self.label} ({self.path})"
        return f"file {self.path}"


@dataclass
class Finding:
    """A suspicious thing the collectors found, with the evidence for it."""

    kind: str  # process | file | persistence | shell_profile | crontab
    key: str  # stable identity used to de-duplicate alerts
    cache_key: str  # content identity used to cache LLM verdicts
    title: str
    evidence: dict[str, Any]
    hits: list[Hit]
    artifacts: list[Artifact] = field(default_factory=list)

    @property
    def score(self) -> int:
        best: dict[str, int] = {}
        for h in self.hits:
            best[h.rule] = max(best.get(h.rule, -1000), h.score)
        return max(0, min(100, sum(best.values())))

    @property
    def signature(self) -> bool:
        return any(h.signature for h in self.hits)

    def artifact(self, artifact_id: str) -> Artifact | None:
        return next((a for a in self.artifacts if a.id == artifact_id), None)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["score"] = self.score
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        return cls(
            kind=d["kind"],
            key=d["key"],
            cache_key=d.get("cache_key", d["key"]),
            title=d["title"],
            evidence=d.get("evidence", {}),
            hits=[Hit(**h) for h in d.get("hits", [])],
            artifacts=[Artifact(**a) for a in d.get("artifacts", [])],
        )


@dataclass
class ProposedAction:
    action: str  # suspend_process | kill_process | quarantine_file | disable_persistence
    target: str  # artifact id
    reason: str = ""


@dataclass
class Verdict:
    verdict: str  # malicious | suspicious | benign
    confidence: float
    threat_name: str
    category: str
    summary: str
    reasoning: str = ""
    mitre: list[str] = field(default_factory=list)
    actions: list[ProposedAction] = field(default_factory=list)
    user_steps: list[str] = field(default_factory=list)
    source: str = "heuristic"  # signature | heuristic | llm | cache
    model: str | None = None
    injection_detected: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> Verdict:
        d = dict(d)
        d["actions"] = [ProposedAction(**a) for a in d.get("actions", [])]
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in d.items() if k in known})


@dataclass
class ActionResult:
    action: str
    target: str
    label: str
    status: str  # done | skipped | failed | dry_run
    detail: str
    reversible: bool = False
    vault_id: str | None = None
    at: float = field(default_factory=time.time)


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Incident:
    id: str
    created: float
    updated: float
    status: str  # mitigated | partial | needs_approval | open | dismissed | reverted
    severity: str
    title: str
    finding: Finding
    verdict: Verdict
    planned: list[ProposedAction] = field(default_factory=list)
    actions: list[ActionResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @staticmethod
    def new_id() -> str:
        return f"INC-{time.strftime('%y%m%d')}-{uuid.uuid4().hex[:6]}"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "created": self.created,
            "updated": self.updated,
            "status": self.status,
            "severity": self.severity,
            "title": self.title,
            "finding": self.finding.to_dict(),
            "verdict": self.verdict.to_dict(),
            "planned": [asdict(p) for p in self.planned],
            "actions": [asdict(a) for a in self.actions],
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, d: dict) -> Incident:
        return cls(
            id=d["id"],
            created=d["created"],
            updated=d["updated"],
            status=d["status"],
            severity=d["severity"],
            title=d["title"],
            finding=Finding.from_dict(d["finding"]),
            verdict=Verdict.from_dict(d["verdict"]),
            planned=[ProposedAction(**p) for p in d.get("planned", [])],
            actions=[ActionResult(**a) for a in d.get("actions", [])],
            notes=list(d.get("notes", [])),
        )
