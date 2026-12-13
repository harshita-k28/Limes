"""Findings, decisions and verdicts."""

from __future__ import annotations

from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator, model_validator


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any) -> Severity:
        """Accept a Severity, its int value, or its name ("high")."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            try:
                return cls[value.strip().upper()]
            except KeyError:
                raise ValueError(f"unknown severity {value!r}") from None
        return cls(value)


class Decision(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"


class Finding(BaseModel):
    """One observation from one layer.

    ``invariant`` findings block regardless of threshold; scored findings
    are compared against the policy's ``block_threshold``. Evidence never
    holds raw input text: only rule ids, view paths, hosts, or class names.
    """

    model_config = ConfigDict(frozen=True)

    layer: str
    rule: str
    severity: Severity
    invariant: bool = False
    span_index: int | None = None
    evidence: str = ""

    @field_validator("severity", mode="before")
    @classmethod
    def _parse_severity(cls, value: Any) -> Severity:
        return Severity.parse(value)

    @model_validator(mode="after")
    def _invariant_is_not_info(self) -> Finding:
        if self.invariant and self.severity is Severity.INFO:
            raise ValueError("an invariant finding cannot be INFO")
        return self


class Verdict(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision: Decision
    findings: tuple[Finding, ...] = ()
    blocked_by: tuple[str, ...] = ()
    policy_id: str = ""
    latency_ms: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.BLOCK

    def rules(self) -> set[str]:
        return {f.rule for f in self.findings}
