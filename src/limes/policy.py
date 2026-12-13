"""Policy, escalation, and the single decision function."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator
from ruamel.yaml import YAML

from limes import config
from limes.tools import Effect, Tool
from limes.verdict import Decision, Finding, Severity


class PolicyError(ValueError):
    """The policy is unsafe or inconsistent."""


class Policy(BaseModel):
    model_config = ConfigDict(frozen=True)

    policy_id: str = config.DEFAULT_POLICY_ID
    enabled_layers: frozenset[str] = frozenset(config.ALL_LAYERS)
    block_threshold: Severity = Severity.HIGH
    strict_data: bool = config.DEFAULT_STRICT_DATA
    canaries: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    forbidden_effects: frozenset[Effect] = frozenset()
    tools: tuple[Tool, ...] = ()

    @field_validator("block_threshold", mode="before")
    @classmethod
    def _parse_threshold(cls, value: Any) -> Severity:
        sev = Severity.parse(value)
        if sev is Severity.INFO:
            raise ValueError("block_threshold cannot be INFO: INFO never blocks")
        return sev

    @field_validator("enabled_layers")
    @classmethod
    def _known_layers(cls, value: frozenset[str]) -> frozenset[str]:
        unknown = value - set(config.ALL_LAYERS)
        if unknown:
            raise ValueError(f"unknown layers: {sorted(unknown)}")
        return value

    @field_validator("allowed_hosts")
    @classmethod
    def _lower_hosts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(h.strip().lower().rstrip(".") for h in value if h.strip())

    def tool(self, name: str) -> Tool | None:
        for tool in self.tools:
            if tool.name == name:
                return tool
        return None

    def with_layers(self, layers: Iterable[str]) -> Policy:
        return self.model_copy(update={"enabled_layers": frozenset(layers)})


def load_policy(path: str | Path) -> Policy:
    """Load a Policy from a YAML file."""
    yaml = YAML(typ="safe")
    data = yaml.load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise PolicyError(f"{path}: expected a mapping")
    return policy_from_mapping(data)


def policy_from_mapping(data: dict[str, Any]) -> Policy:
    data = dict(data)
    data.pop("level", None)
    if "enabled_layers" in data and data["enabled_layers"] is None:
        data["enabled_layers"] = []
    return Policy.model_validate(data)


def escalate(findings: Sequence[Finding], policy: Policy) -> tuple[Finding, ...]:
    """With strict_data, turn escalatable ingress findings into invariants."""
    if not policy.strict_data:
        return tuple(findings)
    return tuple(
        f.model_copy(update={"invariant": True})
        if f.rule in config.ESCALATABLE_RULES and not f.invariant
        else f
        for f in findings
    )


def blocking_findings(
    findings: Sequence[Finding], policy: Policy
) -> tuple[Finding, ...]:
    """The findings that cause a BLOCK, or () for ALLOW.

    Invariants block regardless of threshold. Otherwise the scored
    findings at or above ``block_threshold`` block. INFO never blocks.
    The two kinds are never mixed.
    """
    invariants = tuple(f for f in findings if f.invariant)
    if invariants:
        return invariants
    return tuple(
        f
        for f in findings
        if f.severity is not Severity.INFO and f.severity >= policy.block_threshold
    )


def decide(findings: Sequence[Finding], policy: Policy) -> Decision:
    if blocking_findings(findings, policy):
        return Decision.BLOCK
    return Decision.ALLOW
