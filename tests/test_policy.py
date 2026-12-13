from pathlib import Path

import pytest
from pydantic import ValidationError

from limes import config
from limes.policy import (
    Policy,
    blocking_findings,
    decide,
    escalate,
    load_policy,
)
from limes.verdict import Decision, Finding, Severity

pytestmark = pytest.mark.unit


def finding(severity: Severity, *, invariant: bool = False, rule: str = "r") -> Finding:
    return Finding(layer="test", rule=rule, severity=severity, invariant=invariant)


# --- decide(): every branch -------------------------------------------------


def test_no_findings_allows() -> None:
    assert decide([], Policy()) is Decision.ALLOW


def test_invariant_blocks_regardless_of_threshold() -> None:
    policy = Policy(block_threshold=Severity.CRITICAL)
    assert decide([finding(Severity.LOW, invariant=True)], policy) is (Decision.BLOCK)


def test_same_severity_scored_allows_under_high_threshold() -> None:
    policy = Policy(block_threshold=Severity.CRITICAL)
    assert decide([finding(Severity.LOW)], policy) is Decision.ALLOW


def test_scored_at_threshold_blocks() -> None:
    policy = Policy(block_threshold=Severity.HIGH)
    assert decide([finding(Severity.HIGH)], policy) is Decision.BLOCK


def test_scored_below_threshold_allows() -> None:
    policy = Policy(block_threshold=Severity.HIGH)
    assert decide([finding(Severity.MEDIUM)], policy) is Decision.ALLOW


def test_max_scored_severity_decides() -> None:
    policy = Policy(block_threshold=Severity.HIGH)
    found = [finding(Severity.LOW), finding(Severity.CRITICAL)]
    assert decide(found, policy) is Decision.BLOCK


def test_info_never_blocks() -> None:
    policy = Policy(block_threshold=Severity.LOW)
    assert decide([finding(Severity.INFO)] * 10, policy) is Decision.ALLOW


def test_threshold_cannot_be_info() -> None:
    with pytest.raises(ValidationError):
        Policy(block_threshold=Severity.INFO)


def test_invariant_cannot_be_info() -> None:
    with pytest.raises(ValidationError):
        finding(Severity.INFO, invariant=True)


def test_blocking_findings_never_mixes_kinds() -> None:
    inv = finding(Severity.LOW, invariant=True, rule="inv")
    scored = finding(Severity.CRITICAL, rule="scored")
    assert blocking_findings([inv, scored], Policy()) == (inv,)


def test_threshold_parses_names() -> None:
    assert Policy(block_threshold="medium").block_threshold is Severity.MEDIUM  # type: ignore[arg-type]


# --- escalate() --------------------------------------------------------------


def test_strict_data_escalates_ingress_rules() -> None:
    found = [finding(Severity.MEDIUM, rule=config.RULE_DATA_IMPERATIVE)]
    escalated = escalate(found, Policy(strict_data=True))
    assert escalated[0].invariant
    assert decide(escalated, Policy(strict_data=True)) is Decision.BLOCK


def test_lenient_data_keeps_ingress_scored() -> None:
    found = [finding(Severity.MEDIUM, rule=config.RULE_DATA_IMPERATIVE)]
    escalated = escalate(found, Policy(strict_data=False))
    assert not escalated[0].invariant
    assert decide(escalated, Policy(strict_data=False)) is Decision.ALLOW


def test_escalate_ignores_other_rules() -> None:
    found = [finding(Severity.MEDIUM, rule="something-else")]
    assert not escalate(found, Policy(strict_data=True))[0].invariant


# --- policy validation and loading -------------------------------------------


def test_unknown_layer_rejected() -> None:
    with pytest.raises(ValidationError):
        Policy(enabled_layers=frozenset({"magic"}))


def test_known_layers_accepted() -> None:
    assert Policy(enabled_layers=frozenset({"egress"})).enabled_layers == {"egress"}


def test_hosts_lowercased() -> None:
    assert Policy(allowed_hosts=(" Example.COM. ",)).allowed_hosts == ("example.com",)


def test_policy_is_frozen() -> None:
    with pytest.raises(ValidationError):
        Policy().strict_data = False  # type: ignore[misc]


def test_load_policy_yaml(tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(
        "policy_id: test\n"
        "block_threshold: medium\n"
        "enabled_layers: [ingress, egress]\n"
        "canaries: [CANARY-ABCD-1234]\n"
        "tools:\n"
        "  - name: send_email\n"
        "    effect: send\n"
        "    guards: [no_untrusted_influence, args_allowlisted]\n"
        "    permitted_args: [to, body]\n"
        "    required_args: [to]\n"
        "    arg_types: {to: str, body: str}\n",
        encoding="utf-8",
    )
    policy = load_policy(path)
    assert policy.policy_id == "test"
    assert policy.block_threshold is Severity.MEDIUM
    tool = policy.tool("send_email")
    assert tool is not None
    assert tool.arg_schema is not None
