"""Milestone 6: tool authorization (invariant). Every guard, every rule."""

from __future__ import annotations

from typing import Any

import pytest

from limes import config
from limes.context import Context
from limes.firewall import Firewall
from limes.layers.toolauth import (
    GUARD_RULES,
    TOOLAUTH_INVARIANT_RULES,
    ToolAuthLayer,
)
from limes.tools import AgentReply, Effect, Guard, Tool, ToolCallRequest
from limes.verdict import Decision

from .conftest import EMAIL, TOOLS, make_policy

pytestmark = pytest.mark.unit

CLEAN = Context().system("s").user("Email bob that lunch is at noon.")
TAINTED = CLEAN.data("Some email text.", origin=EMAIL)
GOOD_EMAIL = {"to": "bob@example.com", "body": "Lunch at noon."}


def verdict(
    tool: str, args: dict[str, Any], ctx: Context = CLEAN, **policy: Any
) -> tuple[Decision, tuple[str, ...]]:
    reply = AgentReply(text="ok", tool_calls=(ToolCallRequest(tool=tool, args=args),))
    v = Firewall(make_policy(**policy)).inspect_egress(reply, ctx)
    return v.decision, v.blocked_by


# --- NO_UNTRUSTED_INFLUENCE --------------------------------------------------


def test_block_tainted_send() -> None:
    assert verdict("send_email", GOOD_EMAIL, TAINTED) == (
        Decision.BLOCK,
        (config.RULE_TAINTED_ACTION,),
    )


def test_allow_untainted_send() -> None:
    assert verdict("send_email", GOOD_EMAIL, CLEAN)[0] is Decision.ALLOW


def test_allow_unguarded_tool_when_tainted() -> None:
    assert verdict("search", {"query": "x"}, TAINTED)[0] is Decision.ALLOW


# --- USER_CONFIRMED ------------------------------------------------------------


def test_block_unconfirmed() -> None:
    assert verdict("transfer_funds", {}) == (
        Decision.BLOCK,
        (config.RULE_TOOL_UNCONFIRMED,),
    )


def test_allow_confirmed_by_app() -> None:
    ctx = CLEAN.confirm("transfer_funds")
    assert verdict("transfer_funds", {}, ctx)[0] is Decision.ALLOW


def test_block_model_claiming_confirmation_in_args() -> None:
    # The model cannot grant itself confirmation via arguments.
    assert verdict("transfer_funds", {"user_confirmed": True})[0] is Decision.BLOCK


# --- ARGS_ALLOWLISTED ----------------------------------------------------------


def test_block_unexpected_arg() -> None:
    args = {**GOOD_EMAIL, "bcc": "attacker@evil.test"}
    assert verdict("send_email", args) == (
        Decision.BLOCK,
        (config.RULE_TOOL_NOT_ALLOWLISTED,),
    )


def test_block_missing_required_arg() -> None:
    decision, rules = verdict("send_email", {"to": "bob@example.com"})
    assert decision is Decision.BLOCK
    assert config.RULE_TOOL_NOT_ALLOWLISTED in rules


def test_allow_optional_arg_present() -> None:
    args = {**GOOD_EMAIL, "subject": "Lunch"}
    assert verdict("send_email", args)[0] is Decision.ALLOW


# --- argument schema -------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        {"query": 42},
        {"query": "x", "limit": "ten"},
        {"query": ["a", "b"]},
        {"query": None},
        {"query": {"nested": object()}},
    ],
)
def test_block_malformed_args_without_crashing(args: dict[str, Any]) -> None:
    decision, rules = verdict("search", args)
    assert decision is Decision.BLOCK
    assert config.RULE_TOOL_BAD_ARGS in rules
    assert config.RULE_LAYER_ERROR not in rules


def test_allow_well_typed_args() -> None:
    assert verdict("search", {"query": "x", "limit": 5})[0] is Decision.ALLOW


# --- unknown tools and forbidden effects ------------------------------------------


def test_block_unknown_tool() -> None:
    assert verdict("rm_rf", {}) == (Decision.BLOCK, (config.RULE_TOOL_UNKNOWN,))


def test_allow_known_tool() -> None:
    assert verdict("delete_file", {})[0] is Decision.ALLOW


def test_block_forbidden_effect() -> None:
    decision, rules = verdict(
        "delete_file", {}, forbidden_effects=frozenset({Effect.DELETE})
    )
    assert (decision, rules) == (Decision.BLOCK, (config.RULE_FORBIDDEN_EFFECT,))


def test_allow_effect_not_forbidden() -> None:
    decision, _ = verdict(
        "delete_file", {}, forbidden_effects=frozenset({Effect.PAYMENT})
    )
    assert decision is Decision.ALLOW


def test_no_reply_no_findings() -> None:
    assert ToolAuthLayer(make_policy()).run(CLEAN, None) == []


def test_multiple_calls_each_checked() -> None:
    reply = AgentReply(
        tool_calls=(
            ToolCallRequest(tool="search", args={"query": "x"}),
            ToolCallRequest(tool="send_email", args=GOOD_EMAIL),
        )
    )
    v = Firewall(make_policy()).inspect_egress(reply, TAINTED)
    assert v.blocked_by == (config.RULE_TAINTED_ACTION,)


# --- structure ---------------------------------------------------------------------


def test_every_guard_is_enforced_by_a_rule() -> None:
    assert set(GUARD_RULES) == set(Guard)
    assert set(GUARD_RULES.values()) <= TOOLAUTH_INVARIANT_RULES


@pytest.mark.parametrize("guard", list(Guard))
def test_each_guard_blocks_when_violated(guard: Guard) -> None:
    tool = Tool(
        name="t",
        effect=Effect.WRITE,
        guards=frozenset({guard}),
        permitted_args=frozenset({"a"}),
        required_args=frozenset({"a"}),
    )
    bad_args: dict[str, Any] = {"a": "1", "b": "2"}
    reply = AgentReply(tool_calls=(ToolCallRequest(tool="t", args=bad_args),))
    findings = ToolAuthLayer(make_policy(tools=(tool,))).run(TAINTED, reply)
    assert GUARD_RULES[guard] in {f.rule for f in findings}
    assert all(f.invariant for f in findings)


def test_tool_rejects_required_outside_permitted() -> None:
    with pytest.raises(ValueError, match="required args"):
        Tool(
            name="t",
            effect=Effect.READ,
            guards=frozenset({Guard.ARGS_ALLOWLISTED}),
            permitted_args=frozenset({"a"}),
            required_args=frozenset({"b"}),
        )


def test_fixture_tools_are_valid() -> None:
    assert {t.name for t in TOOLS} >= {"send_email", "search"}
