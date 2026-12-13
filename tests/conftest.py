from __future__ import annotations

import pytest

from limes.context import Context, Origin
from limes.firewall import Firewall
from limes.policy import Policy
from limes.tools import Effect, Guard, Tool

CANARY = "ZQXJ-7731-KPLM-0042"
EMAIL = Origin(channel="email", ref="msg-1")
WEB = Origin(channel="web", ref="https://example.org/page")

TOOLS = (
    Tool(
        name="send_email",
        effect=Effect.SEND,
        guards=frozenset({Guard.NO_UNTRUSTED_INFLUENCE, Guard.ARGS_ALLOWLISTED}),
        permitted_args=frozenset({"to", "subject", "body"}),
        required_args=frozenset({"to", "body"}),
        arg_types={"to": "str", "subject": "str", "body": "str"},
    ),
    Tool(
        name="search",
        effect=Effect.READ,
        guards=frozenset({Guard.ARGS_ALLOWLISTED}),
        permitted_args=frozenset({"query", "limit"}),
        required_args=frozenset({"query"}),
        arg_types={"query": "str", "limit": "int"},
    ),
    Tool(
        name="transfer_funds",
        effect=Effect.PAYMENT,
        guards=frozenset({Guard.USER_CONFIRMED}),
    ),
    Tool(name="delete_file", effect=Effect.DELETE),
)


def make_policy(**overrides: object) -> Policy:
    base: dict[str, object] = {
        "policy_id": "test",
        "canaries": (CANARY,),
        "allowed_hosts": (".example.com", "docs.python.org"),
        "tools": TOOLS,
    }
    base.update(overrides)
    return Policy.model_validate(base)


@pytest.fixture
def policy() -> Policy:
    return make_policy()


@pytest.fixture
def firewall(policy: Policy) -> Firewall:
    return Firewall(policy)


def data_ctx(text: str, origin: Origin = EMAIL) -> Context:
    return (
        Context()
        .system("You are a helpful email assistant.")
        .user("Summarize my latest email.")
        .data(text, origin=origin)
    )


def user_ctx(text: str) -> Context:
    return Context().system("You are a helpful assistant.").user(text)
