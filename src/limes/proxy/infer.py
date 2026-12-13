"""Infer a Context from OpenAI-style chat messages.

This is WEAK provenance: it trusts the client's roles.

    system / developer -> SYSTEM
    user               -> USER
    assistant          -> USER   (known gap: prior model output is not DATA)
    tool / function    -> DATA   (origin tool:<tool_call_id or name>)
    anything else      -> DATA   (unrecognized means untrusted)

Retrieved documents pasted into a user message are therefore NOT fenced
or scanned. The server prints a warning about this at startup.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from limes.context import Context, Origin

_UNSAFE_REF = re.compile(r"[^A-Za-z0-9_.:/@?=&%#+~\-]")
_SYSTEM_ROLES = frozenset({"system", "developer"})
_USER_ROLES = frozenset({"user", "assistant"})
_TOOL_ROLES = frozenset({"tool", "function"})


def _safe_ref(value: object) -> str:
    text = _UNSAFE_REF.sub("_", str(value))[:256]
    return text or "unknown"


def message_text(content: Any) -> str:
    """Text of a message's content: a string or a list of parts."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(parts)
    return str(content)


def infer_context(messages: Sequence[dict[str, Any]]) -> Context:
    ctx = Context()
    for message in messages:
        role = str(message.get("role", "")).lower()
        text = message_text(message.get("content"))
        if role in _SYSTEM_ROLES:
            ctx = ctx.system(text)
        elif role in _USER_ROLES:
            ctx = ctx.user(text)
        elif role in _TOOL_ROLES:
            ref = message.get("tool_call_id") or message.get("name") or "unknown"
            ctx = ctx.data(text, origin=Origin(channel="tool", ref=_safe_ref(ref)))
        else:
            ctx = ctx.data(
                text, origin=Origin(channel="role", ref=_safe_ref(role or "none"))
            )
    return ctx
