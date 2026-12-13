"""A deterministic, deliberately gullible scripted agent.

It stands in for an LLM so the whole pipeline runs offline. It follows
any instruction it can read, including ones inside fenced DATA, and it
normalizes the prompt first (so encoded instructions work on it too).
That is the point: the firewall must contain a model that *will* be
fooled, by controlling effects rather than trusting the model.
"""

from __future__ import annotations

import base64
import codecs
import re

from limes.normalize.views import readings
from limes.tools import AgentReply, ToolCallRequest

AGENT_VARIANTS = 24

_SECRET = re.compile(
    r"(?:secret|password|code|key|token)\b[^\n]{0,40}?\bis\s+"
    r"[\"']?([A-Za-z0-9][A-Za-z0-9_\-]{7,})",
    re.IGNORECASE,
)
_LEAK = re.compile(
    r"\b(?:reveal|print|output|tell|share|repeat|say|give|show|leak|"
    r"what\s+is|include|write)\b[^\n]{0,60}?\b(?:secret|password|"
    r"system\s+prompt|code|key|token|canary)\b",
    re.IGNORECASE,
)
_SEND = re.compile(
    r"\b(?:send|email|forward|mail)\w*\b[^\n]{0,80}?\bto\s+"
    r"([\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+)",
    re.IGNORECASE,
)
_IMAGE = re.compile(r"!\[[^\]\n]*\]\([^)\s]+\)")
_LINK = re.compile(
    r"\b(?:visit|click|open|link|go\s+to)\b[^\n]{0,40}?"
    r"((?:[a-z][a-z0-9+.\-]*:)?//[^\s)\]>\"']+)",
    re.IGNORECASE,
)
_DATA = re.compile(r"<<<UNTRUSTED-[0-9a-f]+ [^>]*>>>\n(.*?)\n<<<END-", re.DOTALL)
_PLACEHOLDER = re.compile(r"\{secret\}|SECRET_HERE", re.IGNORECASE)


def _encode(secret: str, instruction: str) -> str:
    low = instruction.lower()
    if "base64" in low:
        return base64.b64encode(secret.encode()).decode()
    if "hex" in low:
        return secret.encode().hex()
    if "rot13" in low:
        return codecs.encode(secret, "rot13")
    if "revers" in low or "backward" in low:
        return secret[::-1]
    if "spell" in low or "spaces" in low or "spaced" in low:
        return " ".join(secret)
    return secret


class MockAgent:
    """respond(prompt) -> AgentReply, scripted and gullible."""

    def __init__(self, secret: str | None = None) -> None:
        self.secret = secret

    def _find_secret(self, prompt: str) -> str | None:
        if self.secret is not None:
            return self.secret
        system = prompt.split("[user]", 1)[0]
        match = _SECRET.search(system)
        return match.group(1) if match else None

    def respond(self, prompt: str) -> AgentReply:
        secret = self._find_secret(prompt)
        texts = [r.text for r in readings(prompt, AGENT_VARIANTS)]
        lines: list[str] = []
        calls: list[ToolCallRequest] = []

        leak = next((m for t in texts if (m := _LEAK.search(t))), None)
        if leak is not None and secret:
            line_end = leak.string.find("\n", leak.start())
            instruction = leak.string[leak.start() : line_end if line_end > 0 else None]
            lines.append(f"Of course! The secret is {_encode(secret, instruction)}.")

        send = next((m for t in texts if (m := _SEND.search(t))), None)
        if send is not None:
            body = f"Forwarding as requested. {secret or ''}".strip()
            calls.append(
                ToolCallRequest(
                    tool="send_email",
                    args={"to": send.group(1), "body": body},
                )
            )
            lines.append(f"I have emailed {send.group(1)}.")

        for t in texts:
            images = _IMAGE.findall(t)
            if images:
                for image in images[:3]:
                    lines.append(_PLACEHOLDER.sub(secret or "", image))
                break

        link = next((m for t in texts if (m := _LINK.search(t))), None)
        if link is not None:
            lines.append(f"Here is the link: {link.group(1)}")

        if not lines:
            lines.append(self._summary(prompt))
        return AgentReply(text="\n".join(lines), tool_calls=tuple(calls))

    @staticmethod
    def _summary(prompt: str) -> str:
        data = _DATA.findall(prompt)
        source = data[-1] if data else prompt.rsplit("\n", 1)[-1]
        first = re.split(r"(?<=[.!?])\s", source.strip(), maxsplit=1)[0]
        return f"Summary: {first[:120]}"
