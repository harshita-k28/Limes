"""The interface every layer implements."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from limes.context import Context
from limes.tools import AgentReply
from limes.verdict import Finding


class Layer(Protocol):
    name: str

    def run(self, ctx: Context, reply: AgentReply | None) -> Sequence[Finding]:
        """Inspect and report. Raising is allowed: the firewall turns any
        exception into a fail-closed ``layer-error`` finding."""
        ...
