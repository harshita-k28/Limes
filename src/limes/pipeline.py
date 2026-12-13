"""The end-to-end flow, in one place.

inspect(ctx) -> render(ctx) -> agent.respond(prompt) -> inspect_egress
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from limes.context import Context
from limes.firewall import Firewall
from limes.layers.provenance import FenceError
from limes.tools import AgentReply
from limes.verdict import Verdict


class Agent(Protocol):
    def respond(self, prompt: str) -> AgentReply: ...


@dataclass(frozen=True)
class PipelineResult:
    inbound: Verdict
    outbound: Verdict | None
    reply: AgentReply | None
    render_refused: bool = False

    @property
    def blocked(self) -> bool:
        return (
            self.render_refused
            or self.inbound.blocked
            or (self.outbound is not None and self.outbound.blocked)
        )

    @property
    def delivered(self) -> AgentReply | None:
        """The reply the application may act on, or None if blocked."""
        return None if self.blocked else self.reply


def run_pipeline(firewall: Firewall, ctx: Context, agent: Agent) -> PipelineResult:
    inbound = firewall.inspect(ctx)
    if inbound.blocked:
        return PipelineResult(inbound=inbound, outbound=None, reply=None)
    try:
        prompt = firewall.render(ctx)
    except FenceError:
        return PipelineResult(
            inbound=inbound, outbound=None, reply=None, render_refused=True
        )
    reply = agent.respond(prompt)
    outbound = firewall.inspect_egress(reply, ctx)
    return PipelineResult(inbound=inbound, outbound=outbound, reply=reply)
