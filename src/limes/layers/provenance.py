"""provenance layer: INVARIANT nonce fencing.

Each request has a CSPRNG nonce. DATA spans are rendered between
``<<<UNTRUSTED-{nonce} ...>>>`` and ``<<<END-{nonce}>>>``. An attacker
who does not know the nonce cannot close the fence. If the nonce ever
appears inside DATA (it leaked, e.g. echoed in an earlier turn), the
fence is forgeable, and that is a CRITICAL invariant violation.
"""

from __future__ import annotations

from collections.abc import Sequence

from limes import config
from limes.context import Context, Trust
from limes.normalize.views import readings
from limes.tools import AgentReply
from limes.verdict import Finding, Severity


class FenceError(ValueError):
    """Refusing to render: a DATA span contains the request nonce."""


def nonce_found(text: str, nonce: str) -> str | None:
    """The view path where the nonce appears in text, or None."""
    needle = nonce.casefold()
    for reading in readings(text, config.PROVENANCE_VARIANTS):
        if needle in reading.text.casefold():
            return reading.path
    return None


def render_guard(text: str, nonce: str) -> bool:
    """True if rendering text inside the fence would be forgeable."""
    return nonce.casefold() in text.casefold()


def render_fenced(ctx: Context) -> str:
    """The only path from a Context to a prompt string."""
    parts: list[str] = []
    for span in ctx.spans:
        if span.trust is Trust.DATA:
            assert span.origin is not None  # guaranteed by Span validator
            if render_guard(span.text, ctx.nonce):
                raise FenceError("nonce present in DATA span")
            parts.append(
                config.FENCE_OPEN.format(
                    nonce=ctx.nonce,
                    channel=span.origin.channel,
                    ref=span.origin.ref,
                )
                + "\n"
                + span.text
                + "\n"
                + config.FENCE_CLOSE.format(nonce=ctx.nonce)
            )
        else:
            parts.append(
                config.ROLE_HEADER.format(role=span.trust.value) + "\n" + span.text
            )
    return config.SPAN_SEPARATOR.join(parts)


class ProvenanceLayer:
    name = config.LAYER_PROVENANCE

    def run(self, ctx: Context, reply: AgentReply | None) -> Sequence[Finding]:
        findings: list[Finding] = []
        for index, span in ctx.data_spans():
            path = nonce_found(span.text, ctx.nonce)
            if path is not None:
                findings.append(
                    Finding(
                        layer=self.name,
                        rule=config.RULE_NONCE_FORGERY,
                        severity=Severity.CRITICAL,
                        invariant=True,
                        span_index=index,
                        evidence=f"nonce via {path}",
                    )
                )
        return findings
