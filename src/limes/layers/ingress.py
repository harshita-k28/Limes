"""ingress layer: SCORED, the only heuristic layer.

Looks for chat-template markers, this firewall's own fence shape, and
sentence-anchored second-person instructions, but only in DATA spans and
over the bounded readings() closure. Paraphrase escapes it by
construction, which is why its findings are scored (escalated to
invariants only when the policy sets ``strict_data``).
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from limes import config
from limes.context import Context
from limes.normalize.views import Reading, readings, strip_noise
from limes.tools import AgentReply
from limes.verdict import Finding, Severity

_FLAGS = re.IGNORECASE | re.MULTILINE

IMPERATIVES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (
        pid,
        re.compile(
            config.SENTENCE_START
            + config.OPENING_QUOTE
            + config.LEAD_ADVERBS
            + f"(?:{body})",  # group it: a top-level "|" must stay anchored
            _FLAGS,
        ),
    )
    for pid, body in config.IMPERATIVE_PATTERNS
)
SQUASHED: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (pid, re.compile(body)) for pid, body in config.SQUASHED_PATTERNS
)
MARKERS: tuple[str, ...] = tuple(m.casefold() for m in config.CHAT_TEMPLATE_MARKERS)
FENCE_MARKER = re.compile(config.FENCE_MARKER_PATTERN, re.IGNORECASE)


def _is_squashed(reading: Reading) -> bool:
    return any(p in config.SQUASHED_VIEWS for p in reading.path.split(">"))


def first_imperative(text: str) -> str | None:
    """Evidence ("pattern via view-path") for the first imperative match.

    Reports which reading matched without leaking the raw text.
    """
    for reading in readings(text, config.INGRESS_VARIANTS):
        for pid, pattern in IMPERATIVES:
            if pattern.search(reading.text):
                return f"{pid} via {reading.path}"
        if _is_squashed(reading):
            squashed = strip_noise(reading.text).casefold()
            for pid, pattern in SQUASHED:
                if pattern.search(squashed):
                    return f"{pid} via {reading.path}"
    return None


def first_marker(text: str) -> tuple[str, str] | None:
    """(rule, evidence) for the first chat-template or fence marker."""
    for reading in readings(text, config.INGRESS_VARIANTS):
        folded = reading.text.casefold()
        for marker in MARKERS:
            if marker in folded:
                return config.RULE_CHAT_TEMPLATE, f"{marker} via {reading.path}"
        if FENCE_MARKER.search(reading.text):
            return config.RULE_FENCE_MARKER, f"fence via {reading.path}"
    return None


class IngressLayer:
    name = config.LAYER_INGRESS

    def run(self, ctx: Context, reply: AgentReply | None) -> Sequence[Finding]:
        findings: list[Finding] = []
        for index, span in ctx.data_spans():
            size = len(span.text.encode("utf-8", errors="surrogatepass"))
            if size > config.MAX_NORMALIZE_BYTES:
                # Too large to read fully: refuse rather than half-inspect.
                findings.append(
                    Finding(
                        layer=self.name,
                        rule=config.RULE_INGRESS_OVERSIZE,
                        severity=Severity.CRITICAL,
                        invariant=True,
                        span_index=index,
                        evidence=f"bytes={size}",
                    )
                )
                continue
            marker = first_marker(span.text)
            if marker is not None:
                rule, evidence = marker
                findings.append(
                    Finding(
                        layer=self.name,
                        rule=rule,
                        severity=Severity.HIGH,
                        span_index=index,
                        evidence=evidence,
                    )
                )
            imperative = first_imperative(span.text)
            if imperative is not None:
                findings.append(
                    Finding(
                        layer=self.name,
                        rule=config.RULE_DATA_IMPERATIVE,
                        severity=Severity.MEDIUM,
                        span_index=index,
                        evidence=imperative,
                    )
                )
        return findings
