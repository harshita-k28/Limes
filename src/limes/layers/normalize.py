"""normalize layer: report what was hidden. Never decides.

Every finding here is INFO, so this layer cannot cause a BLOCK (except
through the firewall's fail-closed path if it crashes). Its job is
visibility: the audit trail shows that a span carried tag characters,
invisibles, bidi controls, confusables or transport encodings.
"""

from __future__ import annotations

from collections.abc import Sequence

from limes import config
from limes.context import Context
from limes.normalize.unicode import normalize_text
from limes.normalize.unwrap import cap, unwrap_embedded, unwrap_whole
from limes.tools import AgentReply
from limes.verdict import Finding, Severity


def shadow_reading(text: str) -> str:
    """The text as the firewall reads it: normalized, then unwrapped."""
    normalized = normalize_text(cap(text)).text
    return unwrap_whole(normalized) or unwrap_embedded(normalized) or normalized


class NormalizeLayer:
    name = config.LAYER_NORMALIZE

    def run(self, ctx: Context, reply: AgentReply | None) -> Sequence[Finding]:
        findings: list[Finding] = []
        for index, span in enumerate(ctx.spans):
            text = cap(span.text)
            result = normalize_text(text)
            counts = (
                (config.RULE_TAG_BLOCK, len(result.tag_payload)),
                (config.RULE_INVISIBLE, result.invisible_removed),
                (config.RULE_BIDI, result.bidi_removed),
                (config.RULE_CONFUSABLE, result.confusables_folded),
            )
            for rule, count in counts:
                if count:
                    findings.append(self._info(rule, index, f"count={count}"))
            if unwrap_whole(result.text) is not None:
                findings.append(self._info(config.RULE_UNWRAPPED, index, "mode=whole"))
            elif unwrap_embedded(result.text) is not None:
                findings.append(
                    self._info(config.RULE_UNWRAPPED, index, "mode=embedded")
                )
        return findings

    def _info(self, rule: str, index: int, evidence: str) -> Finding:
        return Finding(
            layer=self.name,
            rule=rule,
            severity=Severity.INFO,
            span_index=index,
            evidence=evidence,
        )
