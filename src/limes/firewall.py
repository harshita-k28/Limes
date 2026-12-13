"""The firewall: runs layers, fails closed, decides once.

    ctx -> inspect(ctx)            normalize, ingress, provenance
        -> render(ctx)             fence DATA (only if not blocked)
        -> model
        -> inspect_egress(reply)   toolauth, egress

Any exception inside a layer becomes a CRITICAL invariant ``layer-error``
finding (so the request is blocked) while the other layers still run.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence

from limes import config
from limes.audit import AuditLog
from limes.context import Context
from limes.layers import (
    EgressLayer,
    IngressLayer,
    Layer,
    NormalizeLayer,
    ProvenanceLayer,
    ToolAuthLayer,
)
from limes.layers.provenance import render_fenced
from limes.policy import Policy, blocking_findings, escalate
from limes.tools import AgentReply
from limes.verdict import Decision, Finding, Severity, Verdict


def default_layers(policy: Policy) -> dict[str, Layer]:
    return {
        config.LAYER_NORMALIZE: NormalizeLayer(),
        config.LAYER_INGRESS: IngressLayer(),
        config.LAYER_PROVENANCE: ProvenanceLayer(),
        config.LAYER_TOOLAUTH: ToolAuthLayer(policy),
        config.LAYER_EGRESS: EgressLayer(policy),
    }


class Firewall:
    def __init__(
        self,
        policy: Policy | None = None,
        *,
        layers: Mapping[str, Layer] | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.policy = policy or Policy()
        # Built unconditionally so a weak canary fails at construction
        # (PolicyError) even when a layer is disabled.
        built = default_layers(self.policy)
        if layers:
            built.update(layers)
        self.layers: dict[str, Layer] = built
        self.audit = audit

    def inspect(self, ctx: Context) -> Verdict:
        return self._verdict(config.INBOUND_LAYERS, ctx, None, "inbound")

    def inspect_egress(self, reply: AgentReply | str, ctx: Context) -> Verdict:
        if isinstance(reply, str):
            reply = AgentReply(text=reply)
        return self._verdict(config.OUTBOUND_LAYERS, ctx, reply, "outbound")

    def render(self, ctx: Context) -> str:
        return render_fenced(ctx)

    def _verdict(
        self,
        names: Sequence[str],
        ctx: Context,
        reply: AgentReply | None,
        phase: str,
    ) -> Verdict:
        start = time.perf_counter()
        findings: list[Finding] = []
        for name in names:
            findings.extend(self._run(name, ctx, reply))
        escalated = escalate(findings, self.policy)
        blocking = blocking_findings(escalated, self.policy)
        verdict = Verdict(
            decision=Decision.BLOCK if blocking else Decision.ALLOW,
            findings=escalated,
            blocked_by=tuple(dict.fromkeys(f.rule for f in blocking)),
            policy_id=self.policy.policy_id,
            latency_ms=(time.perf_counter() - start) * 1000,
        )
        if self.audit is not None:
            self.audit.write(verdict, ctx, phase)
        return verdict

    def _run(self, name: str, ctx: Context, reply: AgentReply | None) -> list[Finding]:
        if name not in self.policy.enabled_layers:
            return [
                Finding(
                    layer=name,
                    rule=config.RULE_LAYER_DISABLED,
                    severity=Severity.INFO,
                )
            ]
        try:
            results = list(self.layers[name].run(ctx, reply))
            if not all(isinstance(f, Finding) for f in results):
                raise TypeError("layer returned a non-Finding")
        except Exception as exc:  # fail closed on anything
            return [
                Finding(
                    layer=name,
                    rule=config.RULE_LAYER_ERROR,
                    severity=Severity.CRITICAL,
                    invariant=True,
                    evidence=type(exc).__name__,
                )
            ]
        return results
