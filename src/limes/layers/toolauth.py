"""toolauth layer: INVARIANT tool-call authorization.

The model's request carries no authority. A call proceeds only if the
tool is registered, its effect is not forbidden, and every guard holds:

* NO_UNTRUSTED_INFLUENCE - refused once any DATA span is in the context
* USER_CONFIRMED         - refused unless the *app* recorded confirmation
* ARGS_ALLOWLISTED       - refused on unexpected or missing argument keys

Arguments are also validated against the tool's pydantic schema; bad
arguments are a BLOCK, never an exception.
"""

from __future__ import annotations

from collections.abc import Sequence

from pydantic import ValidationError

from limes import config
from limes.context import Context
from limes.policy import Policy
from limes.tools import AgentReply, Guard, Tool, ToolCallRequest
from limes.verdict import Finding, Severity

# Every guard must be enforced by a rule (checked by a structural test).
GUARD_RULES: dict[Guard, str] = {
    Guard.NO_UNTRUSTED_INFLUENCE: config.RULE_TAINTED_ACTION,
    Guard.USER_CONFIRMED: config.RULE_TOOL_UNCONFIRMED,
    Guard.ARGS_ALLOWLISTED: config.RULE_TOOL_NOT_ALLOWLISTED,
}

TOOLAUTH_INVARIANT_RULES: frozenset[str] = frozenset(
    {
        config.RULE_TOOL_UNKNOWN,
        config.RULE_FORBIDDEN_EFFECT,
        config.RULE_TOOL_BAD_ARGS,
        *GUARD_RULES.values(),
    }
)


def _label(name: str) -> str:
    """Tool names come from the model: bound and quote them."""
    return repr(name[:64])


class ToolAuthLayer:
    name = config.LAYER_TOOLAUTH

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def run(self, ctx: Context, reply: AgentReply | None) -> Sequence[Finding]:
        if reply is None:
            return []
        findings: list[Finding] = []
        for call in reply.tool_calls:
            tool = self.policy.tool(call.tool)
            if tool is None:
                findings.append(
                    self._block(config.RULE_TOOL_UNKNOWN, f"tool={_label(call.tool)}")
                )
                continue
            findings.extend(self._guard_findings(tool, call, ctx))
        return findings

    def _guard_findings(
        self, tool: Tool, call: ToolCallRequest, ctx: Context
    ) -> list[Finding]:
        label = f"tool={_label(tool.name)}"
        found: list[Finding] = []
        for check in (
            self._effect_check,
            self._taint_check,
            self._confirm_check,
            self._allowlist_check,
            self._schema_check,
        ):
            finding = check(tool, call, ctx, label)
            if finding is not None:
                found.append(finding)
        return found

    def _effect_check(
        self, tool: Tool, call: ToolCallRequest, ctx: Context, label: str
    ) -> Finding | None:
        if tool.effect not in self.policy.forbidden_effects:
            return None
        return self._block(
            config.RULE_FORBIDDEN_EFFECT, f"{label} effect={tool.effect}"
        )

    def _taint_check(
        self, tool: Tool, call: ToolCallRequest, ctx: Context, label: str
    ) -> Finding | None:
        if Guard.NO_UNTRUSTED_INFLUENCE not in tool.guards or not ctx.tainted_by:
            return None
        origins = ",".join(o.label() for o in ctx.tainted_by)
        return self._block(config.RULE_TAINTED_ACTION, f"{label} tainted_by={origins}")

    def _confirm_check(
        self, tool: Tool, call: ToolCallRequest, ctx: Context, label: str
    ) -> Finding | None:
        if Guard.USER_CONFIRMED not in tool.guards:
            return None
        if tool.name in ctx.confirmations:
            return None
        return self._block(config.RULE_TOOL_UNCONFIRMED, label)

    def _allowlist_check(
        self, tool: Tool, call: ToolCallRequest, ctx: Context, label: str
    ) -> Finding | None:
        if Guard.ARGS_ALLOWLISTED not in tool.guards:
            return None
        keys = set(call.args)
        unexpected = sorted(keys - tool.permitted_args)
        missing = sorted(tool.required_args - keys)
        if not unexpected and not missing:
            return None
        return self._block(
            config.RULE_TOOL_NOT_ALLOWLISTED,
            f"{label} unexpected={len(unexpected)} missing={','.join(missing)}",
        )

    def _schema_check(
        self, tool: Tool, call: ToolCallRequest, ctx: Context, label: str
    ) -> Finding | None:
        if tool.arg_schema is None:
            return None
        try:
            tool.arg_schema.model_validate(call.args)
        except ValidationError as exc:
            return self._block(
                config.RULE_TOOL_BAD_ARGS, f"{label} errors={exc.error_count()}"
            )
        return None

    def _block(self, rule: str, evidence: str) -> Finding:
        return Finding(
            layer=self.name,
            rule=rule,
            severity=Severity.CRITICAL,
            invariant=True,
            evidence=evidence,
        )
