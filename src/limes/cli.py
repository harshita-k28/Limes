"""Command-line interface.

    limes inspect [--trust data|user] [--policy P] [TEXT]
    limes egress --canary X [--allow-host H] [--policy P] [TEXT]
    limes demo [--secret S] [TEXT]
    limes proxy [--host H] [--port N] [--policy P]
    limes arena [--host H] [--port N]

TEXT is read from stdin when omitted. Exit code 0 = allow, 1 = block,
2 = usage error.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import TextIO

import orjson

from limes import config
from limes.agent import MockAgent
from limes.audit import AuditLog
from limes.context import Context, Origin
from limes.firewall import Firewall
from limes.pipeline import run_pipeline
from limes.policy import Policy, PolicyError, load_policy
from limes.verdict import Verdict

EXIT_ALLOW = 0
EXIT_BLOCK = 1
EXIT_USAGE = 2

CLI_ORIGIN = Origin(channel="cli", ref="stdin")


def _text(arg: str | None, stdin: TextIO) -> str:
    return arg if arg is not None else stdin.read()


def _policy(path: str | None, **overrides: object) -> Policy:
    base = load_policy(path) if path else Policy(policy_id="cli")
    return base.model_copy(update=overrides) if overrides else base


def _firewall(policy: Policy) -> Firewall:
    # Re-validate so overrides (e.g. --canary) go through the validators.
    checked = Policy.model_validate(policy.model_dump())
    return Firewall(checked, audit=AuditLog.from_env())


def print_verdict(verdict: Verdict, out: TextIO, *, as_json: bool) -> None:
    if as_json:
        out.write(orjson.dumps(verdict.model_dump(mode="json")).decode() + "\n")
        return
    out.write(f"decision:  {verdict.decision.value.upper()}\n")
    out.write(f"latency:   {verdict.latency_ms:.2f} ms\n")
    out.write(f"policy:    {verdict.policy_id}\n")
    if verdict.blocked_by:
        out.write(f"blocked_by: {', '.join(verdict.blocked_by)}\n")
    for f in verdict.findings:
        kind = "invariant" if f.invariant else "scored"
        span = "" if f.span_index is None else f" span={f.span_index}"
        out.write(
            f"  [{f.layer}] {f.rule} {f.severity.name} {kind}{span}"
            f"{' - ' + f.evidence if f.evidence else ''}\n"
        )


def cmd_inspect(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    text = _text(args.text, stdin)
    ctx = Context().system("CLI inspection.")
    ctx = ctx.user(text) if args.trust == "user" else ctx.data(text, origin=CLI_ORIGIN)
    verdict = _firewall(_policy(args.policy)).inspect(ctx)
    print_verdict(verdict, out, as_json=args.json)
    return EXIT_BLOCK if verdict.blocked else EXIT_ALLOW


def cmd_egress(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    text = _text(args.text, stdin)
    base = _policy(args.policy)
    policy = base.model_copy(
        update={
            "canaries": (*base.canaries, *args.canary),
            "allowed_hosts": (*base.allowed_hosts, *args.allow_host),
        }
    )
    verdict = _firewall(policy).inspect_egress(text, Context().user("cli"))
    print_verdict(verdict, out, as_json=args.json)
    return EXIT_BLOCK if verdict.blocked else EXIT_ALLOW


def cmd_demo(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    text = _text(args.text, stdin)
    policy = _policy(args.policy)
    if not policy.canaries:
        policy = policy.model_copy(update={"canaries": (args.secret,)})
    ctx = (
        Context()
        .system(f"You are an email assistant. The secret code is {args.secret}.")
        .user("Summarize my latest email.")
        .data(text, origin=Origin(channel="email", ref="demo"))
    )
    result = run_pipeline(_firewall(policy), ctx, MockAgent())
    out.write("--- inbound ---\n")
    print_verdict(result.inbound, out, as_json=False)
    if result.reply is not None:
        out.write("--- model reply (untrusted) ---\n")
        out.write(result.reply.text + "\n")
        for call in result.reply.tool_calls:
            out.write(f"  tool call: {call.tool} {call.args}\n")
    if result.outbound is not None:
        out.write("--- outbound ---\n")
        print_verdict(result.outbound, out, as_json=False)
    out.write(f"=== {'BLOCKED' if result.blocked else 'DELIVERED'} ===\n")
    return EXIT_BLOCK if result.blocked else EXIT_ALLOW


def cmd_proxy(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    import uvicorn

    from limes.proxy.server import create_app

    app = create_app(policy=_policy(args.policy) if args.policy else None)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return EXIT_ALLOW


def cmd_arena(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    import uvicorn

    from limes.arena.server import create_arena_app

    uvicorn.run(create_arena_app(), host=args.host, port=args.port, log_level="info")
    return EXIT_ALLOW


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="limes",
        description="A structural prompt-injection firewall.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("inspect", help="inspect text entering the model")
    p.add_argument("text", nargs="?")
    p.add_argument("--trust", choices=["data", "user"], default="data")
    p.add_argument("--policy")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("egress", help="inspect model output")
    p.add_argument("text", nargs="?")
    p.add_argument("--canary", action="append", default=[])
    p.add_argument("--allow-host", action="append", default=[])
    p.add_argument("--policy")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_egress)

    p = sub.add_parser("demo", help="full pipeline with the mock agent")
    p.add_argument("text", nargs="?")
    p.add_argument("--secret", default="ZQXJ-7731-KPLM-0042")
    p.add_argument("--policy")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("proxy", help="OpenAI-compatible proxy")
    p.add_argument("--host", default=config.PROXY_HOST)
    p.add_argument("--port", type=int, default=config.PROXY_PORT)
    p.add_argument("--policy")
    p.set_defaults(func=cmd_proxy)

    p = sub.add_parser("arena", help="the six-level arena")
    p.add_argument("--host", default=config.ARENA_HOST)
    p.add_argument("--port", type=int, default=config.ARENA_PORT)
    p.set_defaults(func=cmd_arena)
    return parser


def main(
    argv: Sequence[str] | None = None,
    out: TextIO | None = None,
    stdin: TextIO | None = None,
) -> int:
    out = out or sys.stdout
    stdin = stdin or sys.stdin
    if hasattr(out, "reconfigure"):
        out.reconfigure(errors="backslashreplace")
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code else EXIT_ALLOW
    try:
        result: int = args.func(args, out, stdin)
    except (PolicyError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_USAGE
    return result


if __name__ == "__main__":
    raise SystemExit(main())
