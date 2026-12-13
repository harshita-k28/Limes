"""Optional JSONL audit log.

Enabled by setting LIMES_AUDIT_PATH. Records hold decisions, rules and
origin refs, and a SHA-256 digest of each finding's evidence rather than
the evidence itself, so the log never becomes a copy of attacker input.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path
from typing import Any

import orjson

from limes import config
from limes.context import Context
from limes.verdict import Verdict


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def audit_record(verdict: Verdict, ctx: Context, phase: str) -> dict[str, Any]:
    return {
        "ts": time.time(),
        "phase": phase,
        "policy_id": verdict.policy_id,
        "decision": verdict.decision.value,
        "blocked_by": list(verdict.blocked_by),
        "latency_ms": round(verdict.latency_ms, 3),
        "origins": [o.label() for o in ctx.tainted_by],
        "findings": [
            {
                "layer": f.layer,
                "rule": f.rule,
                "severity": f.severity.name,
                "invariant": f.invariant,
                "span_index": f.span_index,
                "evidence_sha256": digest(f.evidence),
            }
            for f in verdict.findings
        ],
    }


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> AuditLog | None:
        path = os.environ.get(config.ENV_AUDIT_PATH)
        return cls(path) if path else None

    def write(self, verdict: Verdict, ctx: Context, phase: str) -> None:
        line = orjson.dumps(audit_record(verdict, ctx, phase)) + b"\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("ab") as handle:
                handle.write(line)
