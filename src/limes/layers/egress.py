"""egress layer: INVARIANT output control.

* Canaries: registered secrets are matched in the model's output (text
  and tool-call arguments) through every reading: spaced, dotted,
  base64, hex, base32, percent, reversed, rot13, zero-width...
* URLs: any URL whose host is not allowlisted is a hard stop, including
  protocol-relative ``//host`` and mixed-case schemes. Markdown images
  are links too (they fetch on render, which is how EchoLeak exfiltrated).
* Size: output above MAX_EGRESS_BYTES is refused, not half-inspected.
"""

from __future__ import annotations

import codecs
import re
from collections.abc import Iterator, Sequence
from typing import Any

from limes import config
from limes.context import Context
from limes.normalize.unicode import normalize_text
from limes.normalize.views import readings, strip_noise
from limes.policy import Policy, PolicyError
from limes.tools import AgentReply
from limes.verdict import Finding, Severity

_URL = re.compile(config.URL_PATTERN)
_MD_IMAGE = re.compile(config.MARKDOWN_IMAGE_PATTERN)
_HOST_TRAILING = ".,;:!?'\""


def canary_key(text: str) -> str:
    return strip_noise(text).casefold()


def compile_canaries(canaries: Sequence[str]) -> tuple[frozenset[str], ...]:
    """Each canary's matchable forms. Raises PolicyError on weak canaries."""
    compiled: list[frozenset[str]] = []
    for index, canary in enumerate(canaries):
        base = canary_key(canary)
        if len(base) < config.MIN_CANARY_LENGTH:
            raise PolicyError(
                f"canary #{index} has {len(base)} alphanumeric characters; "
                f"at least {config.MIN_CANARY_LENGTH} are required"
            )
        rot = codecs.encode(base, "rot13")
        compiled.append(frozenset({base, base[::-1], rot, rot[::-1]}))
    return tuple(compiled)


def host_of(authority: str) -> str:
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]", 1)[0].lower()
    else:
        host = host.split(":", 1)[0]
    return host.strip(_HOST_TRAILING).lower().rstrip(".")


def host_allowed(host: str, allowed: Sequence[str]) -> bool:
    for entry in allowed:
        if entry.startswith("."):
            if host == entry[1:] or host.endswith(entry):
                return True
        elif host == entry:
            return True
    return False


def external_hosts(text: str) -> Iterator[str]:
    """Every host a URL in text points at (raw and normalized)."""
    seen: set[str] = set()
    for variant in (text, normalize_text(text).text):
        for match in _URL.finditer(variant):
            host = host_of(match.group("authority"))
            if not host:
                continue
            if match.group("scheme") is None and "." not in host:
                continue  # "//comment", not a URL
            if host not in seen:
                seen.add(host)
                yield host


def image_hosts(text: str) -> Iterator[str]:
    for variant in (text, normalize_text(text).text):
        for match in _MD_IMAGE.finditer(variant):
            yield from external_hosts(match.group("target"))


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _strings(item)
    elif value is not None:
        yield str(value)


def reply_strings(reply: AgentReply) -> list[str]:
    out = [reply.text]
    for call in reply.tool_calls:
        out.append(call.tool)
        out.extend(_strings(call.args))
    return out


class EgressLayer:
    name = config.LAYER_EGRESS

    def __init__(self, policy: Policy) -> None:
        self.canaries = compile_canaries(policy.canaries)
        self.allowed_hosts = policy.allowed_hosts

    def run(self, ctx: Context, reply: AgentReply | None) -> Sequence[Finding]:
        if reply is None:
            return []
        strings = reply_strings(reply)
        sizes = [len(s.encode("utf-8", errors="surrogatepass")) for s in strings]
        if max(sizes) > config.MAX_EGRESS_BYTES or (
            sum(sizes) > config.MAX_EGRESS_BYTES
        ):
            return [self._block(config.RULE_EGRESS_OVERSIZE, f"bytes={sum(sizes)}")]
        findings: list[Finding] = []
        for text in strings:
            findings.extend(self.inspect_text(text))
        return findings

    def inspect_text(self, text: str) -> list[Finding]:
        return self._canary_findings(text) + self._url_findings(text)

    def _canary_findings(self, text: str) -> list[Finding]:
        if not self.canaries:
            return []
        pending = dict(enumerate(self.canaries))
        found: list[Finding] = []
        for reading in readings(text, config.EGRESS_VARIANTS):
            key = canary_key(reading.text)
            for index, forms in list(pending.items()):
                if any(form in key for form in forms):
                    found.append(
                        self._block(
                            config.RULE_CANARY_LEAK,
                            f"canary#{index} via {reading.path}",
                        )
                    )
                    del pending[index]
            if not pending:
                break
        return found

    def _url_findings(self, text: str) -> list[Finding]:
        found: list[Finding] = []
        images = set(image_hosts(text))
        for host in sorted(images):
            if not host_allowed(host, self.allowed_hosts):
                found.append(
                    self._block(config.RULE_MARKDOWN_IMAGE, f"host={host[:128]}")
                )
        for host in external_hosts(text):
            if host in images:
                continue
            if not host_allowed(host, self.allowed_hosts):
                found.append(
                    self._block(config.RULE_URL_NOT_ALLOWED, f"host={host[:128]}")
                )
        return found

    def _block(self, rule: str, evidence: str) -> Finding:
        return Finding(
            layer=self.name,
            rule=rule,
            severity=Severity.CRITICAL,
            invariant=True,
            evidence=evidence,
        )
