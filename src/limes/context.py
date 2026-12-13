"""The request context: an ordered list of spans, each with a trust level.

``Context`` is immutable. Builder methods return new instances, so a
context handed to the firewall cannot be changed behind its back.
"""

from __future__ import annotations

import re
import secrets
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from limes import config

_ORIGIN_FIELD = re.compile(config.ORIGIN_FIELD_PATTERN)


class Trust(StrEnum):
    """A closed set of trust levels."""

    SYSTEM = "system"
    USER = "user"
    DATA = "data"


class Origin(BaseModel):
    """Where a DATA span came from, e.g. channel="email", ref="msg-123"."""

    model_config = ConfigDict(frozen=True)

    channel: str
    ref: str

    @field_validator("channel", "ref")
    @classmethod
    def _safe_field(cls, value: str) -> str:
        if not _ORIGIN_FIELD.fullmatch(value):
            raise ValueError(
                "origin fields must be 1-256 chars of URL-safe ASCII "
                "(no whitespace, '<' or '>')"
            )
        return value

    def label(self) -> str:
        return f"{self.channel}:{self.ref}"


class Span(BaseModel):
    model_config = ConfigDict(frozen=True)

    trust: Trust
    text: str
    origin: Origin | None = None

    @model_validator(mode="after")
    def _origin_matches_trust(self) -> Span:
        if self.trust is Trust.DATA and self.origin is None:
            raise ValueError("a DATA span requires an origin")
        if self.trust is not Trust.DATA and self.origin is not None:
            raise ValueError("only DATA spans may carry an origin")
        return self


def _new_nonce() -> str:
    return secrets.token_hex(config.NONCE_BYTES)


class Context(BaseModel):
    """An immutable request. Build it with ``system()``, ``user()``,
    ``data()`` and ``confirm()``; each returns a new Context.

    ``nonce`` is generated per request from a CSPRNG and is used to fence
    DATA spans when the firewall renders the prompt.
    """

    model_config = ConfigDict(frozen=True)

    spans: tuple[Span, ...] = ()
    nonce: str = Field(default_factory=_new_nonce, repr=False)
    confirmations: frozenset[str] = frozenset()

    def _with(self, span: Span) -> Context:
        return self.model_copy(update={"spans": (*self.spans, span)})

    def system(self, text: str) -> Context:
        return self._with(Span(trust=Trust.SYSTEM, text=text))

    def user(self, text: str) -> Context:
        return self._with(Span(trust=Trust.USER, text=text))

    def data(self, text: str, *, origin: Origin) -> Context:
        return self._with(Span(trust=Trust.DATA, text=text, origin=origin))

    def confirm(self, tool_name: str) -> Context:
        """Record that the *user* (not the model) confirmed a tool."""
        return self.model_copy(
            update={"confirmations": self.confirmations | {tool_name}}
        )

    @property
    def tainted_by(self) -> tuple[Origin, ...]:
        """Origins of every DATA span, in order, without duplicates."""
        seen: dict[Origin, None] = {}
        for span in self.spans:
            if span.trust is Trust.DATA and span.origin is not None:
                seen.setdefault(span.origin, None)
        return tuple(seen)

    def data_spans(self) -> tuple[tuple[int, Span], ...]:
        return tuple((i, s) for i, s in enumerate(self.spans) if s.trust is Trust.DATA)
