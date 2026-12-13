"""Readings: the bounded set of ways a piece of text can be read.

An attacker can wrap an instruction or a secret in encodings, invisible
characters, letter spacing, rot13 or reversal. Rather than guess which,
``readings()`` explores a breadth-first closure of views over the text,
deduplicated and capped by ``max_variants`` and MAX_VARIANT_ROUNDS.
"""

from __future__ import annotations

import codecs
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

from limes import config
from limes.normalize.unicode import decode_tags, normalize_text
from limes.normalize.unwrap import (
    cap,
    unwrap_embedded_steps,
    unwrap_whole_steps,
)

View = Callable[[str], str | tuple[str, ...] | None]

_SEP = f"[{config.SEPARATOR_CHARS}]"
_TOK = f"[{config.SPACED_TOKEN_CHARS}]"
_SPACED_RUN = re.compile(
    rf"(?<!{_TOK}){_TOK}(?:{_SEP}+{_TOK}(?!{_TOK})){{{config.SPACED_MIN_TOKENS - 1},}}"
)
_MULTI_SEP = re.compile(rf"{_SEP}{{2,}}")
_ONE_SEP = re.compile(_SEP)
_NOISE = re.compile(r"[\W_]+")


@dataclass(frozen=True)
class Reading:
    text: str
    path: str  # e.g. "raw", "unwrapped", "rot13>embedded"


def strip_noise(text: str) -> str:
    """Keep only letters and digits."""
    return _NOISE.sub("", text)


def _collapse(match: re.Match[str]) -> str:
    words = _MULTI_SEP.split(match.group(0))
    return " ".join(_ONE_SEP.sub("", word) for word in words)


def strip_separators(text: str) -> str | None:
    """Collapse letter-spaced runs: "S E C R E T" -> "SECRET".

    Two or more separators mark a word gap, so "I g n o r e  a l l"
    becomes "Ignore all". Ordinary prose is left alone.
    """
    out = text
    for _ in range(config.MAX_DECODE_DEPTH):  # spacing may be stacked
        collapsed = _SPACED_RUN.sub(_collapse, out)
        if collapsed == out:
            break
        out = collapsed
    return out if out != text else None


def _normalized(text: str) -> str | None:
    out = normalize_text(text).text
    return out if out != text else None


def _tag_payload(text: str) -> str | None:
    recovered = decode_tags(text).recovered
    return recovered or None


def _noise(text: str) -> str | None:
    out = strip_noise(text)
    return out if out and out != text else None


def _rot13(text: str) -> str | None:
    out = codecs.encode(text, "rot13")
    return out if out != text else None


def _reversed(text: str) -> str | None:
    out = text[::-1]
    return out if out != text else None


VIEWS: tuple[tuple[str, View], ...] = (
    ("normalized", _normalized),
    ("tags", _tag_payload),
    ("unwrapped", unwrap_whole_steps),
    ("embedded", unwrap_embedded_steps),
    ("separators", strip_separators),
    ("noise", _noise),
    ("rot13", _rot13),
    ("reversed", _reversed),
)


@lru_cache(maxsize=1024)
def readings(text: str, max_variants: int) -> tuple[Reading, ...]:
    """The raw text first, then views breadth-first, deduplicated.

    Pure function of its inputs, so it is memoized across layers.
    """
    text = cap(text)
    out = [Reading(text, "raw")]
    if max_variants <= 1:
        return tuple(out)
    seen = {text}
    frontier = list(out)
    for _ in range(config.MAX_VARIANT_ROUNDS):
        nxt: list[Reading] = []
        for reading in frontier:
            last = reading.path.rsplit(">", 1)[-1]
            for name, view in VIEWS:
                if name == last:
                    continue
                result = view(reading.text)
                if not result:
                    continue
                variants = (result,) if isinstance(result, str) else result
                for variant in variants:
                    if not variant or variant in seen:
                        continue
                    seen.add(variant)
                    path = name if reading.path == "raw" else f"{reading.path}>{name}"
                    new = Reading(variant, path)
                    out.append(new)
                    nxt.append(new)
                    if len(out) >= max_variants:
                        return tuple(out)
        if not nxt:
            break
        frontier = nxt
    return tuple(out)
