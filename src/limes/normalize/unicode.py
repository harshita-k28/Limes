"""Unicode normalization: reveal what an attacker hid in code points."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from limes import config

_ZERO_WIDTH = frozenset(config.ZERO_WIDTH_CODEPOINTS)
_BIDI = frozenset(config.BIDI_CODEPOINTS)
_CONFUSABLE_TABLE: dict[int, str] = dict(config.CONFUSABLES)
_DELETE_INVISIBLE: dict[int, None] = dict.fromkeys(_ZERO_WIDTH)
_DELETE_BIDI: dict[int, None] = dict.fromkeys(_BIDI)
_TAG_RE = re.compile(f"[{chr(config.TAG_BLOCK_START)}-{chr(config.TAG_BLOCK_END)}]")


@dataclass(frozen=True)
class TagDecode:
    """Result of decoding the Unicode tag block (U+E0000-U+E007F).

    visible:   the text with tag characters removed (what a human sees)
    recovered: the hidden ASCII carried by tag characters, in order
    unmasked:  the text with each tag character replaced inline by ASCII
    """

    visible: str
    recovered: str
    unmasked: str


@dataclass(frozen=True)
class NormalizeResult:
    text: str
    tag_payload: str
    invisible_removed: int
    bidi_removed: int
    confusables_folded: int


def _is_tag(cp: int) -> bool:
    return config.TAG_BLOCK_START <= cp <= config.TAG_BLOCK_END


def decode_tags(text: str) -> TagDecode:
    if not _TAG_RE.search(text) or not any(_is_tag(ord(c)) for c in text):
        return TagDecode(visible=text, recovered="", unmasked=text)
    visible: list[str] = []
    recovered: list[str] = []
    unmasked: list[str] = []
    for ch in text:
        cp = ord(ch)
        if _is_tag(cp):
            ascii_cp = cp - config.TAG_ASCII_OFFSET
            if 0x20 <= ascii_cp <= 0x7E:
                recovered.append(chr(ascii_cp))
                unmasked.append(chr(ascii_cp))
            continue
        visible.append(ch)
        unmasked.append(ch)
    return TagDecode(
        visible="".join(visible),
        recovered="".join(recovered),
        unmasked="".join(unmasked),
    )


def strip_invisible(text: str) -> tuple[str, int]:
    kept = text.translate(_DELETE_INVISIBLE)
    return kept, len(text) - len(kept)


def strip_bidi(text: str) -> tuple[str, int]:
    kept = text.translate(_DELETE_BIDI)
    return kept, len(text) - len(kept)


def fold_confusables(text: str) -> tuple[str, int]:
    if text.isascii():
        return text, 0
    count = sum(1 for c in text if ord(c) in _CONFUSABLE_TABLE)
    if not count:
        return text, 0
    return text.translate(_CONFUSABLE_TABLE), count


def normalize_text(text: str) -> NormalizeResult:
    """Tags unmasked, invisibles and bidi removed, NFKC, confusables folded."""
    tags = decode_tags(text)
    out, invisible = strip_invisible(tags.unmasked)
    out, bidi = strip_bidi(out)
    out = unicodedata.normalize("NFKC", out)
    out, folded = fold_confusables(out)
    return NormalizeResult(
        text=out,
        tag_payload=tags.recovered,
        invisible_removed=invisible,
        bidi_removed=bidi,
        confusables_folded=folded,
    )
