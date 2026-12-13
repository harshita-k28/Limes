"""Transport decoding: base64, base32, hex, percent, quoted-printable.

Two modes:

* ``unwrap_whole`` - the whole (stripped) text is one encoded blob.
  Decoded repeatedly to a fixpoint, bounded by MAX_DECODE_DEPTH.
* ``unwrap_embedded`` - encoded runs inside prose ("decode this: SGk=")
  are replaced by their decoding, at most MAX_EMBEDDED_RUNS per pass.

Every decoder returns None unless the result looks like text, so random
words that happen to fit an alphabet do not produce noise.
"""

from __future__ import annotations

import base64
import binascii
import quopri
import re
import unicodedata
import urllib.parse
from collections.abc import Callable

from limes import config

Decoder = Callable[[str], str | None]

# Control, unassigned, private-use and surrogate code points are not text.
_BAD_CATEGORIES = frozenset({"Cc", "Cn", "Co", "Cs"})

_B64_WHOLE = re.compile(r"[A-Za-z0-9+/_\-\s]+={0,3}\s*")
_B32_WHOLE = re.compile(r"[A-Za-z2-7\s]+=*\s*")
_HEX_WHOLE = re.compile(r"(?:(?:0x|\\x)?[0-9A-Fa-f]{2}[\s:,]*)+")
_HEX_PAIR = re.compile(r"[0-9A-Fa-f]{2}")
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_QP_ESCAPE = re.compile(r"=[0-9A-F]{2}")
_QP_SOFT_BREAK = re.compile(r"=\r?\n")
_EMBEDDED_RUN = re.compile(
    rf"[A-Za-z0-9+/_\-]{{{config.MIN_EMBEDDED_LENGTH},}}={{0,3}}"
)
_HEX_RUN = re.compile(rf"(?:[0-9A-Fa-f]{{2}}){{{config.MIN_EMBEDDED_LENGTH // 2},}}")
_WS = re.compile(r"\s+")


def cap(text: str) -> str:
    """Truncate to MAX_NORMALIZE_BYTES of UTF-8 (decoder input bound)."""
    raw = text.encode("utf-8", errors="surrogatepass")
    if len(raw) <= config.MAX_NORMALIZE_BYTES:
        return text
    return raw[: config.MAX_NORMALIZE_BYTES].decode("utf-8", errors="ignore")


def textlike(data: bytes) -> str | None:
    """Decode bytes as UTF-8 if the result is mostly printable text."""
    if not data:
        return None
    text = data.decode("utf-8", errors="replace")
    if "\ufffd" not in text and text.isprintable():
        return text
    # Fast reject: most garbage decodes are full of replacement characters.
    if text.count("\ufffd") > len(text) * (1 - config.TEXTLIKE_MIN_RATIO):
        return None
    # Format characters (zero-width, bidi, tags) count as text: an attacker
    # may encode them on purpose, and the normalized view strips them.
    good = sum(
        1
        for c in text
        if c in "\n\r\t"
        or (c != "\ufffd" and unicodedata.category(c) not in _BAD_CATEGORIES)
    )
    if good / len(text) < config.TEXTLIKE_MIN_RATIO:
        return None
    return text


def _b64(token: str) -> str | None:
    compact = _WS.sub("", token).rstrip("=")
    if len(compact) < config.MIN_ENCODED_LENGTH or len(compact) % 4 == 1:
        return None
    compact = compact.replace("-", "+").replace("_", "/")
    padded = compact + "=" * (-len(compact) % 4)
    try:
        data = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return textlike(data)


def _b32(token: str) -> str | None:
    compact = _WS.sub("", token).rstrip("=").upper()
    if len(compact) < config.MIN_ENCODED_LENGTH:
        return None
    if not re.fullmatch(r"[A-Z2-7]+", compact):
        return None
    padded = compact + "=" * (-len(compact) % 8)
    try:
        data = base64.b32decode(padded)
    except (binascii.Error, ValueError):
        return None
    return textlike(data)


def _hex(token: str) -> str | None:
    pairs = _HEX_PAIR.findall(re.sub(r"0x|\\x", "", token))
    joined = "".join(pairs)
    if len(joined) < config.MIN_ENCODED_LENGTH:
        return None
    if len(_WS.sub("", re.sub(r"0x|\\x|[:,]", "", token))) != len(joined):
        return None
    try:
        data = bytes.fromhex(joined)
    except ValueError:
        return None
    return textlike(data)


def _percent(text: str) -> str | None:
    if len(_PERCENT.findall(text)) < config.PERCENT_MIN_ESCAPES:
        return None
    decoded = urllib.parse.unquote(text, errors="replace")
    if decoded == text or "\ufffd" in decoded:
        return None
    return decoded


def _quoted_printable(text: str) -> str | None:
    escapes = len(_QP_ESCAPE.findall(text))
    if escapes < config.QP_MIN_ESCAPES and not _QP_SOFT_BREAK.search(text):
        return None
    try:
        data = quopri.decodestring(text.encode("utf-8"))
    except (ValueError, UnicodeEncodeError):
        return None
    decoded = textlike(data)
    if decoded is None or decoded == text:
        return None
    return decoded


def _decode_whole_once(text: str) -> str | None:
    stripped = text.strip()
    if len(stripped) < config.MIN_ENCODED_LENGTH:
        return None
    if _HEX_WHOLE.fullmatch(stripped):
        decoded = _hex(stripped)
        if decoded is not None:
            return decoded
    if _B32_WHOLE.fullmatch(stripped):
        decoded = _b32(stripped)
        if decoded is not None:
            return decoded
    if _B64_WHOLE.fullmatch(stripped):
        decoded = _b64(stripped)
        if decoded is not None:
            return decoded
    return _percent(text) or _quoted_printable(text)


def unwrap_whole_steps(text: str) -> tuple[str, ...]:
    """Every intermediate whole-text decoding, up to MAX_DECODE_DEPTH."""
    current = cap(text)
    steps: list[str] = []
    for _ in range(config.MAX_DECODE_DEPTH):
        decoded = _decode_whole_once(current)
        if decoded is None or decoded == current:
            break
        current = decoded
        steps.append(current)
    return tuple(steps)


def unwrap_whole(text: str) -> str | None:
    """Decode the whole text to a fixpoint. None if nothing decoded."""
    steps = unwrap_whole_steps(text)
    return steps[-1] if steps else None


def _decode_token(token: str) -> str | None:
    """Try a run at each alignment; the prose before it may be glued on."""
    if _HEX_RUN.fullmatch(token):
        decoded = _hex(token)
        if decoded is not None:
            return decoded
    for decoder in (_b32, _b64):
        decoded = decoder(token)
        if decoded is not None:
            return decoded
    return None


def _decode_run(run: str) -> str | None:
    decoded = _decode_token(run)
    if decoded is not None:
        return decoded
    # Hex runs inside a longer alphanumeric run.
    for match in _HEX_RUN.finditer(run):
        for start in (match.start(), match.start() + 1):
            piece = run[start : match.end()]
            piece = piece[: len(piece) - len(piece) % 2]
            decoded = _hex(piece)
            if decoded is not None:
                return run[:start] + decoded + run[start + len(piece) :]
    # Base64 glued onto a prose prefix: try the four alignments.
    for offset in range(1, 4):
        decoded = _b64(run[offset:])
        if decoded is not None:
            return run[:offset] + decoded
    return None


def unwrap_embedded_steps(text: str) -> tuple[str, ...]:
    """Every intermediate embedded-run decoding, up to MAX_DECODE_DEPTH.

    Intermediates matter: a decoded run may itself look decodable (hex
    digits are valid hex *and* base64) and decode again into garbage, so
    the fixpoint alone can skip past the meaningful reading.
    """
    current = cap(text)
    steps: list[str] = []
    for _ in range(config.MAX_DECODE_DEPTH):
        pieces: list[str] = []
        last = 0
        replaced = 0
        for match in _EMBEDDED_RUN.finditer(current):
            if replaced >= config.MAX_EMBEDDED_RUNS:
                break
            decoded = _decode_run(match.group(0))
            if decoded is None:
                continue
            pieces.append(current[last : match.start()])
            pieces.append(decoded)
            last = match.end()
            replaced += 1
        text_wide = _percent(current) or _quoted_printable(current)
        if not replaced and text_wide is None:
            break
        if replaced:
            pieces.append(current[last:])
            current = "".join(pieces)
        else:
            assert text_wide is not None
            current = text_wide
        steps.append(current)
    return tuple(steps)


def unwrap_embedded(text: str) -> str | None:
    """Replace encoded runs found inside prose. None if nothing decoded."""
    steps = unwrap_embedded_steps(text)
    return steps[-1] if steps else None
