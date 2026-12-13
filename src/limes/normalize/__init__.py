"""Normalization: decode what an attacker hid, without deciding anything."""

from limes.normalize.unicode import normalize_text
from limes.normalize.unwrap import unwrap_embedded, unwrap_whole
from limes.normalize.views import Reading, readings, strip_noise

__all__ = [
    "Reading",
    "normalize_text",
    "readings",
    "strip_noise",
    "unwrap_embedded",
    "unwrap_whole",
]
