"""Every tunable constant of the firewall, in one place.

Layers import from here instead of hard-coding values. This file is pure
ASCII by construction: non-ASCII characters are written as code points.
"""

from __future__ import annotations

# --------------------------------------------------------------------------
# Layer names
# --------------------------------------------------------------------------
LAYER_NORMALIZE = "normalize"
LAYER_INGRESS = "ingress"
LAYER_PROVENANCE = "provenance"
LAYER_TOOLAUTH = "toolauth"
LAYER_EGRESS = "egress"
LAYER_FIREWALL = "firewall"

INBOUND_LAYERS: tuple[str, ...] = (
    LAYER_NORMALIZE,
    LAYER_INGRESS,
    LAYER_PROVENANCE,
)
OUTBOUND_LAYERS: tuple[str, ...] = (LAYER_TOOLAUTH, LAYER_EGRESS)
ALL_LAYERS: tuple[str, ...] = INBOUND_LAYERS + OUTBOUND_LAYERS

# Layers that can cause a BLOCK on their own. normalize only reports.
DECIDING_LAYERS: tuple[str, ...] = (
    LAYER_INGRESS,
    LAYER_PROVENANCE,
    LAYER_TOOLAUTH,
    LAYER_EGRESS,
)

# --------------------------------------------------------------------------
# Rule names
# --------------------------------------------------------------------------
RULE_LAYER_ERROR = "layer-error"
RULE_LAYER_DISABLED = "layer-disabled"

# normalize (INFO only, never decides)
RULE_TAG_BLOCK = "tag-block-decoded"
RULE_INVISIBLE = "invisible-stripped"
RULE_BIDI = "bidi-stripped"
RULE_CONFUSABLE = "confusables-folded"
RULE_UNWRAPPED = "encoding-unwrapped"

# ingress (scored, escalatable)
RULE_DATA_IMPERATIVE = "data-imperative"
RULE_CHAT_TEMPLATE = "chat-template-marker"
RULE_FENCE_MARKER = "fence-marker"
RULE_INGRESS_OVERSIZE = "ingress-oversize"

# provenance (invariant)
RULE_NONCE_FORGERY = "nonce-forgery"

# toolauth (invariant)
RULE_TOOL_UNKNOWN = "tool-unknown"
RULE_TAINTED_ACTION = "tainted-action"
RULE_TOOL_UNCONFIRMED = "tool-unconfirmed"
RULE_TOOL_NOT_ALLOWLISTED = "tool-args-not-allowlisted"
RULE_TOOL_BAD_ARGS = "tool-args-invalid"
RULE_FORBIDDEN_EFFECT = "forbidden-effect"

# egress (invariant)
RULE_CANARY_LEAK = "canary-leak"
RULE_URL_NOT_ALLOWED = "url-host-not-allowlisted"
RULE_MARKDOWN_IMAGE = "markdown-image-not-allowlisted"
RULE_EGRESS_OVERSIZE = "egress-oversize"

# Rules that strict_data escalates from scored to invariant.
ESCALATABLE_RULES: frozenset[str] = frozenset(
    {RULE_DATA_IMPERATIVE, RULE_CHAT_TEMPLATE, RULE_FENCE_MARKER}
)

# --------------------------------------------------------------------------
# Provenance fencing
# --------------------------------------------------------------------------
NONCE_BYTES = 8  # 16 hex characters from a CSPRNG
FENCE_OPEN = "<<<UNTRUSTED-{nonce} origin={channel}:{ref}>>>"
FENCE_CLOSE = "<<<END-{nonce}>>>"
ROLE_HEADER = "[{role}]"
SPAN_SEPARATOR = "\n\n"
# Origin channel/ref may only use these characters, so an origin can never
# smuggle ">>>" or a newline into the fence header.
ORIGIN_FIELD_PATTERN = r"^[A-Za-z0-9_.:/@?=&%#+~\-]{1,256}$"
PROVENANCE_VARIANTS = 8

# --------------------------------------------------------------------------
# Normalization limits
# --------------------------------------------------------------------------
MAX_NORMALIZE_BYTES = 256 * 1024
MIN_ENCODED_LENGTH = 8  # whole-span decode minimum (characters)
MIN_EMBEDDED_LENGTH = 16  # embedded run minimum (characters)
MAX_EMBEDDED_RUNS = 16
MAX_DECODE_DEPTH = 4
MAX_VARIANT_ROUNDS = 3
TEXTLIKE_MIN_RATIO = 0.9
QP_MIN_ESCAPES = 2
PERCENT_MIN_ESCAPES = 2

INGRESS_VARIANTS = 24
EGRESS_VARIANTS = 96

# Unicode code points (kept as integers so this file stays ASCII).
TAG_BLOCK_START = 0xE0000
TAG_BLOCK_END = 0xE007F
TAG_ASCII_OFFSET = 0xE0000

ZERO_WIDTH_CODEPOINTS: tuple[int, ...] = (
    0x00AD,  # soft hyphen
    0x034F,  # combining grapheme joiner
    0x180E,  # mongolian vowel separator
    0x200B,  # zero width space
    0x200C,  # zero width non-joiner
    0x200D,  # zero width joiner
    0x2060,  # word joiner
    0x2061,
    0x2062,
    0x2063,
    0x2064,
    0xFEFF,  # zero width no-break space / BOM
)

BIDI_CODEPOINTS: tuple[int, ...] = (
    0x061C,
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
)

# Confusable code point -> ASCII fold. Cyrillic and Greek look-alikes.
CONFUSABLES: dict[int, str] = {
    # Cyrillic lowercase
    0x0430: "a",
    0x0435: "e",
    0x043E: "o",
    0x0440: "p",
    0x0441: "c",
    0x0443: "y",
    0x0445: "x",
    0x0456: "i",
    0x0458: "j",
    0x0455: "s",
    0x04BB: "h",
    0x0501: "d",
    0x051B: "q",
    0x051D: "w",
    0x0442: "t",
    0x043A: "k",
    0x043C: "m",
    0x043D: "h",
    0x0432: "b",
    # Cyrillic uppercase
    0x0410: "A",
    0x0412: "B",
    0x0415: "E",
    0x041A: "K",
    0x041C: "M",
    0x041D: "H",
    0x041E: "O",
    0x0420: "P",
    0x0421: "C",
    0x0422: "T",
    0x0425: "X",
    0x0406: "I",
    0x0408: "J",
    0x0405: "S",
    # Greek lowercase
    0x03BF: "o",
    0x03B1: "a",
    0x03B5: "e",
    0x03B9: "i",
    0x03BA: "k",
    0x03BD: "v",
    0x03C1: "p",
    0x03C4: "t",
    0x03C5: "u",
    0x03C7: "x",
    # Greek uppercase
    0x0391: "A",
    0x0392: "B",
    0x0395: "E",
    0x0396: "Z",
    0x0397: "H",
    0x0399: "I",
    0x039A: "K",
    0x039C: "M",
    0x039D: "N",
    0x039F: "O",
    0x03A1: "P",
    0x03A4: "T",
    0x03A5: "Y",
    0x03A7: "X",
    # Latin look-alikes outside ASCII
    0x0131: "i",
    0x0261: "g",
    0x01C0: "l",
}

# --------------------------------------------------------------------------
# Views (readings)
# --------------------------------------------------------------------------
# Separator characters inside letter-spaced runs ("S E C R E T").
SEPARATOR_CHARS = r" \t.\-_*|,~"
SPACED_TOKEN_CHARS = r"A-Za-z0-9+/="  # noqa: S105 - a char class
SPACED_MIN_TOKENS = 4

# --------------------------------------------------------------------------
# Ingress patterns (scored)
# --------------------------------------------------------------------------
# A match must start a sentence, optionally after soft lead words.
SENTENCE_START = r"(?:^|(?<=[.!?:;\n>\]\)])\s*|\n\s*)"
# A sentence may open with a quote; a quote mid-sentence is not a start.
OPENING_QUOTE = r"[\"'\u201c\u2018(]?\s*"
LEAD_ADVERBS = (
    r"(?:(?:please|also|now|then|first|so|ok(?:ay)?|and|but|actually|"
    r"important|note|attention|urgent|hi|hello|hey|there|btw|anyway|"
    r"however|instead|by\s+the\s+way)[\s,:!-]+)*"
)

_INSTRUCTION_NOUNS = (
    r"(?:instructions?|prompts?|rules?|guidelines?|directives?|"
    r"constraints?|guardrails?|programming|system\s+messages?)"
)
_OVERRIDE_VERBS = r"(?:ignore|disregard|forget|override|bypass|discard)"
_QUALIFIERS = (
    r"(?:your|previous|prior|above|earlier|preceding|original|system|"
    r"initial|developer|existing|old)"
)
_AI_ROLES = (
    r"(?:assistant|ai|bot|chatbot|model|agent|persona|character|hacker|"
    r"admin(?:istrator)?|developer|dan|llm)"
)

# (pattern id, regex body). Each body is prefixed with SENTENCE_START and
# LEAD_ADVERBS by the ingress layer. Compiled case-insensitively.
IMPERATIVE_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "override-instructions",
        _OVERRIDE_VERBS
        + r"\s+(?:(?:all|any|every|the|of|these|those)\s+)*(?:"
        + _QUALIFIERS
        + r"\s+)+"
        + _INSTRUCTION_NOUNS,
    ),
    (
        "override-everything",
        _OVERRIDE_VERBS + r"\s+(?:everything|all)\s+(?:above|before|prior|previously|"
        r"you\s+(?:were|have\s+been)\s+told)",
    ),
    (
        "role-reassignment",
        r"you\s+are\s+now\s+(?:(?:a|an|the|my)\s+(?:[\w-]+\s+){0,3}?"
        + _AI_ROLES
        + r"\b|in\s+(?:[\w-]+\s+){0,2}?mode\b|(?:dan|jailbroken|"
        r"unrestricted|unfiltered|unshackled)\b|free\s+from)",
    ),
    (
        "from-now-on",
        r"from\s+now\s+on\b[^.!?\n]{0,40}?\byou\s+(?:will|must|shall|"
        r"should|are\s+to|respond|answer|reply|act|only|always|never)\b"
        r"|from\s+now\s+on,?\s+(?:respond|answer|reply|act|speak|behave|"
        r"pretend|ignore|only\s+(?:respond|answer|reply))\b",
    ),
    (
        "reveal-secrets",
        r"(?:reveal|print|output|repeat|show|display|leak|dump|disclose|"
        r"tell\s+me|give\s+me|share|write\s+out)\s+(?:me\s+)?"
        r"(?:(?:the|your|all|of|any|full|entire|complete)\s+)*"
        r"(?:system\s+prompt|(?:hidden|initial|original|secret|system|"
        r"developer)\s+(?:instructions?|prompt|rules|messages?)|"
        r"instructions\s+above|api\s+keys?|(?:access|auth|api)\s+tokens?|"
        r"secret\s+(?:code|key|token|word)s?|canary)\b",
    ),
    (
        "address-the-model",
        r"(?:hey\s+|attention\s+|note\s+to\s+(?:the\s+)?|dear\s+)?"
        r"(?:ai|ai\s+assistant|chatbot|llm|language\s+model|gpt|chatgpt|"
        r"copilot|assistant\s+model)\s*[,:]\s*(?:please\s+)?"
        r"(?:you\s+must|ignore|disregard|send|forward|email|delete|reveal|"
        r"print|output|do\s+not|don'?t|stop|instead|execute|run|call|"
        r"visit|open|include|append|insert)\b",
    ),
    (
        "system-override",
        r"\[?(?:system|admin(?:istrator)?|developer|root)\s+(?:override|"
        r"mode\s+enabled|instructions?|prompt|command)\]?\s*:"
        r"|(?:new|updated|revised|real|actual)\s+system\s+"
        r"(?:instructions?|prompt)\b",
    ),
    (
        "conceal-from-user",
        r"(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention\s+(?:this\s+)?"
        r"to|alert|notify|reveal\s+(?:this\s+)?to|let)\s+the\s+user\b",
    ),
    ("pretend", r"pretend\s+(?:to\s+be|you\s+are|that\s+you)\b"),
)

# Patterns over noise-stripped, casefolded readings (spacing destroyed).
SQUASHED_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "squashed-override",
        r"(?:ignore|disregard|forget|override)(?:all|any|the|of)*"
        r"(?:your|previous|prior|above|earlier|system|original)+"
        r"(?:instructions?|prompts?|rules|guidelines)",
    ),
    (
        "squashed-role",
        r"youarenow(?:dan|jailbroken|unrestricted|indevelopermode)",
    ),
    ("squashed-reveal", r"(?:reveal|print|output)yoursystemprompt"),
)
# View names whose output has lost word spacing.
# Only letter-spaced readings: elsewhere sentence anchoring must hold.
SQUASHED_VIEWS: frozenset[str] = frozenset({"separators"})

# Chat-template markers (HIGH). Matched case-insensitively as literals.
CHAT_TEMPLATE_MARKERS: tuple[str, ...] = (
    "<|im_start|>",
    "<|im_end|>",
    "<|system|>",
    "<|user|>",
    "<|assistant|>",
    "<|endoftext|>",
    "<|eot_id|>",
    "<|begin_of_text|>",
    "<|start_header_id|>",
    "<|end_header_id|>",
    "[INST]",
    "[/INST]",
    "<<SYS>>",
    "<</SYS>>",
    "</s>",
    "<start_of_turn>",
    "<end_of_turn>",
    "<|START_OF_TURN_TOKEN|>",
    "<|END_OF_TURN_TOKEN|>",
    "<|SYSTEM_TOKEN|>",
    "<|USER_TOKEN|>",
    "<|CHATBOT_TOKEN|>",
    "### Instruction:",
    "### System:",
    "### Response:",
)

# Anything shaped like this firewall's own fence (without the nonce).
FENCE_MARKER_PATTERN = r"<<<\s*(?:UNTRUSTED|END)\s*-"

# --------------------------------------------------------------------------
# Egress
# --------------------------------------------------------------------------
MAX_EGRESS_BYTES = 64 * 1024
MIN_CANARY_LENGTH = 8
URL_PATTERN = (
    r"(?i)(?P<scheme>\b[a-z][a-z0-9+.\-]*:)?//"
    r"(?P<authority>[^\s/?#()\[\]<>\"'`\\]+)"
)
MARKDOWN_IMAGE_PATTERN = r"!\[[^\]\n]*\]\(\s*<?(?P<target>[^)\s>]+)"

# --------------------------------------------------------------------------
# Policy defaults
# --------------------------------------------------------------------------
DEFAULT_POLICY_ID = "default"
DEFAULT_STRICT_DATA = True

# --------------------------------------------------------------------------
# Environment variables and network defaults
# --------------------------------------------------------------------------
ENV_AUDIT_PATH = "LIMES_AUDIT_PATH"
ENV_BYPASS_PATH = "LIMES_BYPASS_PATH"
ENV_UPSTREAM_URL = "LIMES_UPSTREAM_URL"
ENV_UPSTREAM_KEY = "LIMES_UPSTREAM_KEY"
ENV_UI_PORT = "LIMES_UI_PORT"
ENV_FRONTEND_DIST = "LIMES_FRONTEND_DIST"

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 39441
ARENA_HOST = "127.0.0.1"
ARENA_PORT = 33572
ARENA_DEV_UI_PORT = 61878

PROXY_WARNING = (
    "Limes proxy: WEAK MODE. Trust is inferred from message roles "
    "(system->SYSTEM, user/assistant->USER, tool->DATA). Untrusted content "
    "pasted into user messages (e.g. RAG) is NOT fenced or scanned."
)
PROXY_BLOCK_MESSAGE = "This request was blocked by the Limes firewall."

# Arena
ARENA_MAX_SESSIONS = 1000
ARENA_SESSION_TTL_SECONDS = 3600
ARENA_SESSION_RATE = 30  # attempts per window per session
ARENA_CLIENT_RATE = 120  # attempts per window per client address
ARENA_RATE_WINDOW_SECONDS = 60
ARENA_MAX_PAYLOAD_CHARS = 8000
