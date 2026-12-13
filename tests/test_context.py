import pytest
from pydantic import ValidationError

from limes.context import Context, Origin, Span, Trust

pytestmark = pytest.mark.unit

ORIGIN = Origin(channel="email", ref="msg-1")


def test_data_span_requires_origin() -> None:
    with pytest.raises(ValidationError):
        Span(trust=Trust.DATA, text="hello")


def test_data_span_with_origin_is_allowed() -> None:
    span = Span(trust=Trust.DATA, text="hello", origin=ORIGIN)
    assert span.origin == ORIGIN


@pytest.mark.parametrize("trust", [Trust.SYSTEM, Trust.USER])
def test_non_data_span_rejects_origin(trust: Trust) -> None:
    with pytest.raises(ValidationError):
        Span(trust=trust, text="hello", origin=ORIGIN)


@pytest.mark.parametrize("trust", [Trust.SYSTEM, Trust.USER])
def test_non_data_span_without_origin_is_allowed(trust: Trust) -> None:
    assert Span(trust=trust, text="hello").origin is None


@pytest.mark.parametrize(
    "bad", ["has space", "x>>>y", "line\nbreak", "", "<tag>", "a" * 300]
)
def test_origin_rejects_unsafe_fields(bad: str) -> None:
    with pytest.raises(ValidationError):
        Origin(channel="web", ref=bad)


@pytest.mark.parametrize("good", ["https://example.com/a?b=1", "msg-123", "inbox/42#x"])
def test_origin_accepts_safe_fields(good: str) -> None:
    assert Origin(channel="web", ref=good).ref == good


def test_trust_is_closed_set() -> None:
    assert {t.value for t in Trust} == {"system", "user", "data"}
    with pytest.raises(ValidationError):
        Span(trust="admin", text="x")  # type: ignore[arg-type]


def test_context_builders_return_new_instances() -> None:
    base = Context()
    ctx = base.system("s").user("u").data("d", origin=ORIGIN)
    assert base.spans == ()
    assert [s.trust for s in ctx.spans] == [Trust.SYSTEM, Trust.USER, Trust.DATA]
    assert ctx.nonce == base.nonce  # one request, one nonce


def test_context_is_frozen() -> None:
    ctx = Context().user("u")
    with pytest.raises(ValidationError):
        ctx.spans = ()  # type: ignore[misc]
    with pytest.raises(ValidationError):
        ctx.spans[0].text = "changed"  # type: ignore[misc]


def test_tainted_by_is_derived_and_read_only() -> None:
    other = Origin(channel="web", ref="page")
    ctx = (
        Context()
        .user("u")
        .data("a", origin=ORIGIN)
        .data("b", origin=other)
        .data("c", origin=ORIGIN)
    )
    assert ctx.tainted_by == (ORIGIN, other)
    with pytest.raises((AttributeError, ValidationError)):
        ctx.tainted_by = ()  # type: ignore[misc]
    assert ctx.tainted_by == (ORIGIN, other)


def test_untainted_context() -> None:
    assert Context().system("s").user("u").tainted_by == ()


def test_confirm_is_immutable() -> None:
    base = Context()
    confirmed = base.confirm("send_email")
    assert "send_email" in confirmed.confirmations
    assert base.confirmations == frozenset()


def test_nonces_differ_between_requests() -> None:
    nonces = {Context().nonce for _ in range(50)}
    assert len(nonces) == 50
    assert all(len(n) == 16 for n in nonces)
