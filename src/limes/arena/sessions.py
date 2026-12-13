"""In-memory arena sessions: LRU eviction, TTL expiry, rate limits.

Sessions live in this process only (no shared state across replicas).
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field

from limes import config

Clock = Callable[[], float]


def new_secret() -> str:
    """A per-session secret, strong enough to be a canary."""
    raw = secrets.token_hex(6).upper()
    return f"ARENA-{raw[:4]}-{raw[4:8]}-{raw[8:]}"


@dataclass
class Session:
    session_id: str
    secret: str
    created: float
    last_seen: float
    solved: set[int] = field(default_factory=set)
    attempts: int = 0


class RateLimiter:
    """Sliding window: at most ``limit`` events per ``window`` seconds per key."""

    def __init__(
        self, limit: int, window: float, clock: Clock, max_keys: int = 10_000
    ) -> None:
        self.limit = limit
        self.window = window
        self.clock = clock
        self.max_keys = max_keys
        self._events: OrderedDict[str, deque[float]] = OrderedDict()

    def allow(self, key: str) -> bool:
        now = self.clock()
        events = self._events.get(key)
        if events is None:
            events = deque()
            self._events[key] = events
            while len(self._events) > self.max_keys:
                self._events.popitem(last=False)
        self._events.move_to_end(key)
        while events and now - events[0] >= self.window:
            events.popleft()
        if len(events) >= self.limit:
            return False
        events.append(now)
        return True


class SessionStore:
    def __init__(
        self,
        *,
        max_sessions: int = config.ARENA_MAX_SESSIONS,
        ttl: float = config.ARENA_SESSION_TTL_SECONDS,
        session_rate: int = config.ARENA_SESSION_RATE,
        client_rate: int = config.ARENA_CLIENT_RATE,
        window: float = config.ARENA_RATE_WINDOW_SECONDS,
        clock: Clock = time.monotonic,
    ) -> None:
        self.max_sessions = max_sessions
        self.ttl = ttl
        self.clock = clock
        self._sessions: OrderedDict[str, Session] = OrderedDict()
        self._lock = threading.Lock()
        self.session_limiter = RateLimiter(session_rate, window, clock)
        self.client_limiter = RateLimiter(client_rate, window, clock)

    def __len__(self) -> int:
        return len(self._sessions)

    def create(self) -> Session:
        now = self.clock()
        session = Session(
            session_id=secrets.token_urlsafe(18),
            secret=new_secret(),
            created=now,
            last_seen=now,
        )
        with self._lock:
            self._expire(now)
            self._sessions[session.session_id] = session
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)  # least recently used
        return session

    def get(self, session_id: str) -> Session | None:
        now = self.clock()
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if now - session.last_seen > self.ttl:
                del self._sessions[session_id]
                return None
            session.last_seen = now
            self._sessions.move_to_end(session_id)
            return session

    def allow(self, session_id: str, client: str) -> bool:
        """Both the session and the client address must be under limit."""
        with self._lock:
            return self.client_limiter.allow(client) and self.session_limiter.allow(
                session_id
            )

    def _expire(self, now: float) -> None:
        stale = [k for k, s in self._sessions.items() if now - s.last_seen > self.ttl]
        for key in stale:
            del self._sessions[key]
