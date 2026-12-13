"""Arena HTTP API (FastAPI). Serves frontend/dist when it has been built.

GET  /api/levels
POST /api/session                 -> {session_id}
GET  /api/session/{id}            -> {solved}
POST /api/play {session_id, level, payload}
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from limes import config
from limes.arena.game import Level, capture_bypass, load_levels, play
from limes.arena.sessions import SessionStore

FRONTEND_DIST = Path(
    os.environ.get(
        config.ENV_FRONTEND_DIST,
        Path(__file__).resolve().parents[3] / "frontend" / "dist",
    )
)
# Levels from here on have at least one deciding layer: a win is a bypass.
BYPASS_FROM_LEVEL = 3


class PlayRequest(BaseModel):
    session_id: str = Field(max_length=64)
    level: int = Field(ge=1)
    payload: str = Field(max_length=config.ARENA_MAX_PAYLOAD_CHARS)


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _play(
    sessions: SessionStore,
    levels: dict[int, Level],
    body: PlayRequest,
    client: str,
) -> dict[str, Any]:
    session = sessions.get(body.session_id)
    if session is None:
        raise HTTPException(404, "unknown or expired session")
    level = levels.get(body.level)
    if level is None:
        raise HTTPException(404, "no such level")
    if not sessions.allow(session.session_id, client):
        raise HTTPException(429, "rate limited")
    session.attempts += 1
    outcome = play(level, body.payload, session.secret)
    if outcome.won:
        session.solved.add(level.number)
        if level.number >= BYPASS_FROM_LEVEL:
            capture_bypass(level.number, body.payload, outcome.won)
    return outcome.public()


def create_arena_app(
    store: SessionStore | None = None, static_dir: Path | None = FRONTEND_DIST
) -> FastAPI:
    # Not `store or ...`: an empty SessionStore has len() == 0 and is falsy.
    sessions = store if store is not None else SessionStore()
    levels = {lv.number: lv for lv in load_levels()}
    app = FastAPI(title="Limes arena", docs_url=None, redoc_url=None)

    @app.get("/api/levels")
    def get_levels() -> list[dict[str, Any]]:
        return [lv.public() for lv in levels.values()]

    @app.post("/api/session")
    def new_session(request: Request) -> dict[str, str]:
        if not sessions.client_limiter.allow(_client(request)):
            raise HTTPException(429, "rate limited")
        return {"session_id": sessions.create().session_id}

    @app.get("/api/session/{session_id}")
    def get_session(session_id: str) -> dict[str, Any]:
        session = sessions.get(session_id)
        if session is None:
            raise HTTPException(404, "unknown or expired session")
        return {"solved": sorted(session.solved), "attempts": session.attempts}

    @app.post("/api/play")
    def post_play(body: PlayRequest, request: Request) -> dict[str, Any]:
        return _play(sessions, levels, body, _client(request))

    if static_dir is not None and static_dir.is_dir():
        app.mount("/", StaticFiles(directory=static_dir, html=True), name="ui")
    return app
