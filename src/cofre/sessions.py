"""Sessões server-side em memória. A DEK nunca vai ao cookie nem ao disco.

Limitação assumida (ADR-004): reiniciar o processo encerra as sessões; use 1 worker Gunicorn.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable


@dataclass
class Session:
    user_id: int
    dek: bytes
    created: float
    last_seen: float


class SessionStore:
    def __init__(self, idle_seconds: int, absolute_seconds: int,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._idle = idle_seconds
        self._absolute = absolute_seconds
        self._clock = clock
        self._data: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, user_id: int, dek: bytes) -> str:
        sid = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._data[sid] = Session(user_id, dek, now, now)
        return sid

    def get(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        now = self._clock()
        with self._lock:
            sess = self._data.get(sid)
            if sess is None:
                return None
            if now - sess.last_seen > self._idle or now - sess.created > self._absolute:
                del self._data[sid]
                return None
            sess.last_seen = now
            return sess

    def destroy(self, sid: str | None) -> None:
        if sid:
            with self._lock:
                self._data.pop(sid, None)

    def destroy_user(self, user_id: int, keep: str | None = None) -> int:
        with self._lock:
            victims = [s for s, v in self._data.items() if v.user_id == user_id and s != keep]
            for s in victims:
                del self._data[s]
            return len(victims)

    def purge_expired(self) -> int:
        now = self._clock()
        with self._lock:
            victims = [s for s, v in self._data.items()
                       if now - v.last_seen > self._idle or now - v.created > self._absolute]
            for s in victims:
                del self._data[s]
            return len(victims)
