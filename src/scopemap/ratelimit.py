"""Pacing: the one place that decides when a request may start.

A Throttle enforces three things together:

* a minimum gap between requests that share a key (a host name, an address),
  so that no host sees more than its programme's requests per second;
* caps on the number of requests in flight per group (a programme, the run);
* holds: after a host answers with rate limiting, nothing is sent to it before
  the hold ends.

Jitter only ever lengthens a gap. Time comes from the running event loop, which
is what lets the tests drive it with a virtual clock.
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import re
from collections import Counter
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

_DELTA_SECONDS = re.compile(r"[0-9]{1,9}")


class Throttle:
    def __init__(self, *, jitter: float = 0.2, rng: random.Random | None = None) -> None:
        if not 0.0 <= jitter <= 1.0:
            raise ValueError("jitter must be between 0 and 1")
        self._jitter = jitter
        self._rng = rng if rng is not None else random.Random()
        self._ready_at: dict[str, float] = {}
        self._in_flight: Counter[str] = Counter()
        self._changed = asyncio.Event()

    @staticmethod
    def _now() -> float:
        return asyncio.get_running_loop().time()

    def hold(self, key: str, seconds: float) -> None:
        """Send nothing that uses this key for the next 'seconds' seconds."""
        until = self._now() + max(0.0, seconds)
        self._ready_at[key] = max(self._ready_at.get(key, 0.0), until)

    def ready_in(self, keys: Sequence[str]) -> float:
        """Seconds until a request using these keys could start, ignoring the caps."""
        ready_at = max((self._ready_at.get(key, 0.0) for key in keys), default=0.0)
        return max(0.0, ready_at - self._now())

    def in_flight(self, group: str) -> int:
        return self._in_flight[group]

    @contextlib.asynccontextmanager
    async def slot(
        self, *, keys: Sequence[str], rate: float, limits: Mapping[str, int]
    ) -> AsyncIterator[None]:
        """Wait for a turn, then hold one in-flight place per group until the block ends.

        keys   -- everything the request must be spaced against
        rate   -- requests per second allowed for each of those keys
        limits -- group name to the number of requests it may have in flight
        """
        await self._acquire(keys, rate, limits)
        try:
            yield
        finally:
            for group in limits:
                self._in_flight[group] -= 1
            self._wake()

    async def _acquire(self, keys: Sequence[str], rate: float, limits: Mapping[str, int]) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        while True:
            now = self._now()
            ready_at = max((self._ready_at.get(key, 0.0) for key in keys), default=0.0)
            full = any(self._in_flight[group] >= limit for group, limit in limits.items())
            if ready_at <= now and not full:
                gap = (1.0 / rate) * (1.0 + self._rng.uniform(0.0, self._jitter))
                for key in keys:
                    self._ready_at[key] = now + gap
                for group in limits:
                    self._in_flight[group] += 1
                return
            changed = self._changed
            if ready_at > now:
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(ready_at - now):
                        await changed.wait()
            else:
                await changed.wait()

    def _wake(self) -> None:
        self._changed.set()
        self._changed = asyncio.Event()


@dataclass(frozen=True, slots=True)
class Backoff:
    """How often to retry and how long to wait in between."""

    retries: int = 2
    base: float = 1.0
    factor: float = 2.0
    cap: float = 60.0
    max_strikes: int = 3

    def delay(self, attempt: int, rng: random.Random) -> float:
        """Seconds to wait before retry number 'attempt' (the first retry is 1)."""
        raw = self.base * self.factor ** max(0, attempt - 1)
        return min(self.cap, raw * (1.0 + rng.uniform(0.0, 0.25)))


def parse_retry_after(value: str | None, *, now: datetime) -> float | None:
    """Seconds a Retry-After header asks for, or None when it says nothing usable."""
    if value is None:
        return None
    text = value.strip()
    if _DELTA_SECONDS.fullmatch(text):
        return float(text)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - now).total_seconds())
