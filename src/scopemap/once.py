"""Do each keyed job once and share the result with everyone who asks."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Generic, TypeVar

T = TypeVar("T")


class Once(Generic[T]):
    """Runs the job for a key at most once. Later callers wait for the first one.

    The first caller runs the job itself, so nothing is left running in the
    background when a run is cancelled.
    """

    def __init__(self) -> None:
        self._results: dict[str, asyncio.Future[T]] = {}

    def __contains__(self, key: str) -> bool:
        return key in self._results

    async def get(self, key: str, job: Callable[[], Awaitable[T]]) -> T:
        pending = self._results.get(key)
        if pending is not None:
            return await asyncio.shield(pending)
        future: asyncio.Future[T] = asyncio.get_running_loop().create_future()
        self._results[key] = future
        try:
            result = await job()
        except asyncio.CancelledError:
            future.cancel()
            raise
        except BaseException as exc:
            future.set_exception(exc)
            future.exception()  # mark it as seen: the caller below reports it
            raise
        future.set_result(result)
        return result
