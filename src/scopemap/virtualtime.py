"""An event loop whose clock jumps forward instead of waiting.

Used for runs that do no real I/O: the test suite and fixture-backed runs. Rate
limits and backoff then behave exactly as they would on the wall clock, but a
run finishes at once and its timings are the same every time.
"""

from __future__ import annotations

import asyncio
import selectors
from collections.abc import Coroutine
from typing import Any, TypeVar

T = TypeVar("T")


class _JumpSelector(selectors.DefaultSelector):
    def __init__(self) -> None:
        super().__init__()
        self.now = 0.0

    def select(self, timeout: float | None = None) -> list[tuple[selectors.SelectorKey, int]]:
        if timeout is None:
            # Nothing is scheduled and nothing is ready. On a loop without
            # real I/O that can only be a deadlock, so fail loudly.
            raise RuntimeError(
                "virtual-time loop has nothing left to run: a task waits on real I/O"
            )
        if timeout > 0:
            self.now += timeout
        return super().select(0)


class VirtualTimeLoop(asyncio.SelectorEventLoop):
    """Selector event loop that advances its own clock whenever it would sleep."""

    def __init__(self) -> None:
        self._jump = _JumpSelector()
        super().__init__(self._jump)

    def time(self) -> float:
        return self._jump.now


def run_virtual(main: Coroutine[Any, Any, T]) -> T:
    """Run a coroutine to completion on a fresh virtual-time loop."""
    with asyncio.Runner(loop_factory=VirtualTimeLoop) as runner:
        return runner.run(main)
