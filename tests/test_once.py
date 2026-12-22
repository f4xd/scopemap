from __future__ import annotations

import asyncio

import pytest

from scopemap.once import Once
from scopemap.virtualtime import run_virtual


def test_a_job_runs_once_however_many_ask() -> None:
    calls: list[str] = []

    async def main() -> list[int]:
        once: Once[int] = Once()

        async def job() -> int:
            calls.append("run")
            await asyncio.sleep(1.0)
            return 42

        results = await asyncio.gather(*(once.get("key", job) for _ in range(5)))
        results.append(await once.get("key", job))
        assert "key" in once
        assert "other" not in once
        return list(results)

    assert run_virtual(main()) == [42] * 6
    assert calls == ["run"]


def test_keys_are_independent() -> None:
    async def main() -> list[str]:
        once: Once[str] = Once()

        async def job(value: str) -> str:
            await asyncio.sleep(0.1)
            return value.upper()

        return list(
            await asyncio.gather(once.get("a", lambda: job("a")), once.get("b", lambda: job("b")))
        )

    assert run_virtual(main()) == ["A", "B"]


def test_a_failure_reaches_everyone_and_is_not_retried() -> None:
    calls = 0

    async def main() -> list[BaseException | int]:
        nonlocal calls
        once: Once[int] = Once()

        async def job() -> int:
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.5)
            raise RuntimeError("no")

        results = await asyncio.gather(
            once.get("key", job), once.get("key", job), return_exceptions=True
        )
        with pytest.raises(RuntimeError):
            await once.get("key", job)
        return list(results)

    first, second = run_virtual(main())
    assert isinstance(first, RuntimeError)
    assert isinstance(second, RuntimeError)
    assert calls == 1


def test_cancelling_the_runner_cancels_the_waiters_and_leaves_nothing_running() -> None:
    async def main() -> int:
        once: Once[int] = Once()

        async def job() -> int:
            await asyncio.sleep(3600.0)
            return 1

        owner = asyncio.create_task(once.get("key", job))
        await asyncio.sleep(0.1)
        waiter = asyncio.create_task(once.get("key", job))
        await asyncio.sleep(0.1)
        owner.cancel()
        results = await asyncio.gather(owner, waiter, return_exceptions=True)
        assert all(isinstance(result, asyncio.CancelledError) for result in results)
        return len(asyncio.all_tasks())

    assert run_virtual(main()) == 1
