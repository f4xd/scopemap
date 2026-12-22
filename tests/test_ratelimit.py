"""Pacing and backoff arithmetic, driven by a virtual clock."""

from __future__ import annotations

import asyncio
import itertools
import random
from datetime import UTC, datetime

import pytest

from scopemap.ratelimit import Backoff, Throttle, parse_retry_after
from scopemap.virtualtime import VirtualTimeLoop, run_virtual


def now() -> float:
    return asyncio.get_running_loop().time()


def test_virtual_loop_jumps_instead_of_waiting() -> None:
    async def main() -> list[tuple[str, float]]:
        seen: list[tuple[str, float]] = []

        async def sleeper(label: str, seconds: float) -> None:
            await asyncio.sleep(seconds)
            seen.append((label, now()))

        await asyncio.gather(sleeper("slow", 3600.0), sleeper("fast", 0.25))
        return seen

    assert run_virtual(main()) == [("fast", 0.25), ("slow", 3600.0)]


def test_virtual_loop_reports_a_deadlock() -> None:
    async def main() -> None:
        await asyncio.Event().wait()

    with pytest.raises(RuntimeError, match="nothing left to run"):
        run_virtual(main())
    assert issubclass(VirtualTimeLoop, asyncio.SelectorEventLoop)


def test_requests_to_one_host_are_spaced() -> None:
    async def main() -> list[float]:
        throttle = Throttle(jitter=0.0)
        starts: list[float] = []

        async def request() -> None:
            async with throttle.slot(keys=["www.example.com"], rate=2.0, limits={}):
                starts.append(now())

        await asyncio.gather(*(request() for _ in range(5)))
        return starts

    assert run_virtual(main()) == [0.0, 0.5, 1.0, 1.5, 2.0]


def test_jitter_only_lengthens_the_gap() -> None:
    async def main() -> list[float]:
        throttle = Throttle(jitter=0.5, rng=random.Random(7))
        starts: list[float] = []
        for _ in range(40):
            async with throttle.slot(keys=["www.example.com"], rate=2.0, limits={}):
                starts.append(now())
        return starts

    starts = run_virtual(main())
    gaps = [later - earlier for earlier, later in itertools.pairwise(starts)]
    assert min(gaps) >= 0.5
    assert max(gaps) <= 0.75 + 1e-9
    assert len({round(gap, 6) for gap in gaps}) > 10


def test_hosts_do_not_wait_for_each_other() -> None:
    async def main() -> dict[str, list[float]]:
        throttle = Throttle(jitter=0.0)
        starts: dict[str, list[float]] = {"a.example.com": [], "b.example.com": []}

        async def worker(host: str) -> None:
            for _ in range(3):
                async with throttle.slot(keys=[host], rate=1.0, limits={}):
                    starts[host].append(now())

        await asyncio.gather(*(worker(host) for host in starts))
        return starts

    assert run_virtual(main()) == {
        "a.example.com": [0.0, 1.0, 2.0],
        "b.example.com": [0.0, 1.0, 2.0],
    }


def test_names_on_one_address_share_the_pace() -> None:
    async def main() -> list[tuple[str, float]]:
        throttle = Throttle(jitter=0.0)
        starts: list[tuple[str, float]] = []

        async def request(host: str) -> None:
            async with throttle.slot(keys=[host, "192.0.2.10"], rate=2.0, limits={}):
                starts.append((host, now()))

        await asyncio.gather(*(request(f"h{n}.example.com") for n in range(4)))
        return starts

    assert [when for _, when in run_virtual(main())] == [0.0, 0.5, 1.0, 1.5]


def test_in_flight_caps_per_group() -> None:
    async def main() -> tuple[list[float], int]:
        throttle = Throttle(jitter=0.0)
        starts: list[float] = []
        peak = 0

        async def request(n: int) -> None:
            nonlocal peak
            limits = {"programme:alpha": 2, "run": 3}
            async with throttle.slot(keys=[f"h{n}.example.com"], rate=10.0, limits=limits):
                starts.append(now())
                peak = max(peak, throttle.in_flight("programme:alpha"))
                await asyncio.sleep(1.0)

        await asyncio.gather(*(request(n) for n in range(5)))
        assert throttle.in_flight("programme:alpha") == 0
        assert throttle.in_flight("run") == 0
        return starts, peak

    starts, peak = run_virtual(main())
    assert starts == [0.0, 0.0, 1.0, 1.0, 2.0]
    assert peak == 2


def test_the_run_wide_cap_binds_across_programmes() -> None:
    async def main() -> list[float]:
        throttle = Throttle(jitter=0.0)
        starts: list[float] = []

        async def request(programme: str, n: int) -> None:
            limits = {f"programme:{programme}": 4, "run": 2}
            async with throttle.slot(
                keys=[f"{programme}{n}.example.com"], rate=10.0, limits=limits
            ):
                starts.append(now())
                await asyncio.sleep(1.0)

        await asyncio.gather(*(request(p, n) for p in ("alpha", "beta") for n in range(2)))
        return starts

    assert run_virtual(main()) == [0.0, 0.0, 1.0, 1.0]


def test_a_waiting_request_does_not_take_a_place_in_flight() -> None:
    async def main() -> list[tuple[str, float]]:
        throttle = Throttle(jitter=0.0)
        starts: list[tuple[str, float]] = []
        limits = {"programme:alpha": 1}

        async def request(host: str) -> None:
            async with throttle.slot(keys=[host], rate=0.1, limits=limits):
                starts.append((host, now()))

        async with throttle.slot(keys=["slow.example.com"], rate=0.1, limits=limits):
            pass
        # slow.example.com must now wait ten seconds, and the cap is one in
        # flight. The other host must not be stuck behind that wait.
        await asyncio.gather(request("slow.example.com"), request("other.example.com"))
        return starts

    assert run_virtual(main()) == [("other.example.com", 0.0), ("slow.example.com", 10.0)]


def test_hold_delays_only_that_key() -> None:
    async def main() -> dict[str, float]:
        throttle = Throttle(jitter=0.0)
        starts: dict[str, float] = {}

        async def request(host: str) -> None:
            async with throttle.slot(keys=[host], rate=2.0, limits={}):
                starts[host] = now()

        throttle.hold("busy.example.com", 30.0)
        assert throttle.ready_in(["busy.example.com"]) == 30.0
        assert throttle.ready_in(["calm.example.com"]) == 0.0
        await asyncio.gather(request("busy.example.com"), request("calm.example.com"))
        return starts

    assert run_virtual(main()) == {"calm.example.com": 0.0, "busy.example.com": 30.0}


def test_a_hold_placed_while_a_request_waits_is_respected() -> None:
    async def main() -> float:
        throttle = Throttle(jitter=0.0)
        async with throttle.slot(keys=["www.example.com"], rate=1.0, limits={}):
            pass

        async def late_hold() -> None:
            await asyncio.sleep(0.5)
            throttle.hold("www.example.com", 20.0)

        hold = asyncio.create_task(late_hold())
        async with throttle.slot(keys=["www.example.com"], rate=1.0, limits={}):
            started = now()
        await hold
        return started

    assert run_virtual(main()) == 20.5


def test_a_shorter_hold_never_shortens_a_longer_one() -> None:
    async def main() -> float:
        throttle = Throttle(jitter=0.0)
        throttle.hold("www.example.com", 30.0)
        throttle.hold("www.example.com", 5.0)
        throttle.hold("www.example.com", -1.0)
        return throttle.ready_in(["www.example.com"])

    assert run_virtual(main()) == 30.0


def test_failure_and_cancellation_release_the_place() -> None:
    async def main() -> float:
        throttle = Throttle(jitter=0.0)
        limits = {"run": 1}

        async def failing() -> None:
            async with throttle.slot(keys=["a.example.com"], rate=10.0, limits=limits):
                raise RuntimeError("boom")

        async def hanging() -> None:
            async with throttle.slot(keys=["b.example.com"], rate=10.0, limits=limits):
                await asyncio.sleep(3600.0)

        with pytest.raises(RuntimeError):
            await failing()
        assert throttle.in_flight("run") == 0

        task = asyncio.create_task(hanging())
        await asyncio.sleep(1.0)
        waiter = asyncio.create_task(hanging())
        await asyncio.sleep(1.0)
        waiter.cancel()
        task.cancel()
        await asyncio.gather(task, waiter, return_exceptions=True)
        assert throttle.in_flight("run") == 0

        async with throttle.slot(keys=["c.example.com"], rate=10.0, limits=limits):
            return now()

    assert run_virtual(main()) == 2.0


def test_bad_arguments() -> None:
    with pytest.raises(ValueError, match="jitter"):
        Throttle(jitter=1.5)

    async def main() -> None:
        async with Throttle().slot(keys=["a.example.com"], rate=0.0, limits={}):
            pass

    with pytest.raises(ValueError, match="rate"):
        run_virtual(main())


def test_backoff_grows_and_is_capped() -> None:
    backoff = Backoff(retries=5, base=1.0, factor=2.0, cap=10.0)
    rng = random.Random(1)
    delays = [backoff.delay(attempt, rng) for attempt in range(1, 7)]
    assert 1.0 <= delays[0] <= 1.25
    assert 2.0 <= delays[1] <= 2.5
    assert 4.0 <= delays[2] <= 5.0
    assert 8.0 <= delays[3] <= 10.0
    assert delays[4] == 10.0
    assert delays[5] == 10.0


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        ("soon", None),
        ("-5", None),
        ("1.5", None),
        ("0", 0.0),
        ("120", 120.0),
        (" 7 ", 7.0),
        ("Tue, 22 Dec 2026 12:00:30 GMT", 30.0),
        ("Tue, 22 Dec 2026 11:59:00 GMT", 0.0),
        ("Tue, 22 Dec 2026 12:01:00", 60.0),
    ],
)
def test_parse_retry_after(value: str | None, expected: float | None) -> None:
    moment = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    assert parse_retry_after(value, now=moment) == expected
