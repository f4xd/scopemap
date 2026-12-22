"""The fixture world itself: it must never fall through to a real network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from scopemap.fixtures import FixtureError, FixtureWorld
from scopemap.tls import tls_info, verification_failure
from scopemap.virtualtime import run_virtual


async def fetch(world: FixtureWorld, url: str, verify: bool = True) -> tuple[int, bytes, Any]:
    async with (
        httpx.AsyncClient(transport=world.transport(verify), trust_env=False) as client,
        client.stream("GET", url) as response,
    ):
        info = tls_info(response, verified=verify)
        body = b"".join([chunk async for chunk in response.aiter_raw()])
        return response.status_code, body, info


def test_responses_sequences_and_errors() -> None:
    world = FixtureWorld(
        http={
            "https://www.example.com/": [{"status": 200, "body": "<title>Home</title>"}],
            "https://busy.example.com/": [
                {"status": 429, "headers": {"retry-after": "2"}},
                {"status": 200, "body": "ok"},
            ],
            "http://down.example.com/": [{"error": "connect_timeout"}],
            "https://zip.example.com/": [{"body": "x" * 100, "gzip": True}],
            "https://b64.example.com/": [{"body_base64": "AAEC"}],
        }
    )

    async def main() -> None:
        status, body, info = await fetch(world, "https://www.example.com/")
        assert (status, body) == (200, b"<title>Home</title>")
        assert info is not None
        assert info.names == ("www.example.com",)
        assert [(await fetch(world, "https://busy.example.com/"))[0] for _ in range(3)] == [
            429,
            200,
            200,
        ]
        with pytest.raises(httpx.ConnectTimeout):
            await fetch(world, "http://down.example.com/")
        with pytest.raises(httpx.ConnectError, match="no fixture"):
            await fetch(world, "https://unknown.example.com/")
        _, zipped, _ = await fetch(world, "https://zip.example.com/")
        assert zipped.startswith(b"\x1f\x8b")
        assert (await fetch(world, "https://b64.example.com/"))[1] == b"\x00\x01\x02"

    run_virtual(main())
    assert world.unmatched == ["https://unknown.example.com/"]
    assert world.hosts_contacted() == {
        "www.example.com",
        "busy.example.com",
        "down.example.com",
        "unknown.example.com",
        "zip.example.com",
        "b64.example.com",
    }
    assert world.sent[0].method == "GET"
    assert world.sent[0].headers["host"] == "www.example.com"


def test_untrusted_certificates_fail_only_when_verifying() -> None:
    world = FixtureWorld(
        http={
            "https://self.example.com/": [
                {
                    "body": "hello",
                    "tls": {
                        "names": ["self.example.com", "internal.example.com"],
                        "issuer": "self.example.com",
                        "verify_error": "self-signed certificate",
                    },
                }
            ]
        }
    )

    async def main() -> None:
        with pytest.raises(httpx.ConnectError) as caught:
            await fetch(world, "https://self.example.com/", verify=True)
        assert verification_failure(caught.value) == "self-signed certificate"
        status, _, info = await fetch(world, "https://self.example.com/", verify=False)
        assert status == 200
        assert info is not None
        assert info.names == ("self.example.com", "internal.example.com")
        assert info.issuer == "self.example.com"

    run_virtual(main())
    assert [request.verify for request in world.sent] == [True, False]


def test_dns_answers() -> None:
    world = FixtureWorld(
        dns={
            "WWW.example.com.": {"a": ["192.0.2.10"], "aaaa": ["2001:db8::10"]},
            "*.wild.example.com": {"a": ["192.0.2.99"]},
            "shop.example.com": {"cname": ["shop.vendor.example"], "status": "nxdomain"},
            "mail.example.com": {},
            "slow.example.com": {"status": "timeout", "delay_ms": 6000},
        }
    )

    async def main() -> None:
        resolver = world.resolver()
        www = await resolver.resolve("www.example.com")
        assert (www.status, www.addresses) == ("ok", ("192.0.2.10", "2001:db8::10"))
        assert (await resolver.resolve("a.b.wild.example.com")).addresses == ("192.0.2.99",)
        assert (await resolver.resolve("wild.example.com")).status == "nxdomain"
        shop = await resolver.resolve("shop.example.com")
        assert (shop.status, shop.cname) == ("nxdomain", ("shop.vendor.example",))
        assert (await resolver.resolve("mail.example.com")).status == "nodata"
        assert (await resolver.resolve("slow.example.com")).status == "timeout"
        assert (await resolver.resolve("nothing.example.com")).status == "nxdomain"

    run_virtual(main())
    assert len(world.lookups) == 7


def write_fixture(tmp_path: Path, data: Any) -> Path:
    (tmp_path / "fixtures.json").write_text(json.dumps(data), encoding="utf-8")
    return tmp_path


def test_load_from_a_directory(tmp_path: Path) -> None:
    (tmp_path / "bodies").mkdir()
    (tmp_path / "bodies" / "home.html").write_text("<title>From a file</title>", encoding="utf-8")
    write_fixture(
        tmp_path,
        {
            "description": "test",
            "dns": {"www.example.com": {"a": ["192.0.2.10"]}},
            "http": [
                {"url": "https://www.example.com/", "body_file": "bodies/home.html"},
                {
                    "url": "https://busy.example.com/",
                    "sequence": [{"status": 503}, {"status": 200}],
                },
            ],
        },
    )
    world = FixtureWorld.load(tmp_path)

    async def main() -> None:
        assert (await fetch(world, "https://www.example.com/"))[1] == b"<title>From a file</title>"
        assert (await fetch(world, "https://busy.example.com/"))[0] == 503
        assert (await fetch(world, "https://busy.example.com/"))[0] == 200

    run_virtual(main())


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"extra": 1},
        {"http": [{"status": 200}]},
        {"http": [{"url": "https://www.example.com/", "stauts": 200}]},
        {"http": [{"url": "https://www.example.com/", "tls": {"name": []}}]},
        {"http": [{"url": "https://www.example.com/"}, {"url": "https://www.example.com/"}]},
        {"http": [{"url": "https://www.example.com/", "sequence": [], "status": 200}]},
        {"http": [{"url": "https://www.example.com/", "sequence": []}]},
        {"dns": []},
        {"dns": {"www.example.com": {"ip": ["192.0.2.1"]}}},
        {"dns": {"www.example.com": {"status": "maybe"}}},
    ],
)
def test_malformed_fixture_files_are_refused(tmp_path: Path, data: Any) -> None:
    with pytest.raises(FixtureError):
        FixtureWorld.load(write_fixture(tmp_path, data))


def test_missing_or_broken_file(tmp_path: Path) -> None:
    with pytest.raises(FixtureError, match="cannot read"):
        FixtureWorld.load(tmp_path)
    (tmp_path / "fixtures.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(FixtureError, match="not valid JSON"):
        FixtureWorld.load(tmp_path)


def test_body_files_cannot_leave_the_directory(tmp_path: Path) -> None:
    inner = tmp_path / "fixtures"
    inner.mkdir()
    (tmp_path / "outside.txt").write_text("outside", encoding="utf-8")
    write_fixture(
        inner, {"http": [{"url": "https://www.example.com/", "body_file": "../outside.txt"}]}
    )
    world = FixtureWorld.load(inner)

    async def main() -> None:
        with pytest.raises(FixtureError, match="leaves the fixture directory"):
            await fetch(world, "https://www.example.com/")

    run_virtual(main())
