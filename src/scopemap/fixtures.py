"""Recorded answers in place of the network.

A fixture directory holds fixtures.json and the response bodies it names. With
it, every DNS lookup and every HTTP request of a run is answered from disk and
nothing is sent anywhere. The test suite, the example in examples/ and the
--fixtures option all use it.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import hashlib
import ipaddress
import json
import ssl
from collections import Counter
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from pathlib import Path
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from scopemap.dns import DnsAnswer, DnsStatus, sort_addresses

FIXTURE_FILE = "fixtures.json"

_STATUSES: tuple[DnsStatus, ...] = ("ok", "nodata", "nxdomain", "servfail", "timeout", "error")
_ERRORS: dict[str, type[httpx.TransportError]] = {
    "connect": httpx.ConnectError,
    "connect_timeout": httpx.ConnectTimeout,
    "read_timeout": httpx.ReadTimeout,
    "reset": httpx.ReadError,
    "protocol": httpx.RemoteProtocolError,
}
_RESPONSE_KEYS = {
    "status",
    "headers",
    "body",
    "body_file",
    "body_base64",
    "gzip",
    "delay_ms",
    "error",
    "tls",
}
_TLS_KEYS = {"names", "subject", "issuer", "not_before", "not_after", "verify_error", "version"}
_DNS_KEYS = {"a", "aaaa", "cname", "status", "delay_ms"}


class FixtureError(Exception):
    """The fixture directory is missing or malformed."""


def build_certificate(
    names: Sequence[str],
    *,
    subject: str | None = None,
    issuer: str = "Fixture Test CA",
    not_before: date = date(2026, 1, 1),
    not_after: date = date(2027, 1, 1),
) -> bytes:
    """A DER certificate carrying the given names, for tests and fixtures.

    The same input gives the same bytes: the throwaway key and the serial
    number are derived from a hash of the input, and Ed25519 signatures are
    deterministic. Nothing here is a secret.
    """
    material = repr((tuple(names), subject, issuer, not_before.isoformat(), not_after.isoformat()))
    seed = hashlib.sha256(material.encode("utf-8")).digest()
    key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    subject_attributes = [x509.NameAttribute(NameOID.COMMON_NAME, subject)] if subject else []
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(subject_attributes))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(int.from_bytes(seed[:8], "big") | 1)
        .not_valid_before(datetime.combine(not_before, time(), UTC))
        .not_valid_after(datetime.combine(not_after, time(), UTC))
    )
    alternatives: list[x509.GeneralName] = []
    for name in names:
        try:
            alternatives.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            alternatives.append(x509.DNSName(name))
    if alternatives:
        builder = builder.add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
    return builder.sign(key, None).public_bytes(serialization.Encoding.DER)


class FakeTlsObject:
    """Stands in for the ssl object of a connection."""

    def __init__(self, der: bytes, version: str = "TLSv1.3") -> None:
        self._der = der
        self._version = version

    def getpeercert(self, binary_form: bool = False) -> bytes | dict[str, Any]:
        return self._der if binary_form else {}

    def version(self) -> str:
        return self._version


class FakeNetworkStream:
    """Stands in for the transport's network stream, as far as the tool reads it."""

    def __init__(self, tls: FakeTlsObject | None) -> None:
        self._tls = tls

    def get_extra_info(self, info: str) -> Any:
        return self._tls if info == "ssl_object" else None


class BodyStream(httpx.AsyncByteStream):
    """A response body delivered in chunks, like a real connection would."""

    def __init__(self, body: bytes, *, chunk_size: int = 16_384) -> None:
        self._body = body
        self._chunk_size = chunk_size
        self.closed = False
        self.delivered = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for offset in range(0, len(self._body), self._chunk_size):
            chunk = self._body[offset : offset + self._chunk_size]
            self.delivered += len(chunk)
            yield chunk
            await asyncio.sleep(0)

    async def aclose(self) -> None:
        self.closed = True


def make_response(
    status: int = 200,
    headers: Mapping[str, str] | None = None,
    body: bytes | str = b"",
    *,
    der: bytes | None = None,
    tls_version: str = "TLSv1.3",
    chunk_size: int = 16_384,
) -> httpx.Response:
    """A streamed response, optionally on a (fake) TLS connection presenting 'der'."""
    data = body.encode("utf-8") if isinstance(body, str) else body
    extensions: dict[str, Any] = {}
    if der is not None:
        extensions["network_stream"] = FakeNetworkStream(FakeTlsObject(der, tls_version))
    # Header values go out as bytes, the way a server sends them, so that a
    # fixture can hold values that are not valid text.
    raw_headers = [
        (name.encode("latin-1"), value.encode("latin-1", "replace"))
        for name, value in (headers or {}).items()
    ]
    return httpx.Response(
        status,
        headers=raw_headers,
        stream=BodyStream(data, chunk_size=chunk_size),
        extensions=extensions,
    )


def certificate_error(reason: str) -> httpx.ConnectError:
    """The error httpx raises when a certificate does not verify, cause included."""
    message = f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {reason}"
    cause = ssl.SSLCertVerificationError(1, message)
    cause.verify_message = reason
    cause.verify_code = 18
    error = httpx.ConnectError(message)
    error.__cause__ = cause
    return error


@dataclass(frozen=True, slots=True)
class SentRequest:
    """One request that reached the fixture transport."""

    method: str
    url: str
    host: str
    headers: Mapping[str, str]
    verify: bool
    time: float


def _date(value: Any, default: date) -> date:
    if value is None:
        return default
    try:
        return date.fromisoformat(str(value))
    except ValueError as exc:
        raise FixtureError(f"bad date {value!r} in a tls block") from exc


class FixtureWorld:
    """Everything a run may see: canned HTTP responses and DNS answers."""

    def __init__(
        self,
        http: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
        dns: Mapping[str, Mapping[str, Any]] | None = None,
        *,
        base: Path | None = None,
    ) -> None:
        self._base = base
        self._http: dict[str, list[Mapping[str, Any]]] = {}
        for url, responses in (http or {}).items():
            if not responses:
                raise FixtureError(f"no response given for {url}")
            for response in responses:
                unknown = set(response) - _RESPONSE_KEYS
                if unknown:
                    raise FixtureError(f"unknown keys {sorted(unknown)} in the response for {url}")
                unknown = set(response.get("tls") or {}) - _TLS_KEYS
                if unknown:
                    raise FixtureError(f"unknown keys {sorted(unknown)} in the tls block for {url}")
            self._http[str(httpx.URL(url))] = list(responses)
        self._dns: dict[str, Mapping[str, Any]] = {}
        for name, record in (dns or {}).items():
            unknown = set(record) - _DNS_KEYS
            if unknown:
                raise FixtureError(f"unknown keys {sorted(unknown)} in the DNS record for {name}")
            if record.get("status", "ok") not in _STATUSES:
                raise FixtureError(f"unknown DNS status {record['status']!r} for {name}")
            self._dns[name.lower().rstrip(".")] = record
        self._served: Counter[str] = Counter()
        self.sent: list[SentRequest] = []
        self.lookups: list[str] = []
        self.unmatched: list[str] = []

    @classmethod
    def load(cls, directory: Path | str) -> FixtureWorld:
        base = Path(directory)
        path = base / FIXTURE_FILE
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise FixtureError(f"cannot read {path} ({exc.strerror or exc})") from exc
        except ValueError as exc:
            raise FixtureError(f"{path} is not valid JSON ({exc})") from exc
        if not isinstance(data, dict) or set(data) - {"description", "dns", "http"}:
            raise FixtureError(f"{path}: expected an object with 'description', 'dns' and 'http'")
        http: dict[str, list[Mapping[str, Any]]] = {}
        for entry in data.get("http", []):
            if not isinstance(entry, dict) or not isinstance(entry.get("url"), str):
                raise FixtureError(f"{path}: every http entry needs a 'url'")
            entry = dict(entry)
            url = entry.pop("url")
            sequence = entry.pop("sequence", None)
            if sequence is not None and entry:
                raise FixtureError(f"{path}: {url} has both 'sequence' and a single response")
            if url in http:
                raise FixtureError(f"{path}: {url} is listed twice")
            http[url] = list(sequence) if sequence is not None else [entry]
        dns = data.get("dns", {})
        if not isinstance(dns, dict):
            raise FixtureError(f"{path}: 'dns' must be an object")
        return cls(http, dns, base=base)

    def transport(self, verify: bool = True) -> httpx.AsyncBaseTransport:
        return _FixtureTransport(self, verify)

    def resolver(self) -> FixtureResolver:
        return FixtureResolver(self)

    def hosts_contacted(self) -> set[str]:
        return {request.host for request in self.sent}

    def _body(self, spec: Mapping[str, Any]) -> bytes:
        if "body_base64" in spec:
            try:
                return base64.b64decode(spec["body_base64"], validate=True)
            except (binascii.Error, ValueError) as exc:
                raise FixtureError("body_base64 is not valid base64") from exc
        if "body_file" in spec:
            if self._base is None:
                raise FixtureError("body_file needs a fixture directory")
            root = self._base.resolve()
            path = (root / str(spec["body_file"])).resolve()
            if not path.is_relative_to(root):
                raise FixtureError(f"body_file {spec['body_file']!r} leaves the fixture directory")
            try:
                return path.read_bytes()
            except OSError as exc:
                raise FixtureError(f"cannot read {path} ({exc.strerror or exc})") from exc
        return str(spec.get("body", "")).encode("utf-8")

    async def respond(self, request: httpx.Request, verify: bool) -> httpx.Response:
        url = str(request.url)
        host = request.url.raw_host.decode("ascii")
        self.sent.append(
            SentRequest(
                request.method,
                url,
                host,
                dict(request.headers.items()),
                verify,
                asyncio.get_running_loop().time(),
            )
        )
        specs = self._http.get(url)
        if specs is None:
            self.unmatched.append(url)
            raise httpx.ConnectError(f"no fixture for {url}", request=request)
        spec = specs[min(self._served[url], len(specs) - 1)]
        self._served[url] += 1
        delay = float(spec.get("delay_ms", 0)) / 1000.0
        if delay > 0:
            await asyncio.sleep(delay)
        error = spec.get("error")
        if error is not None:
            if error not in _ERRORS:
                raise FixtureError(f"unknown error kind {error!r} for {url}")
            raise _ERRORS[error](f"fixture: {error}", request=request)
        der: bytes | None = None
        tls: Mapping[str, Any] = spec.get("tls") or {}
        if request.url.scheme == "https":
            reason = tls.get("verify_error")
            if reason and verify:
                raise certificate_error(str(reason))
            der = build_certificate(
                [str(name) for name in tls.get("names", [host])],
                subject=tls.get("subject", host),
                issuer=str(tls.get("issuer", "Fixture Test CA")),
                not_before=_date(tls.get("not_before"), date(2026, 1, 1)),
                not_after=_date(tls.get("not_after"), date(2027, 1, 1)),
            )
        body = self._body(spec)
        headers = {str(k): str(v) for k, v in dict(spec.get("headers", {})).items()}
        if spec.get("gzip"):
            body = gzip.compress(body, mtime=0)
            headers["content-encoding"] = "gzip"
        return make_response(
            int(spec.get("status", 200)),
            headers,
            body,
            der=der,
            tls_version=str(tls.get("version", "TLSv1.3")),
        )

    def answer(self, name: str) -> tuple[DnsAnswer, float]:
        self.lookups.append(name)
        record = self._dns.get(name)
        if record is None:
            labels = name.split(".")
            for index in range(1, len(labels)):
                record = self._dns.get("*." + ".".join(labels[index:]))
                if record is not None:
                    break
        if record is None:
            return DnsAnswer(name, "nxdomain"), 0.0
        addresses = sort_addresses([*record.get("a", []), *record.get("aaaa", [])])
        cname = tuple(str(target) for target in record.get("cname", []))
        status: DnsStatus = record.get("status") or ("ok" if addresses else "nodata")
        delay = float(record.get("delay_ms", 0)) / 1000.0
        return DnsAnswer(name, status, addresses, cname), delay


class _FixtureTransport(httpx.AsyncBaseTransport):
    def __init__(self, world: FixtureWorld, verify: bool) -> None:
        self._world = world
        self._verify = verify

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._world.respond(request, self._verify)


class FixtureResolver:
    """Answers lookups from the fixture file. Unknown names do not exist."""

    def __init__(self, world: FixtureWorld) -> None:
        self._world = world

    async def resolve(self, name: str) -> DnsAnswer:
        answer, delay = self._world.answer(name)
        if delay > 0:
            await asyncio.sleep(delay)
        return answer
