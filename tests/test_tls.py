from __future__ import annotations

import hashlib
import ssl
from datetime import date

import httpx

from scopemap.fixtures import build_certificate, certificate_error, make_response
from scopemap.tls import certificate_info, tls_info, verification_failure


def test_names_issuer_and_dates_are_read() -> None:
    der = build_certificate(
        ["www.example.com", "*.Example.com", "192.0.2.10", "2001:db8::10"],
        subject="www.example.com",
        issuer="Example Test CA",
        not_before=date(2026, 3, 1),
        not_after=date(2026, 9, 1),
    )
    info = certificate_info(der, verified=True, version="TLSv1.3")
    assert info.names == ("www.example.com", "*.example.com", "192.0.2.10", "2001:db8::10")
    assert info.subject == "www.example.com"
    assert info.issuer == "Example Test CA"
    assert (info.not_before, info.not_after) == ("2026-03-01", "2026-09-01")
    assert info.sha256 == hashlib.sha256(der).hexdigest()
    assert info.verified is True
    assert info.verify_error is None
    assert info.to_json()["names"] == list(info.names)
    assert set(info.to_json()) == {
        "verified",
        "verify_error",
        "version",
        "subject",
        "issuer",
        "names",
        "not_before",
        "not_after",
        "sha256",
    }


def test_common_name_is_a_name_only_when_it_looks_like_a_host() -> None:
    device = certificate_info(build_certificate([], subject="Example Device 7"), verified=False)
    assert device.names == ()
    assert device.subject == "Example Device 7"
    legacy = certificate_info(build_certificate([], subject="legacy.example.com"), verified=False)
    assert legacy.names == ("legacy.example.com",)
    both = certificate_info(
        build_certificate(["a.example.com"], subject="b.example.com"), verified=True
    )
    assert both.names == ("b.example.com", "a.example.com")


def test_a_broken_certificate_never_raises() -> None:
    for junk in (b"", b"not a certificate", b"\x30\x82\xff\xff" + b"\x00" * 40):
        info = certificate_info(junk, verified=False, verify_error="self-signed certificate")
        assert info.names == ()
        assert info.sha256 == hashlib.sha256(junk).hexdigest()
        assert info.verify_error == "self-signed certificate"


def test_certificates_are_reproducible() -> None:
    first = build_certificate(["www.example.com"], subject="www.example.com")
    again = build_certificate(["www.example.com"], subject="www.example.com")
    other = build_certificate(["api.example.com"], subject="api.example.com")
    assert first == again
    assert first != other


def test_tls_info_reads_the_open_connection() -> None:
    der = build_certificate(["www.example.com"], subject="www.example.com")
    response = make_response(200, body="ok", der=der, tls_version="TLSv1.2")
    info = tls_info(response, verified=False, verify_error="certificate has expired")
    assert info is not None
    assert info.names == ("www.example.com",)
    assert info.version == "TLSv1.2"
    assert (info.verified, info.verify_error) == (False, "certificate has expired")


def test_tls_info_is_none_without_tls() -> None:
    assert tls_info(make_response(200, body="plain"), verified=True) is None
    assert tls_info(httpx.Response(200, text="plain"), verified=True) is None


def test_verification_failure_is_found_in_the_cause_chain() -> None:
    error = certificate_error("self-signed certificate")
    assert verification_failure(error) == "self-signed certificate"
    wrapped = RuntimeError("outer")
    wrapped.__context__ = error
    assert verification_failure(wrapped) == "self-signed certificate"
    assert verification_failure(httpx.ConnectError("connection refused")) is None
    assert verification_failure(ssl.SSLError("handshake failure")) is None
    looping = RuntimeError("loop")
    looping.__cause__ = looping
    assert verification_failure(looping) is None
