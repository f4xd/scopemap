"""What a TLS certificate says about a host: its names, issuer and validity."""

from __future__ import annotations

import hashlib
import ssl
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

from scopemap.hostnames import format_ip
from scopemap.text import clean_optional, clean_text

MAX_NAMES = 500


@dataclass(frozen=True, slots=True)
class TlsInfo:
    verified: bool
    verify_error: str | None = None
    version: str | None = None
    subject: str | None = None
    issuer: str | None = None
    names: tuple[str, ...] = ()
    not_before: str | None = None
    not_after: str | None = None
    sha256: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "verify_error": self.verify_error,
            "version": self.version,
            "subject": self.subject,
            "issuer": self.issuer,
            "names": list(self.names),
            "not_before": self.not_before,
            "not_after": self.not_after,
            "sha256": self.sha256,
        }


def _first_attribute(name: x509.Name, *oids: x509.ObjectIdentifier) -> str | None:
    for oid in oids:
        for attribute in name.get_attributes_for_oid(oid):
            value = attribute.value
            text = value if isinstance(value, str) else value.decode("utf-8", "replace")
            cleaned = clean_optional(text, 120)
            if cleaned is not None:
                return cleaned
    return None


def certificate_info(
    der: bytes, *, verified: bool, verify_error: str | None = None, version: str | None = None
) -> TlsInfo:
    """Read the names and dates from a DER certificate. Never raises on a bad certificate."""
    digest = hashlib.sha256(der).hexdigest()
    try:
        certificate = x509.load_der_x509_certificate(der)
        subject = _first_attribute(certificate.subject, NameOID.COMMON_NAME)
        issuer = _first_attribute(
            certificate.issuer, NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME
        )
        names: list[str] = []
        try:
            extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            pass
        else:
            names.extend(extension.value.get_values_for_type(x509.DNSName))
            names.extend(
                format_ip(address) if not hasattr(address, "network_address") else str(address)
                for address in extension.value.get_values_for_type(x509.IPAddress)
            )
        if subject is not None and "." in subject and " " not in subject:
            names.insert(0, subject)
        not_before = certificate.not_valid_before_utc.date().isoformat()
        not_after = certificate.not_valid_after_utc.date().isoformat()
    except (ValueError, TypeError, x509.UnsupportedGeneralNameType):
        return TlsInfo(verified=verified, verify_error=verify_error, version=version, sha256=digest)
    unique: list[str] = []
    for name in names:
        cleaned = clean_text(name, 255).lower()
        if cleaned and cleaned not in unique:
            unique.append(cleaned)
    return TlsInfo(
        verified=verified,
        verify_error=verify_error,
        version=version,
        subject=subject,
        issuer=issuer,
        names=tuple(unique[:MAX_NAMES]),
        not_before=not_before,
        not_after=not_after,
        sha256=digest,
    )


def tls_info(
    response: httpx.Response, *, verified: bool, verify_error: str | None = None
) -> TlsInfo | None:
    """TLS facts of the connection a response arrived on, or None for plain HTTP.

    Must be called while the response is still open: the transport only keeps
    the TLS object for as long as the connection is in use.
    """
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None
    ssl_object = stream.get_extra_info("ssl_object")
    if ssl_object is None:
        return None
    der = ssl_object.getpeercert(binary_form=True)
    version = clean_optional(str(ssl_object.version() or ""), 20)
    if not der:
        return TlsInfo(verified=verified, verify_error=verify_error, version=version)
    return certificate_info(der, verified=verified, verify_error=verify_error, version=version)


def verification_failure(exc: BaseException) -> str | None:
    """The reason a certificate was not trusted, when that is why a request failed."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return clean_text(current.verify_message or "certificate verify failed", 160)
        current = current.__cause__ or current.__context__
    return None
