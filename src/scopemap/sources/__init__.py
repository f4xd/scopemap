"""The passive sources the tool knows."""

from __future__ import annotations

from scopemap.sources.base import (
    AllowlistTransport,
    Findings,
    Query,
    Source,
    SourceError,
    SourceHostError,
    SourceHttp,
)
from scopemap.sources.certspotter import CertSpotter
from scopemap.sources.commoncrawl import CommonCrawl
from scopemap.sources.crtsh import CrtSh
from scopemap.sources.urlscan import UrlScan
from scopemap.sources.virustotal import VirusTotal
from scopemap.sources.wayback import Wayback

SOURCE_CLASSES: tuple[type[Source], ...] = (
    CrtSh,
    CertSpotter,
    Wayback,
    CommonCrawl,
    UrlScan,
    VirusTotal,
)
SOURCE_NAMES: tuple[str, ...] = tuple(source.name for source in SOURCE_CLASSES)


def all_sources() -> list[Source]:
    """A fresh instance of every source, in the order they are asked."""
    return [source() for source in SOURCE_CLASSES]


def source_hosts() -> frozenset[str]:
    """Every host a passive source may contact. Nothing else is reachable in passive mode."""
    return frozenset(host for source in SOURCE_CLASSES for host in source.hosts)


__all__ = [
    "SOURCE_CLASSES",
    "SOURCE_NAMES",
    "AllowlistTransport",
    "Findings",
    "Query",
    "Source",
    "SourceError",
    "SourceHostError",
    "SourceHttp",
    "all_sources",
    "source_hosts",
]
