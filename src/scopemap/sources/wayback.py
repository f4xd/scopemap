"""Internet Archive Wayback Machine: historical URLs from the CDX server."""

from __future__ import annotations

from scopemap.sources.base import Findings, Query, Source, SourceHttp, rows

ENDPOINT = "https://web.archive.org/cdx/search/cdx"


class Wayback(Source):
    name = "wayback"
    kind = "web archive"
    hosts = ("web.archive.org",)
    asks = "the archived URLs of a domain and its subdomains, or of one listed host"
    timeout = 45.0

    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        response = await http.get(
            ENDPOINT,
            params={
                "url": query.domain,
                "matchType": "domain" if query.subdomains else "host",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": str(http.max_urls),
            },
        )
        findings = Findings()
        if not response.body.strip():
            return findings
        table = rows(response.json(), "a JSON table of captures")
        # The first row names the columns.
        for row in table[1:]:
            if isinstance(row, list) and row and isinstance(row[0], str):
                findings.urls.add(row[0])
        findings.truncated = len(table) - 1 >= http.max_urls
        return findings
