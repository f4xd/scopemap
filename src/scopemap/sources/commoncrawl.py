"""Common Crawl: historical URLs from the newest crawl's URL index."""

from __future__ import annotations

import json

from scopemap.sources.base import Findings, Query, Source, SourceError, SourceHttp, rows

COLLECTIONS = "https://index.commoncrawl.org/collinfo.json"


class CommonCrawl(Source):
    name = "commoncrawl"
    kind = "web archive"
    hosts = ("index.commoncrawl.org",)
    asks = "the URLs of a domain and its subdomains, or of one listed host, in the newest crawl"
    timeout = 60.0

    def __init__(self) -> None:
        self._index: str | None = None

    async def _newest_index(self, http: SourceHttp) -> str:
        if self._index is None:
            response = await http.get(COLLECTIONS)
            collections = rows(response.json(), "a JSON list of crawls")
            first = collections[0] if collections else None
            api = first.get("cdx-api") if isinstance(first, dict) else None
            if not isinstance(api, str) or not api:
                raise SourceError("invalid_response", "no crawl index is listed")
            self._index = api
        return self._index

    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        index = await self._newest_index(http)
        # A crawl index that lives on another host is refused by http.get().
        response = await http.get(
            index,
            params={
                "url": query.domain,
                "matchType": "domain" if query.subdomains else "host",
                "output": "json",
                "fl": "url",
                "limit": str(http.max_urls),
            },
            accept=(200, 404),
        )
        findings = Findings()
        if response.status == 404:
            # The index answers 404 when it holds no capture for the question.
            return findings
        lines = [line for line in response.text.splitlines() if line.strip()]
        for line in lines:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict) and isinstance(record.get("url"), str):
                findings.urls.add(record["url"])
        if lines and not findings.urls:
            raise SourceError("invalid_response", "no capture record could be read")
        findings.truncated = len(lines) >= http.max_urls
        return findings
