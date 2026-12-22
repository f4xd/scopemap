"""urlscan.io: hosts and URLs seen in public scans (search API).

Works without a key at a small allowance. URLSCAN_API_KEY raises it.
"""

from __future__ import annotations

from scopemap.sources.base import Findings, Query, Source, SourceError, SourceHttp

ENDPOINT = "https://urlscan.io/api/v1/search"
PAGE_SIZE = 100


class UrlScan(Source):
    name = "urlscan"
    kind = "scan archive"
    hosts = ("urlscan.io",)
    asks = "the public scans whose page is on a domain or host (q=page.domain:<domain>)"
    key_env = "URLSCAN_API_KEY"

    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        headers = {"API-Key": http.key} if http.key else {}
        response = await http.get(
            ENDPOINT,
            params={"q": f"page.domain:{query.domain}", "size": str(PAGE_SIZE)},
            headers=headers,
        )
        data = response.json()
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            raise SourceError("invalid_response", "expected a JSON object with results")
        findings = Findings()
        for result in results:
            if not isinstance(result, dict):
                continue
            for section in ("task", "page"):
                part = result.get(section)
                if not isinstance(part, dict):
                    continue
                if isinstance(part.get("domain"), str):
                    findings.names.add(part["domain"])
                if isinstance(part.get("url"), str):
                    findings.urls.add(part["url"])
        findings.truncated = len(results) >= PAGE_SIZE or data.get("has_more") is True
        return findings
