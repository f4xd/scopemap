"""VirusTotal: subdomains of a domain (API version 3). Needs VIRUSTOTAL_API_KEY."""

from __future__ import annotations

from scopemap.sources.base import Findings, Query, Source, SourceError, SourceHttp

MAX_PAGES = 5
PAGE_SIZE = 40


class VirusTotal(Source):
    name = "virustotal"
    kind = "passive DNS"
    hosts = ("www.virustotal.com",)
    asks = "the known subdomains of a wildcard entry's domain"
    key_env = "VIRUSTOTAL_API_KEY"
    key_required = True
    subdomains_only = True

    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        if not http.key:
            raise SourceError("refused", "no API key")
        url = f"https://www.virustotal.com/api/v3/domains/{query.domain}/subdomains"
        params = {"limit": str(PAGE_SIZE)}
        findings = Findings()
        for _ in range(MAX_PAGES):
            data = (await http.get(url, params=params, headers={"x-apikey": http.key})).json()
            items = data.get("data") if isinstance(data, dict) else None
            if not isinstance(items, list):
                raise SourceError("invalid_response", "expected a JSON object with data")
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    findings.names.add(item["id"])
            meta = data.get("meta")
            cursor = meta.get("cursor") if isinstance(meta, dict) else None
            if not isinstance(cursor, str) or not cursor:
                return findings
            params = {"limit": str(PAGE_SIZE), "cursor": cursor}
        findings.truncated = True
        return findings
