"""Cert Spotter: certificate transparency search (issuances API, version 1).

Works without a key at a low hourly allowance. CERTSPOTTER_API_KEY raises it.
"""

from __future__ import annotations

from scopemap.sources.base import Findings, Query, Source, SourceHttp, rows

ENDPOINT = "https://api.certspotter.com/v1/issuances"
MAX_PAGES = 5


class CertSpotter(Source):
    name = "certspotter"
    kind = "certificate transparency"
    hosts = ("api.certspotter.com",)
    asks = "the certificate issuances for a wildcard entry's domain and its subdomains"
    key_env = "CERTSPOTTER_API_KEY"
    subdomains_only = True

    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        headers = {"Authorization": f"Bearer {http.key}"} if http.key else {}
        params = {"domain": query.domain, "include_subdomains": "true", "expand": "dns_names"}
        findings = Findings()
        for _ in range(MAX_PAGES):
            response = await http.get(ENDPOINT, params=params, headers=headers)
            issuances = rows(response.json(), "a JSON list of issuances")
            if not issuances:
                return findings
            for issuance in issuances:
                if not isinstance(issuance, dict):
                    continue
                names = issuance.get("dns_names")
                if isinstance(names, list):
                    findings.names.update(name for name in names if isinstance(name, str))
            last = issuances[-1]
            after = last.get("id") if isinstance(last, dict) else None
            if not isinstance(after, str) or not after:
                return findings
            params = {**params, "after": after}
        findings.truncated = True
        return findings
