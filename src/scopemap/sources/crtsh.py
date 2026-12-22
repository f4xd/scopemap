"""crt.sh: certificate transparency search.

The JSON output of crt.sh has no published contract. This reads the two fields
that carry names and ignores everything else.
"""

from __future__ import annotations

from scopemap.sources.base import Findings, Query, Source, SourceHttp, rows


class CrtSh(Source):
    name = "crtsh"
    kind = "certificate transparency"
    hosts = ("crt.sh",)
    asks = "the certificates logged for names under a wildcard entry (q=%.<domain>)"
    subdomains_only = True
    timeout = 45.0

    async def fetch(self, query: Query, http: SourceHttp) -> Findings:
        response = await http.get(
            "https://crt.sh/", params={"q": f"%.{query.domain}", "output": "json"}
        )
        findings = Findings()
        for row in rows(response.json(), "a JSON list of certificates"):
            if not isinstance(row, dict):
                continue
            for field in ("common_name", "name_value"):
                value = row.get(field)
                if isinstance(value, str):
                    findings.names.update(value.splitlines())
        return findings
