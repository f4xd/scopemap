# Changelog

## 0.1.0

First version.

- Scope file, version 1: loaded by the 25 rules of the shared reference and held to its
  conformance cases, matching by name and by address, per-programme user agent, headers
  and rate limit. The file is read as it was written, because the reference also fixes
  which words may stand without quotes and how numbers are written. A host is matched
  as it is written: nothing is trimmed and nothing is converted. The tool does not run
  without one.
- Passive sources behind one interface: crt.sh, Cert Spotter, the Wayback Machine,
  Common Crawl, urlscan.io and, with a key, VirusTotal.
- Active mode behind `--active`: DNS with wildcard detection, HTTP probing with
  scope-checked redirects, certificate names, favicon hash, dangling CNAME candidates
  for manual review.
- Pacing per host and per address, caps on requests in flight, jitter, backoff,
  `Retry-After`.
- SQLite state, JSON Lines event stream with a JSON Schema, single-file HTML report,
  `diff`, `export js-urls`.
- Fixture mode for demonstrations and tests, with a recorded example run.
