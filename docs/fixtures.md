# Fixtures

A fixture directory stands in for the network. With `scopemap run --fixtures DIR` every
DNS lookup and every HTTP request of a run is answered from `DIR/fixtures.json` and the
files it names. Nothing is sent anywhere and API keys are not read. The test suite and
the example in `examples/` use the directory `examples/fixtures`.

Add `--virtual-time` to jump over every wait. The run then finishes at once, and with a
fixed `--seed` its event stream is the same every time.

## fixtures.json

```json
{
  "description": "free text",
  "dns": {
    "www.example.com": {"a": ["192.0.2.10"], "aaaa": ["2001:db8::10"], "delay_ms": 25},
    "shop.example.com": {"cname": ["shop.vendor.example"], "status": "nxdomain"},
    "*.dev.example.com": {"a": ["192.0.2.30"]},
    "mail.example.com": {}
  },
  "http": [
    {
      "url": "https://www.example.com/",
      "status": 200,
      "headers": {"content-type": "text/html; charset=utf-8", "server": "ExampleServer/2.4"},
      "body_file": "bodies/www-home.html",
      "gzip": true,
      "delay_ms": 180,
      "tls": {"names": ["www.example.com", "example.com"], "issuer": "Example Test CA 1"}
    },
    {
      "url": "https://busy.example.com/",
      "sequence": [
        {"status": 429, "headers": {"retry-after": "3"}},
        {"status": 200, "body": "<title>Busy</title>"}
      ]
    },
    {"url": "http://api.example.com/", "error": "connect"}
  ]
}
```

### dns

Each key is a name. A key that starts with `*.` answers for every name under it. A name
that is not listed does not exist.

| Field | Meaning |
| --- | --- |
| `a`, `aaaa` | addresses |
| `cname` | the CNAME chain, in order |
| `status` | `ok`, `nodata`, `nxdomain`, `servfail`, `timeout` or `error`; by default `ok` with addresses and `nodata` without |
| `delay_ms` | how long the answer takes |

### http

Each entry answers one URL, matched exactly. A URL that is not listed fails like a
refused connection. An entry is either one response or a `sequence` of responses that
are served in turn, the last one repeating.

| Field | Meaning |
| --- | --- |
| `status` | status code, 200 by default |
| `headers` | response headers |
| `body`, `body_file`, `body_base64` | the body: text, a file inside the fixture directory, or base64 |
| `gzip` | compress the body and say so in `Content-Encoding` |
| `delay_ms` | how long the response takes |
| `error` | fail instead of answering: `connect`, `connect_timeout`, `read_timeout`, `reset` or `protocol` |
| `tls` | the certificate an `https` URL presents: `names`, `subject`, `issuer`, `not_before`, `not_after`, `version`, and `verify_error` to make it untrusted |

An `https` URL without a `tls` block presents a certificate for its own host name.
Certificates are generated when the fixtures are loaded and are the same every time.

## Recording an example

`scripts/record_example.py` runs the tool on `examples/scope.yaml` and
`examples/fixtures` and writes `examples/recorded-run.jsonl` and `examples/report.html`.
With `--check` it writes nothing and fails if those two files are out of date.
