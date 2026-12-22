# Scope file, version 1 (shared by scopemap and bundlesift)

YAML. Both tools require it for anything that touches the network.

```yaml
version: 1
programmes:
  - name: example-programme            # label used in output
    include:                           # what is in scope
      - "example.com"                  # an exact host
      - "*.example.com"                # any depth of subdomain, not the apex itself
      - "192.0.2.0/28"                 # an IP range (CIDR) or a single IP
    exclude:                           # always wins over include
      - "status.example.com"
      - "*.corp.example.com"
    request:                           # optional block
      user_agent: "name/1.0 (+contact)"     # optional; the tool's default is used when absent
      headers:                              # optional; sent with every request to this programme's hosts
        X-Research: "handle"
      rate_limit:
        requests_per_second: 2         # per host; default 2
        concurrency: 4                 # in-flight requests for this programme; default 4
```

## Matching rules

1. Hosts are compared case-insensitively in their ASCII (IDNA) form, without port and without a trailing dot.
2. `*.example.com` matches `a.example.com` and `a.b.example.com`. It does not match `example.com`. The wildcard is only allowed as the whole leftmost label (`*.`); any other use of `*` is an error.
3. A host is in scope when at least one include pattern of a programme matches and no exclude pattern of that programme matches. Programmes are tried in file order; the first one that matches owns the host and its `request` settings apply.
4. An IP literal is in scope only when an include entry lists it exactly or a CIDR entry contains it. A hostname never matches a CIDR entry (the tools do not resolve names to decide scope).
5. Everything else is out of scope. The tool records it as "seen, not touched" and sends nothing to it.
6. Redirects: every hop is checked against scope before it is followed. An out-of-scope hop is recorded and not requested.
7. These request headers are refused when the file is loaded, because they spoof origin or identity: `X-Forwarded-For`, `X-Forwarded-Host`, `X-Real-IP`, `X-Originating-IP`, `X-Client-IP`, `X-Remote-IP`, `X-Remote-Addr`, `Forwarded`, `True-Client-IP`, `CF-Connecting-IP`, `Via`. Header names are compared case-insensitively.
8. Unknown keys are an error, at every level, so that a typo cannot silently change scope. A missing or unsupported `version`, an empty `programmes` list, a programme without a name or with an empty `include` are errors. `requests_per_second` and `concurrency` must be positive numbers.

## Shared conformance cases

`scope-cases.json` (next to this file) holds the cases both implementations must pass. Each repository keeps an identical copy under its tests.
