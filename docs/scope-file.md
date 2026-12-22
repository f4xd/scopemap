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

## Strictness, so that a file means the same thing to both tools

9. Entries in `include` and `exclude` are bare hosts, wildcards, IP addresses or CIDR ranges. An entry with a scheme, a port, a path, credentials or whitespace is an error.
10. A CIDR range must be written with its network address: `192.0.2.0/28` is valid, `192.0.2.1/28` (host bits set) is an error.
11. `include` and `exclude` must be lists of strings. A key with no value (`exclude:` on its own) is an error.
12. Duplicate keys in a mapping and duplicate programme names are errors.
13. Header names must be valid HTTP tokens and header values must be strings. Headers that the HTTP client owns, or that change how the connection behaves, are refused: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Expect`, `Proxy-Authorization`, `Proxy-Connection`.
14. `requests_per_second` is a positive number and may be fractional. `concurrency` is a positive integer; a fractional value is an error.
15. An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) is matched as its IPv4 address.

16. A header value and the user agent hold printable ASCII characters and tabs only (0x20 to 0x7E, and 0x09), and are not empty and do not begin or end with a space or tab. A line break, any other control character or a non-ASCII character is an error, so a value can never add a second header.
17. Two header names in one programme that differ only in case are duplicates, and an error.
18. An include or exclude entry is written in its plain form. An IPv4-mapped IPv6 address or range (`::ffff:192.0.2.1`), square brackets around an address, a netmask after the slash (`/255.255.255.0`) and `*.` in front of an IP address are errors.
19. A string (a name, an entry, a header name or value, the user agent) is written on one line, in single or double quotes or as a plain unquoted word. A plain word is accepted only when it starts with an ASCII letter, continues with ASCII letters, digits, dots, hyphens and underscores, and is not one of the words YAML may read as something else: `y`, `n`, `yes`, `no`, `on`, `off`, `true`, `false`, `null`, in any capitalisation. Everything else must be quoted: numbers, dates, addresses such as `192.0.2.1` and `2001:db8::1`, wildcards, and values with spaces or punctuation. Block scalars (`|` and `>`) are errors.
20. Numbers are written plainly and never quoted. `version` is `1`. `requests_per_second` is decimal digits with an optional fraction (`2`, `0.5`): at most four digits before the point and at most three after it, greater than zero and at most 1000. `concurrency` is decimal digits (`4`): at most four of them, from 1 to 1000. A sign, an exponent, a leading zero, an underscore, hexadecimal, octal or sexagesimal notation, `.inf` and `.nan` are errors, and so are `1.0` for the version and `3.0` for the concurrency.
21. Anchors, aliases, tags, merge keys and more than one YAML document are errors. A `request`, `headers` or `rate_limit` key with no value is an error.
22. A programme name has 1 to 100 printable characters after surrounding whitespace is removed, and names that are equal after that are duplicates. The file is UTF-8 and at most 1 MiB.

23. Entries are ASCII. A non-ASCII entry is an error: write the `xn--` form of the name. A label that starts with `xn--` is compared as written; it is not decoded or checked. A host name entry is at most 253 characters without its trailing dot, in labels of 1 to 63 ASCII letters, digits, hyphens and underscores that neither start nor end with a hyphen, and its last label is not all digits.
24. A host that is being checked is matched as written. A host with white space or any other character an entry cannot have, a non-ASCII host, and an IPv4 address in anything but four decimal parts without leading zeros (`127.1`, `0x7f.0.0.1`, `010.0.0.1`, `3221225985`) are never in scope. Nothing is trimmed and no unusual notation is translated.
25. Besides tab, line feed and carriage return, the file holds no control character (U+0000 to U+001F, U+007F to U+009F) and no U+2028 or U+2029, anywhere, comments included. A byte order mark at the very start is accepted.

## Shared conformance cases

`scope-cases.json` (next to this file) holds the cases both implementations must pass. Each repository keeps an identical copy under its tests.
