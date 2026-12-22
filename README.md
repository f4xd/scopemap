# scopemap

> For systems you are authorised to test, within the programme's rules. Nothing in this
> tool makes testing a system permitted. The scope file is where you write down what you
> are allowed to touch, and the tool holds you to it.

scopemap turns a scope definition into a clean, deduplicated, repeatable map of what is
exposed: the first hour of an engagement. It collects host names and URLs from passive
sources, checks every one of them against your scope file, and, only when you ask for it,
resolves and probes the ones that are in scope at a pace the programme allows. It maps. It
does not scan for vulnerabilities, guess credentials, exploit anything or try to get round a
defence.

## Quick start

Install it with [pipx](https://pipx.pypa.io/) (Python 3.11 or later):

```sh
pipx install git+https://github.com/f4xd/scopemap
```

or from a checkout with `pipx install .`.

Write a scope file. This one uses reserved example names:

```yaml
version: 1
programmes:
  - name: example-programme
    include:
      - "example.com"
      - "*.example.com"
    exclude:
      - "status.example.com"
    request:
      user_agent: "your-handle/1.0 (+you@example.org)"
      headers:
        X-Research: "your-handle"
      rate_limit:
        requests_per_second: 2
        concurrency: 4
```

Then:

```sh
# Is the file valid, and is this host in scope?
scopemap check --scope scope.yaml www.example.com status.example.com

# What would a run ask and send? This prints the plan and sends nothing.
scopemap run --scope scope.yaml --dry-run

# Passive run: only the passive sources are contacted.
scopemap run --scope scope.yaml

# Active run: also DNS lookups and HTTP requests to hosts in scope.
scopemap run --scope scope.yaml --active

# What changed since the run before, and the JavaScript URLs for an analyzer.
scopemap diff
scopemap export js-urls > js-urls.txt
```

Each run writes three things into the workspace (`scopemap-workspace/` unless you pass
`--workspace`): the SQLite state, a JSON Lines event stream and a single-file HTML report.

To see a whole run without contacting anything, use the fixtures that ship with the
repository. Every lookup and request is answered from files:

```sh
scopemap run --scope examples/scope.yaml --fixtures examples/fixtures --virtual-time \
    --active --workspace /tmp/scopemap-demo
```

## What it will and will not do

- **It refuses to run without a scope file.** `run` and `check` stop with an error when
  `--scope` is missing or the file is not valid. Nothing is created and nothing is sent.
- **Scope is checked three times.** Every name is judged when it is first seen. The one
  component that sends requests to targets checks the host again before each request, and
  the transport under it refuses any host that is out of scope even if the code above it
  forgot to ask. DNS lookups go through the same kind of check. If the last check ever
  fires, the run stops with an error.
- **Out of scope means seen, not touched.** A name that turns up and is not in scope is
  recorded with where it was seen, shown in the report, and left alone: no lookup, no
  request, no redirect followed to it.
- **Passive by default.** Without `--active` the only hosts contacted are the passive
  sources listed below. Not even a DNS lookup of a target name is made.
- **It behaves like one polite client.** At most two requests a second per host unless
  the scope file says otherwise, a cap on requests in flight, jitter, backoff. When a host
  answers 429 or 503 the tool waits as long as it is asked to, or gives up on that host
  for the run, and reports it either way.
- **It does not hide.** The user agent names the tool or is the one you set. The scope
  file may not set headers that spoof origin or identity, there is no proxy support and
  proxy environment variables are ignored, and nothing is rotated.
- **It reports dangling CNAMEs and does nothing with them.** A CNAME chain that ends at
  a name that does not exist is listed for a person to look at. The tool never tries to
  register or claim anything.

## Scope file reference

The format is shared with the JavaScript analyzer and fixed by
[docs/scope-file.md](docs/scope-file.md), which is the reference: 26 rules, written so
that a file means the same thing to both tools. The shared cases in
[tests/scope-cases.json](tests/scope-cases.json) are part of this test suite, which runs
all four lists of them. In short:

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
      user_agent: "name/1.0 (+contact)"     # optional
      headers:                              # optional; sent with every request to this programme's hosts
        X-Research: "handle"
      rate_limit:
        requests_per_second: 2         # per host; default 2
        concurrency: 4                 # in-flight requests for this programme; default 4
```

### How a host is matched

- Hosts are compared case-insensitively, without their port and without one trailing
  dot. A port is a colon and one to five digits, at most 65535, and it is taken off
  before the dot. A host with anything else after the colon, or with nothing after it,
  is never in scope. An IPv6 address that has a port stands in square brackets (rule 1).
- A host is matched as it is written, once its port, the square brackets around an IPv6
  address and one trailing dot are taken off. What could not be written as an entry is
  never in scope: a host with white space or another character an entry cannot have, a
  name that is not ASCII, a name that breaks the form given below (an empty label, a
  label of more than 63 characters, a hyphen at the edge of a label, more than 253
  characters, a numeric last label), and an IPv4 address in any notation but four
  decimal parts without leading zeros (`127.1`, `0x7f.0.0.1`, `010.0.0.1`, `3221225985`).
  Nothing is trimmed and nothing is converted or translated. IPv6 addresses are compared
  by value, in any standard spelling (rule 24).
- `*.example.com` matches `a.example.com` and `a.b.example.com`, not `example.com`. The
  wildcard is only allowed as the whole leftmost label (rule 2).
- A host is in scope when an include entry of a programme matches and no exclude entry
  of that programme does. Programmes are tried in file order and the first that matches
  owns the host: its user agent, headers and rate limit apply (rule 3).
- An IP literal is in scope only when an include entry lists it or a CIDR entry contains
  it. A host name never matches a CIDR entry: names are not resolved to decide scope
  (rule 4).
- An IPv4-mapped IPv6 address such as `::ffff:192.0.2.1` is matched as its IPv4 address,
  and the tool requests the IPv4 form (rule 15).
- Everything else is out of scope: recorded as seen, not touched (rule 5).
- Every redirect hop is checked before it is followed. A hop out of scope is recorded
  and not requested (rule 6).

### What a file may hold

- Unknown keys are an error at every level, so that a typo cannot change scope. So are
  a missing or unsupported `version`, an empty `programmes` list, and a programme without
  a name or with an empty `include` (rule 8). A key is given once in a mapping (rule 12).
- A programme name has 1 to 100 printable characters, counted as Unicode code points,
  once the white space around it is removed. White space is what Unicode calls white
  space and nothing else: U+0009 to U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to
  U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. U+001C to U+001F and the byte order
  mark U+FEFF are not white space: at the edge of a name they stay, and the name is
  refused because they do not print. Two names that are equal once the white space is
  removed are duplicates (rules 12 and 22).
- `include` and `exclude` are lists of strings. `exclude:` with nothing after it is an
  error; write `[]` for none (rule 11).
- An entry is a bare host, a wildcard, an IP address or a CIDR range, in its plain
  form. Refused: a scheme, a port, a path, credentials or whitespace (rule 9); a range
  that is not written with its network address, such as `192.0.2.1/28` (rule 10); an
  IPv4-mapped IPv6 address or range, square brackets around an address, a netmask after
  the slash (`/255.255.255.0`), `*.` in front of an IP address, and an address or a range
  followed by a dot (`192.0.2.1.`) (rule 18).
- Entries are ASCII. For a name with other letters, write its `xn--` form; a label that
  starts with `xn--` is compared as written and is not decoded or checked. A host name
  has at most 253 characters, counted without `*.` and without its trailing dot, in
  labels of 1 to 63 letters, digits, hyphens and underscores that neither begin nor end
  with a hyphen. Its last label is not a number: not all digits, and not `0x` followed
  by hexadecimal digits or by nothing (`a.0x1f`), because some resolvers read such a
  name as an IP address (rule 23).
- Header names are HTTP tokens, and two names that differ only in case are duplicates
  (rules 13 and 17).
- A header is refused when proxies use its name to say where a request came from or
  where it should go, because sending it would spoof origin or identity. That is a
  pattern and not a list: `Via` and `Forwarded`; every name that contains `forwarded`,
  such as `X-Forwarded-For`; every name that ends in `-ip`, `-addr` or `clientip`, such
  as `X-Real-IP`, `True-Client-IP` and `X-Remote-Addr`; and `X-Host`, `X-Original-Host`,
  `X-HTTP-Host-Override`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`,
  `X-HTTP-Method` and `X-Method-Override`. Case makes no difference (rule 7).
- Headers that the HTTP client owns, or that change how the connection behaves, are
  refused: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `Upgrade`, `TE`, `Trailer`, `Expect`, `Proxy-Authorization`, `Proxy-Connection` (rule 13).
  A `Host` header would send a request somewhere other than the host that was checked.
- A header value and the user agent hold printable ASCII characters and tabs only. They
  are not empty and do not begin or end with a space or a tab (rule 16). A line break in
  a value would be a second header, and it cannot get in.
- A header set for a programme is sent to every host that programme owns. Keep
  credentials out of the scope file, or give a header that carries one a programme of
  its own that lists exact hosts.
- `requests_per_second` is a number above zero and at most 1000, and may have up to
  three decimals. `concurrency` is a whole number from 1 to 1000 (rules 14 and 20).
- The file is UTF-8 and at most 1 MiB (rule 22). Besides tab, line feed and carriage
  return it holds no control character, and no U+2028 or U+2029, in comments either. A
  byte order mark at the very start is accepted, and one inside a comment is ignored
  (rule 25).
- A tab may stand inside a quoted string or inside a comment, and nowhere else. A
  comment starts with `#` at the beginning of a line or after a space. Outside quotes, a
  `#` directly after a value, a bracket or a comma is an error (rule 26).

### How values are written

YAML versions disagree about what some unquoted words mean, and the reference does not
let a file depend on that.

- A string (a name, an entry, a header name or value, the user agent) stands on one
  line, in single or double quotes or as a plain word. A plain word starts with an ASCII
  letter and goes on with ASCII letters, digits, dots, hyphens and underscores, such as
  `example.com`, and it is not `y`, `n`, `yes`, `no`, `on`, `off`, `true`, `false` or
  `null` in any capitalisation. Everything else is quoted: numbers, dates, addresses
  such as `192.0.2.1` and `2001:db8::1`, wildcards, and values with spaces or
  punctuation. Block scalars (`|` and `>`) are errors. The keys of the format itself
  (`version`, `include` and the rest) may be quoted too, so a file written as JSON loads
  (rule 19).
- Numbers are written plainly and never quoted: `version: 1`, `requests_per_second: 2`
  or `0.5`, `concurrency: 4`. A rate has at most four digits before the point and three
  after it, a concurrency at most four digits. A sign, an exponent, a leading zero, an
  underscore, hexadecimal, octal or sexagesimal notation, `.inf` and `.nan` are errors,
  and so are `1.0` for the version and `3.0` for the concurrency (rule 20).
- Anchors, aliases, tags, merge keys and a second YAML document are errors. So is a
  `request`, `headers` or `rate_limit` key with nothing after it (rule 21).

When a file is refused, `check` and `run` list every problem they found and exit with
status 2. A message names a header and never repeats its value.

### What loads with a warning

- A wildcard over a whole top-level domain (`*.com`).
- An IPv6 range that contains the IPv4-mapped block, `::/0` for instance: mapped
  addresses are IPv4 addresses, and such a range does not cover them.

### Where the tool decides for itself

One kind of entry is refused although no rule names it: an IPv6 address with a zone
(`fe80::1%eth0`), which names an interface of this machine. It is never in scope as a
host either, and neither is an IPv6 address followed by a dot.

A character of a programme name is printable when Unicode says it prints: a letter with
an accent is, a no-break space inside a name is not.

Address ranges decide scope and nothing else: the tool never sweeps a range. A single
address listed in `include` is mapped in active mode like a listed host name.

Header values in the scope file are sent to the programme's hosts and nowhere else. They
are never written to the state file, the event stream, the report or the terminal: only
the header names are.

## Passive sources and what each one is asked

A wildcard entry such as `*.example.com` makes the tool ask about `example.com` and
everything under it. An exact host that no wildcard covers makes it ask the archive
sources about that one host. Address entries are never sent to a source.

| Source | Kind | Host contacted | What it is asked | Key |
| --- | --- | --- | --- | --- |
| `crtsh` | certificate transparency | `crt.sh` | the certificates logged for names under a wildcard entry (`q=%.<domain>`) | none |
| `certspotter` | certificate transparency | `api.certspotter.com` | the certificate issuances for a wildcard entry's domain and its subdomains, at most five pages | optional, `CERTSPOTTER_API_KEY` |
| `wayback` | web archive | `web.archive.org` | the archived URLs of a domain and its subdomains, or of one listed host, one row per distinct URL, at most `--max-urls` | none |
| `commoncrawl` | web archive | `index.commoncrawl.org` | the list of crawls, then the URLs of a domain and its subdomains, or of one listed host, in the newest crawl | none |
| `urlscan` | scan archive | `urlscan.io` | up to a hundred public scans whose page is on a domain or host (`q=page.domain:<domain>`) | optional, `URLSCAN_API_KEY` |
| `virustotal` | passive DNS | `www.virustotal.com` | the known subdomains of a wildcard entry's domain, at most five pages | required, `VIRUSTOTAL_API_KEY` |

`scopemap sources` prints the same list, and `--dry-run` shows the exact questions for
your scope file.

- A source is sent the domain or host in question and the tool's own user agent
  (`scopemap/<version> (+https://github.com/f4xd/scopemap)`). It is never sent the
  programme's user agent or headers.
- Each source may only contact its own host, over HTTPS. A redirect or an index address
  that points anywhere else is refused.
- One request a second per source, one retry after a 429, 502, 503 or 504 (waiting for
  `Retry-After` up to 30 seconds). A source that fails is reported and the run goes on.
  A source that fails twice in a row is left alone for the rest of the run.
- Keys are read from the environment variables above and from nowhere else: not from
  files, not from arguments. A key is sent to its own source in a request header and is
  never printed, logged or stored. `virustotal` is skipped without a key.
- Choose sources with `--sources` and `--skip-sources`, or use `--no-passive` and feed
  names from a file with `--names`. Names from a file are checked against the scope like
  any other.

## Active mode and what it sends

`--active` is the only way to make the tool send anything to a host in scope. The run
says so in its first line of output, in the first event of the stream and at the top of
the report. For every in-scope name it knows, it then does the following and nothing
else.

**DNS.** It asks the recursive resolver of the machine (or the ones given with
`--resolver`) for the A and AAAA records of the name. For each parent domain of the name
it also looks up two random names, to find out whether the domain answers for anything
(wildcard DNS); it only does so where the random name is itself in scope. A CNAME target
is read from the answer and never looked up on its own. At most 20 lookups a second.
`--resolver` changes where these lookups go; the HTTP connections below are made by
name and use the resolver of the system.

**HTTP.** If the name has a public address, it sends `GET /` over HTTPS and over HTTP,
on the default ports. A name that only resolves to addresses on your own machine or
network (loopback, private, link-local and the like) is not probed, because what answers
there is not the target; it is listed as seen, not touched. If such addresses are what
you are authorised to test, list them or their range in the scope file.

The request carries `Host`, `User-Agent`, `Accept: */*`, `Accept-Encoding: gzip` and
the programme's own headers, and nothing else: no cookies, no credentials, no other
method than GET.

- Redirects are followed by hand, at most five hops, and each hop is checked against
  scope first. A hop to another name is only followed once that name has been looked up
  and has an address that is not local. A hop into another programme's host uses that
  programme's settings.
- At most 256 KiB of a page is read. From it the tool keeps the title and the URLs of
  the scripts and the icon the page names.
- It records the status, the `Server` header and a fixed list of technology headers
  (`X-Powered-By`, `X-Generator`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Runtime`,
  `X-Backend-Server`, `X-Served-By`, `X-Varnish`, `X-Cache`, `Via`) as they come. It draws
  no conclusions from them.
- From the TLS connection it records the names in the certificate, its issuer and
  validity dates. Certificates are verified. When one is not trusted the tool records
  why (expired, self-signed, wrong name) and repeats the request without verification,
  so that the host still appears on the map; `--strict-tls` turns that second request
  off.
- If the page answered with a status below 400 it fetches the icon the page names, or
  `/favicon.ico` when the page names none or that one cannot be fetched, and records
  its SHA-256 and the 32-bit MurmurHash3 of its base64 text (the value favicon search
  engines index). An icon on a host out of scope is not fetched.
- Each URL is fetched once in a run, however many redirect chains pass through it.

Names learnt on the way (from certificates, redirects and script tags) are checked
against the scope like every other name. Those in scope are mapped in a follow-up round;
`--depth` sets how many rounds there are (default 1), and what is found after the last
one is listed as seen, not touched.

**Dangling CNAME candidates.** A name whose CNAME chain ends at a name that does not
exist is flagged for manual review. That is all that happens to it.

**Pacing and backoff.**

- Requests to one host are at least `1 / requests_per_second` apart (default: two a
  second). Jitter makes a gap up to a fifth longer, never shorter. Names that resolve to
  the same address share one pace.
- At most `concurrency` requests are in flight per programme (default 4), and at most
  `--concurrency` across the whole run (default 8).
- A request that fails in transit (a timeout while reading, a reset) is retried up to
  `--retries` times with exponential backoff. A refused or timed-out connection is not
  retried.
- On a 429 or a 503 the tool sends that host nothing for as long as `Retry-After` says,
  or for an exponentially growing wait when the header is absent, and then tries again.
  After three such answers in a row, or when the host asks for more than
  `--max-backoff` seconds (default 60), it gives up on the host for the rest of the run.
  Other hosts are not held up meanwhile.

## Output

Everything a run writes goes into the workspace directory, which is created with access
for your user only because it holds target names:

| File | What it is |
| --- | --- |
| `state.sqlite3` | every run of the workspace: names, DNS answers, probes, URLs, source results, backoffs |
| `run-0001.jsonl` | the event stream of run 1 (see below) |
| `run-0001.html` | the report of run 1 |

- **State.** One SQLite file per workspace, one snapshot per run, so that runs can be
  compared. The tables are `runs`, `names`, `dns`, `wildcards`, `http`, `urls`, `sources`
  and `backoffs`; every row carries its `run_id`. `scopemap runs` lists the runs.
- **Report.** One self-contained HTML file: no script, no images, no fonts, no links to
  anywhere but the page itself, and a Content-Security-Policy that forbids every load.
  It can be opened offline. It shows what was found, what was seen and not touched, and
  what failed, and, from the second run on, what changed. `scopemap report` writes it
  again from the state.
- **diff.** `scopemap diff` compares the latest run with the complete run before it, or
  any two with `--from` and `--to`: names, DNS answers, wildcard domains, CNAME
  candidates, URLs that answer (status, title, server, final URL, certificate names,
  favicon hash) and JavaScript URLs that are new, changed or gone. A passive run is only
  compared where it can be. `--format json` gives the same as JSON, and `--exit-code`
  makes the command exit with 1 when something changed.
- **export js-urls.** The JavaScript URLs found in web archives and on probed pages, in
  scope only, sorted, one per line, or JSON Lines with a `url` field with
  `--format jsonl`. With `--scope` every URL is checked against that file again before
  it is written.

Exit status: 0 on success, 1 on a failure while running, 2 when the command line or the
scope file is not acceptable, 130 when interrupted. An interrupted run keeps what it
found and is stored as interrupted.

## Event stream

One JSON object per line. Every object has `t`, the milliseconds since the run started,
and `event`. Wall-clock time is left out so that a recorded run can be shared; `--wall-clock`
adds a `ts` field in UTC. The exact fields are published as a JSON Schema in
[src/scopemap/schemas/events.schema.json](src/scopemap/schemas/events.schema.json), which
`scopemap schema` prints, and a test holds every event the tool writes to it.

[examples/recorded-run.jsonl](examples/recorded-run.jsonl) is a complete active run with
every event type in it. It comes from the fixtures in `examples/fixtures`, which describe
a made-up estate on reserved example names, and not from any real host.
`scripts/record_example.py` writes it again, together with
[examples/report.html](examples/report.html).

A few lines of it:

<!-- sample events: generated by scripts/render_event_reference.py -->

```json
{"t":0,"event":"run.start","tool":"scopemap","version":"0.1.0","stream":1,"mode":"active","run":1}
{"t":350,"event":"name.found","name":"login.example.com","in_scope":true,"programme":"example-programme","source":"urlscan"}
{"t":350,"event":"source.result","source":"urlscan","query":"example.com","names":3,"urls":3,"requests":1,"truncated":false}
{"t":900,"event":"name.skipped","name":"status.example.com","reason":"excluded","source":"crtsh"}
{"t":7294,"event":"ratelimit.backoff","host":"www.example.org","kind":"target","reason":"unavailable","status":503,"retry_after":null,"wait_ms":1012,"attempt":1,"gave_up":false}
{"t":7562,"event":"dns.resolved","name":"shop.example.com","status":"nxdomain","addresses":[],"cname":["shop.vendor.example"],"wildcard":false}
{"t":7562,"event":"cname.candidate","name":"shop.example.com","cname":["shop.vendor.example"],"target":"shop.vendor.example","reason":"target_nxdomain","review":"manual"}
```

<!-- end of sample events -->

<!-- event reference: generated by scripts/render_event_reference.py -->

#### `run.start`

First event of every run.

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | Name of the tool that wrote the stream. |
| `version` | string | Version of the tool. |
| `stream` | always `1` | Version of this event stream. |
| `mode` | one of `passive`, `active` | Active means DNS and HTTP requests are sent to in-scope hosts. |
| `run` | integer or null | Number of the run in its workspace, or null when no state is kept. |

#### `scope.loaded`

The scope file was read and is valid. Header values are never included.

| Field | Type | Meaning |
| --- | --- | --- |
| `sha256` | string | SHA-256 of the scope file. |
| `programmes` | list of programme objects | The programmes of the scope file, in file order. |
| `warnings` | list of strings | Things in the scope file worth a second look, such as a wildcard over a whole top-level domain. |

#### `source.start`

A passive source is about to be asked about one domain or host.

| Field | Type | Meaning |
| --- | --- | --- |
| `source` | string | Name of the passive source. |
| `query` | string | The domain or host the source is asked about. |
| `subdomains` | boolean | True when the question covers everything under the domain. |
| `authenticated` | boolean | True when an API key from the environment is used. |

#### `source.result`

A passive source answered.

| Field | Type | Meaning |
| --- | --- | --- |
| `source` | string | Name of the passive source. |
| `query` | string | The domain or host the source was asked about. |
| `names` | integer | Distinct host names in the answer. |
| `urls` | integer | Distinct URLs in the answer. |
| `requests` | integer | Requests sent to the source for this question. |
| `truncated` | boolean | True when the source had more than the tool asked for. |

#### `source.error`

A passive source failed. The run goes on without it.

| Field | Type | Meaning |
| --- | --- | --- |
| `source` | string | Name of the passive source. |
| `query` | string | The domain or host the source was asked about. |
| `error` | one of `timeout`, `network`, `http_status`, `rate_limited`, `invalid_response`, `refused`, `internal` | What kind of failure it was. |
| `status` | integer or null | HTTP status, when there was one. |
| `detail` | string | A short explanation. It never contains a key or a header value. |

#### `source.skipped`

A passive source was not asked at all.

| Field | Type | Meaning |
| --- | --- | --- |
| `source` | string | Name of the passive source. |
| `reason` | one of `no_api_key` | Why it was not asked. |

#### `name.found`

A host name or address was seen for the first time in this run.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | The name or address, normalised. |
| `in_scope` | boolean | Whether the scope file allows requests to it. |
| `programme` | string or null | The programme that owns the name, when it is in scope. |
| `source` | string | Where it was first seen: a source name, scope, names-file, redirect, tls-cert or page. |

#### `name.skipped`

Seen, not touched: no request is sent to this name in this run.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | The name or address, normalised. |
| `reason` | one of `not_listed`, `excluded`, `depth_limit`, `local_address` | not_listed: no include entry matches. excluded: an exclude entry matches. depth_limit: in scope, but found too late in an active run to be mapped. local_address: in scope, but it only resolves to addresses on this machine or its own network. |
| `source` | string | Where the name was first seen. |

#### `dns.resolved`

Active mode: the result of resolving an in-scope name.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | The in-scope name that was looked up. |
| `status` | one of `ok`, `nodata`, `nxdomain`, `servfail`, `timeout`, `error` | ok: it has addresses. nodata: it exists without addresses. nxdomain: it does not exist. servfail, timeout and error: the lookup failed. |
| `addresses` | list of strings | A and AAAA records, IPv4 first. |
| `cname` | list of strings | The CNAME chain, in order. |
| `wildcard` | boolean | True when the answer matches the wildcard answer of a parent domain. |

#### `dns.wildcard`

Active mode: a random name under this domain resolved, so the domain answers for any name.

| Field | Type | Meaning |
| --- | --- | --- |
| `domain` | string | The domain that answers for any name under it. |
| `addresses` | list of strings | Addresses the random names resolved to. |
| `cname` | list of strings | The CNAME chain the random names resolved through. |

#### `http.probed`

Active mode: the result of probing one URL of an in-scope host.

| Field | Type | Meaning |
| --- | --- | --- |
| `url` | string | The URL that was probed: scheme, host and /. |
| `host` | string | The host that was probed. |
| `programme` | string | The programme that owns the host. |
| `status` | integer or null | Status of the last response received, or null when there was none. |
| `final_url` | string or null | URL of the last request that was sent. |
| `chain` | list of hop objects | Every request that was sent, in order. |
| `stopped` | null or stopped object | Why the redirect chain was not followed further, or null. |
| `title` | string or null | The page title, cleaned and cut to 200 characters. |
| `server` | string or null | The Server header of the last response. |
| `headers` | object | Technology headers of the last response, lower-case names. |
| `content_type` | string or null | The Content-Type header of the last response. |
| `tls` | null or tls object | The certificate the probed host presented, for https URLs. |
| `favicon` | null or favicon object | The hashes of the icon, when one was fetched. |
| `scripts` | integer | JavaScript URLs referenced by the page. |
| `error` | one of null, `timeout`, `connect`, `tls`, `protocol`, `backed_off`, `other` | Why there is no response, or null. |
| `detail` | string or null | A short explanation of the error. |

#### `cname.candidate`

Active mode: a CNAME chain ends at a name that does not exist. For manual review only: the tool never tries to claim or register anything.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | The in-scope name. |
| `cname` | list of strings | Its CNAME chain, in order. |
| `target` | string | The last name in the chain. |
| `reason` | one of `target_nxdomain` | Why it is a candidate. |
| `review` | always `manual` | Always manual: the tool does nothing with a candidate. |

#### `ratelimit.backoff`

A host answered with rate limiting or was unavailable, or a request failed in transit. The tool waits before it sends that host anything else, or gives up on it.

| Field | Type | Meaning |
| --- | --- | --- |
| `host` | string | The host that is left alone. |
| `kind` | one of `target`, `source` | target: a host in scope. source: a passive source. |
| `reason` | one of `rate_limited`, `unavailable`, `transport_error` | rate_limited: status 429. unavailable: status 503, or 502 or 504 from a source. transport_error: the request failed in transit and is tried again. |
| `status` | integer or null | The HTTP status, when there was one. |
| `retry_after` | number or null | Seconds the server asked for in Retry-After, when it did. |
| `wait_ms` | integer | How long nothing is sent to the host. 0 when the tool gave up on it. |
| `attempt` | integer | How many times in a row this has happened with the host. |
| `gave_up` | boolean | True when nothing more is sent to this host in this run. |

#### `run.summary`

Last event of every run.

| Field | Type | Meaning |
| --- | --- | --- |
| `mode` | one of `passive`, `active` | The mode of the run. |
| `status` | one of `complete`, `interrupted`, `failed` | How the run ended. |
| `duration_ms` | integer | Length of the run in milliseconds. |
| `names_in_scope` | integer | Names seen that are in scope. |
| `names_out_of_scope` | integer | Names seen that are out of scope. |
| `not_touched` | integer | Names seen to which no request was sent: out of scope, found too late to be mapped, or resolving only to local addresses. |
| `urls_in_scope` | integer | URLs known on hosts in scope. |
| `js_urls` | integer | Of those, JavaScript URLs. |
| `sources_ok` | integer | Questions a passive source answered. |
| `sources_failed` | integer | Questions a passive source failed to answer. |
| `source_requests` | integer | Requests sent to passive sources. |
| `dns_lookups` | integer | Names sent to the resolver, the random names for wildcard detection included. |
| `resolved` | integer | Names with at least one address. |
| `unresolved` | integer | Names that were looked up and have no address. |
| `wildcard_domains` | integer | Domains found to answer for any name. |
| `cname_candidates` | integer | Dangling CNAME candidates. |
| `probed` | integer | URLs probed. |
| `responded` | integer | URLs that answered with a status. |
| `target_requests` | integer | Requests sent to hosts in scope, every attempt counted. Always 0 in passive mode. |
| `backoffs` | integer | Number of ratelimit.backoff events. |

### Objects inside events

#### The programme object

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | Name of the programme. |
| `include` | list of strings | Include entries, normalised. |
| `exclude` | list of strings | Exclude entries, normalised. |
| `requests_per_second` | number | Most requests a second to one host. |
| `concurrency` | integer | Most requests in flight for the programme. |
| `user_agent` | string or null | The programme's user agent, or null for the tool's default. |
| `header_names` | list of strings | Names of the extra request headers. Their values are never written. |

#### The hop object

| Field | Type | Meaning |
| --- | --- | --- |
| `url` | string | The URL that was requested. |
| `status` | integer or null | Null when the request failed. |

#### The stopped object

| Field | Type | Meaning |
| --- | --- | --- |
| `reason` | one of `out_of_scope`, `not_resolved`, `local_address`, `max_redirects`, `loop`, `unsupported_scheme`, `invalid_location` | Why the chain was not followed further. out_of_scope: the next hop is not in scope. not_resolved: the next hop is a name without an address. local_address: the next hop only resolves to addresses on this machine or its own network. |
| `url` | string or null | The redirect target that was not requested. |

#### The tls object

| Field | Type | Meaning |
| --- | --- | --- |
| `verified` | boolean | False when the certificate did not pass verification and the request was repeated without it. |
| `verify_error` | string or null | Why the certificate was not trusted. |
| `version` | string or null | TLS version of the connection. |
| `subject` | string or null | Subject common name. |
| `issuer` | string or null | Issuer common name or organisation. |
| `names` | list of strings | Subject common name and subject alternative names. |
| `not_before` | string or null | First day of validity. |
| `not_after` | string or null | Last day of validity. |
| `sha256` | string or null | SHA-256 of the certificate. |

#### The favicon object

| Field | Type | Meaning |
| --- | --- | --- |
| `url` | string | The URL the icon was fetched from. |
| `mmh3` | integer | MurmurHash3 (32-bit, signed) of the base64 text of the icon, the form favicon search engines use. |
| `sha256` | string | SHA-256 of the icon. |
| `bytes` | integer | Size of the icon in bytes. |

<!-- end of event reference -->

## Fixtures

`--fixtures DIR` replaces the network with recorded answers: every DNS lookup and HTTP
request of the run is answered from `DIR/fixtures.json` and the files it names, a request
that has no answer there fails like a refused connection, and API keys are not read. With
`--virtual-time` the run does not wait either: the clock jumps over every pause, so the
run finishes at once and its timings are the same every time. The test suite and the
example in `examples/` are built on this. [docs/fixtures.md](docs/fixtures.md) describes
the file format.

## Limits and non-goals

- It is not a vulnerability scanner. It sends `GET /` and a favicon request, reads what
  comes back and reports it. It does not try paths, parameters, payloads, credentials or
  other ports.
- It does not sweep address ranges or scan ports. Hosts are probed on 443 and 80 only.
- Scope is decided by name, not by where a name points; the one exception is the rule
  above for names on local addresses. A name in scope that resolves to somebody else's
  platform is still probed; exclude it if the programme's rules say so.
- The rule for local addresses relies on the tool's own lookup. The connection is then
  made by name through the resolver of the system, which could answer differently.
- DNS lookups go through your recursive resolver, so its operator sees the names, and
  the authoritative servers of the target see the lookups that follow. Only passive mode
  is passive.
- The passive sources are third parties with their own terms and limits. Their adapters
  are written from the published descriptions of their answers and tested against
  hand-written fixtures, not against the live services, and `crt.sh` publishes no
  description at all. When a source changes what it returns, the run reports it as a
  failed source and carries on.
- Wildcard detection compares a name's answer with the answer for random names. A name
  with its own record that points to the same place as the wildcard is marked as a
  match all the same.
- Only the certificate presented on port 443 of a probed host is read. HTTP/1.1 only.
- State files, event streams and reports contain the names of what you map. Treat them
  like the rest of your engagement notes.
- A dangling CNAME candidate is a lead, not a finding. The same goes for everything else
  in the report.

## Development

```sh
uv sync            # environment and locked dependencies
make check         # lint, format check, strict type check and tests
make example       # write the generated files again (see below)
```

The test suite never touches the network: every test runs on mocked transports and
fixtures with reserved example names, and a guard fails any test that opens an internet
socket or resolves a name. The GitHub Actions workflow runs the same `make check` on
Python 3.11 to 3.14.

Two files are generated and checked by the tests: the example run in `examples/`
(`scripts/record_example.py`) and the event tables in this file
(`scripts/render_event_reference.py`). `make example` writes both again.

## Licence

MIT. See [LICENSE](LICENSE).
