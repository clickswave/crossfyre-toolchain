# crossfyre mcp

`crossfyre mcp` serves the five engines to an MCP client over stdio. An agent can find a domain's subdomains, check names for subdomain takeover, scan a host's ports, look for content on a site, fingerprint a service, test endpoints for injection, run template checks, check a finding again by its proof, read toolmark's inventory and replay single requests. It needs no account. With an MCP key it can also reach a Crossfyre Cloud workspace; see [Cloud](#cloud). Tool calls are refused for any destination the scope file you write does not list; requests an engine makes on its own are covered under [Known limits](#known-limits).

It is in crossfyre 0.1.38 and later, and needs the engines released with it. An older engine daemon is refused before anything is sent, because it cannot be told to dial only the addresses the server checked or to leave redirects alone.

## Before you start

Install the engines and start their daemons. `toolmark` and `plessor` serve most tools; `voyage` serves `find_subdomains` and `check_takeover`, and `doorward` and `ambulo` serve `scan_ports` and `discover_content`:

```sh
crossfyre extension install toolmark
crossfyre extension install plessor
crossfyre extension start toolmark
crossfyre extension start plessor
```

The daemons keep what they find in PostgreSQL, so install PostgreSQL's programs first (`sudo apt install postgresql` on Debian, Ubuntu or Kali), or point them at a database you run with `crossfyre db external`. [Where scan state is kept](../README.md#where-scan-state-is-kept) has the details.

## The scope file

The server reads one file when it starts and never writes it. By default it is `<data-dir>/mcp/scope.toml`, which on Linux is `~/.config/crossfyre/mcp/scope.toml`. `crossfyre mcp` prints the path to stderr when it starts, and the `get_scope` tool shows it. `--scope-file` points somewhere else.

```toml
# Written by a person. crossfyre mcp reads this file when it starts and never writes it.
entries = ["app.example.com", "api.example.com:8443", "*.staging.example.com", "10.20.0.0/24"]
exclude = ["admin.staging.example.com", "*.corp.staging.example.com"]   # wins over entries
allow_writes = false                  # test_writes, and send_http_request writes (GET/HEAD/OPTIONS and GraphQL query POSTs are reads, unless they carry a GraphQL mutation)
allow_private = false                 # names that resolve to private, loopback or link-local addresses
max_concurrent_scans = 3              # 1..=10
max_scan_starts_per_hour = 20         # 1..=200
requests_per_second_per_host = 2      # 1..=20, every tool's requests to one host, scans included
max_parallel_per_host = 2             # 1..=20, requests open at once to one host, in every scan
# Only when a program caps volume: requests to the hosts above, ever and in any hour.
# Each request this server sends or paces counts, and what each scan sent as its engine
# counted it; once either is spent every traffic tool refuses. Unset means none.
# max_requests_total = 5000           # 1..=10000000
# max_requests_per_hour = 500         # 1..=1000000

# Only for a client that does not show you the authorisation question: your answer, by
# hand, for this list. `crossfyre mcp scope status` prints the list's list_sha256;
# editing the entries, exclude, allow_writes or allow_private voids it. These two lines
# go above every [table] line, such as [request_headers], or that table takes them in.
# authorised_by = "Your Name, 2026-12-12"
# authorised_list_sha256 = "<list_sha256 from crossfyre mcp scope status>"

# Only when a program asks for one: headers every request to these hosts carries.
# [request_headers]
# "X-HackerOne-Research" = "your-username"
```

| Key | Meaning |
| --- | --- |
| `entries` | The destinations traffic may go to, in the same syntax as the [`scope`](../scope/) crate: a host, `host:port`, `*.domain` (subdomains only, not the domain itself, and with no port after it), an address, or a range such as `10.0.0.0/24`. A wildcard covers every name under its base, so `*.co.uk` means every site under `.co.uk`. One whose base ends in a number, such as `*.0.0.1`, is refused, since it could only ever match addresses, and so is an IPv4 address not written as four decimal numbers without leading zeros, such as `010.0.0.5` or `10.0.0.5-20`: a run of addresses is written as ranges. A name with letters outside ASCII is written in its `xn--` form. |
| `exclude` | Destinations kept out whatever entry would admit them, in the same syntax: the out-of-scope list a program writes under its wildcard. To keep one port out, name each host with it (`app.example.com:8443`), since `*.example.com:8443` is refused. An excluded name is refused before anything is sent, `check_scope` names the exclusion that refused it, and every engine is handed the exclusions with the entries, so a fence an engine keeps itself, such as the names voyage probes or the hosts plessor follows up to, keeps them out too. An excluded address or range also holds for a name that resolves to it: the name is dialled only at its other addresses, and refused when it has none. A range is admitted only when nothing in it is excluded, and work under a domain every name of which is excluded is refused. |
| `allow_writes` | Lets `test_injection`, `scan_templates`, `verify_finding` and `workbench_test_injection` use `test_writes`, and `send_http_request` and `workbench_replay` send methods other than GET, HEAD and OPTIONS, apart from the GraphQL queries `send_http_request` sends as reads, and lets `send_http_request` and `workbench_replay` send a GET, HEAD or OPTIONS that carries a GraphQL write in its query string or body. Each still needs a confirmation. |
| `allow_private` | Lets a name in `entries` reach a private, loopback or link-local address. An address you list yourself is always allowed. |
| `max_concurrent_scans`, `max_scan_starts_per_hour` | Caps on `find_subdomains`, `check_takeover`, `scan_ports`, `discover_content`, `test_injection`, `scan_templates`, `workbench_test_injection` and a `fingerprint` of a list (`urls`), counted together. A `fingerprint` of one `url` is not counted. |
| `max_requests_total`, `max_requests_per_hour` | A budget of requests to the hosts in `entries`, over the program's life and in any hour, for a program that caps volume as well as rate. Neither is set unless you write it. Each request this server sends or paces counts one: a `send_http_request` and each redirect hop it follows, a `workbench_replay` and a `fingerprint` of one `url` (whose row also carries what toolmark sent for it, so it counts one more than was sent). A `verify_finding` counts every request of the proof it sends, and sends none unless they all fit. A scan's own requests count too, from the count its engine keeps on the scan's row (`requests` in its progress: the sends its `rate_cap` let through, or for doorward the connections it started), for scans inside the scope as the scan caps count them; a scan's requests count toward the hour while it has changed in the last hour. A running scan's count is written with its progress, or about once a second where it says none, and once more when it ends or is stopped, so a scan still running may have sent a little more than is counted. Once either budget is spent every traffic tool refuses with `budget_spent`, scans included, and the hourly refusal says how long to wait. Every installed engine is asked what its scans sent before anything goes, so one that is not running refuses with `budget_unavailable` until it is started. A Cloud launch is refused the same way, as what a Cloud scan sends is not counted here. The count is kept in `requests.jsonl` beside the scope file, and the most each scan sent in `scans.jsonl`, so neither a restart nor deleting a scan gives it back, and a line counts while the file admits its host, so `get_scope` shows what is spent for the hosts listed now. Remove both files, with the server stopped, to start the count again from the scans the engines still keep. A file that was changed so that it no longer reads, or that is a link, refuses with `budget_unavailable` and says why. |
| `request_headers` | Headers every request to the hosts in `entries` carries, from every tool and engine: hand requests, scans, follow-ups, retries and raw template requests alike. Write them only when a program asks for them, such as a research header naming you; with none written, none is sent. A header the call sets itself wins in `send_http_request`. A Cloud scan cannot be given them, so while the file sets one and has entries a Cloud launch is refused with `headers_unavailable`. Credentials, cookies, the User-Agent and the transport's own headers cannot be given this way. |
| `authorised_by`, `authorised_list_sha256` | Your answer to the authorisation question below, written in the file for a client that says it can show the question and then answers it on its own. `authorised_by` is `"<your name>, <YYYY-MM-DD>"`. `authorised_list_sha256` is the `list_sha256` that `crossfyre mcp scope status` prints and `get_scope` shows, a hash of `entries`, `exclude`, `allow_writes` and `allow_private`. While it matches, the server takes the file's answer and asks nobody. Change any of those four and the answer no longer counts until you write the new hash: the server asks as if there were no answer, refuses traffic in a client that cannot ask, and `status` says why. Rates, caps and headers are not in the hash. Only you write these, by hand; never let the agent write them. |
| `requests_per_second_per_host`, `max_parallel_per_host` | What each host in `entries` is sent, at most. Every engine scan and check (`scan_ports`, `discover_content`, `find_subdomains`, `check_takeover`, `test_injection`, `scan_templates`, `fingerprint`, `verify_finding`) is held to both on every request it sends, retries and follow-ups included, and an engine that cannot say it honours them is not used. `send_http_request` and `workbench_replay` keep to the rate on their own, so a hand request sent while a scan of the same host runs adds to the scan's rate: when a program counts every tool together, set the rate below its limit. Neither reaches a Cloud scan, which runs at the platform's own pace: when the file sets either, the launch question, the approval form and the launch's `rate_note` say so. |

The server refuses to start if an entry does not parse, a key is unknown, a number is out of range, or, on Linux and macOS, the file or its directory belongs to another user or can be written by its group or by everyone. A missing file, or one with no entries, starts the server with every traffic tool refusing until you write it. Changes take effect when the server restarts; `status` says when the file on disk no longer matches what was loaded.

Keep the file outside the project the agent works in, and deny the client edits to it. The scope guard covers only the traffic these tools send. It protects against a model's mistakes and against instructions planted in what it reads. It does not stop an agent that also has a shell or can write files: such an agent can edit the scope file, or leave this server out and run the engines, curl or anything else directly. Only the client's own permission settings limit that.

## Add it to your client

Claude Code:

```sh
claude mcp add crossfyre -- crossfyre mcp
claude mcp add crossfyre -- crossfyre mcp --scope-file /home/you/engagements/acme/scope.toml
```

or in `.mcp.json`:

```json
{ "mcpServers": { "crossfyre": { "command": "crossfyre", "args": ["mcp"] } } }
```

Cursor (`~/.cursor/mcp.json` or `.cursor/mcp.json`):

```json
{ "mcpServers": { "crossfyre": { "command": "crossfyre", "args": ["mcp"] } } }
```

VS Code (`.vscode/mcp.json`):

```json
{ "servers": { "crossfyre": { "type": "stdio", "command": "crossfyre", "args": ["mcp"] } } }
```

If you set `CFX_DAEMON_TOKEN` for the daemons, put it in the server's `env` in your user-level client config (for example `claude mcp add -e CFX_DAEMON_TOKEN=... crossfyre -- crossfyre mcp`, or `~/.cursor/mcp.json`), not in a project file you commit. With it set, the MCP server sends the token and its requests to whatever listens on an engine's port, even one that another account on the machine put there while the engine was stopped. Without it, on Linux, it sends them only to a listener that runs as you or as root. A scan with a captured session is sent only to a listener that runs as you, whether it is set or not.

## Tools

| Tool | What it does | Sends traffic |
| --- | --- | --- |
| `status` | Version, the loaded scope and its hash, which daemons are listening, limits, recent refusals, and hints. | No |
| `get_scope` | The scope file's entries and settings, or how to write one. | No |
| `check_scope` | Whether URLs, hosts, `host:port` or ranges are in scope, and which entry admits them. | No |
| `find_subdomains` | voyage on one domain: its passive sources, and with words, names tried under it. Each name found is looked up (turn it off with `resolve: false`): its finding says whether it resolves, with its A, AAAA and CNAME records, and a CNAME chain ending in a name that does not exist is graded low, as a lead for `check_takeover`, which the finding's `next_step` says outside `target_data`. A name `exclude` keeps out is not looked up: a word that makes one is not tried, and one a passive source gave is listed without records. The passive names are looked up for at most 10 minutes, and any left then are listed without records too. Once the scan ends, a note on it counts each of these. The domain has to be listed, or covered by a `*.` entry; words need the `*.` entry. Returns a scan handle. | Yes |
| `check_takeover` | voyage's takeover check of the names under one domain or of up to 250 names: a CNAME to a name that does not exist or to a service showing its page for an unclaimed name, and a name whose NS delegation its name servers refuse, with none that answers, graded by DNS host (high on AWS Route 53 when every one answers REFUSED, a tentative lead otherwise). A name it could not settle, because the resolvers or the name servers gave no answer or nothing was found in a CNAME chain longer than the 8 names voyage follows, is listed at info as `Takeover check not settled`, which is not a takeover. A domain needs a `*.` entry; each name given has to be listed. Returns a scan handle. | Yes |
| `scan_ports` | doorward's connect scan of one host, on up to 1024 ports the scope file admits for it, with services and banners. A port excluded at the address the host resolves to is refused and named. Returns a scan handle. | Yes |
| `discover_content` | ambulo on one origin: up to 5000 words in place of `::FUZZ::` in the URL's path or query, each requested with GET. Returns a scan handle. | Yes |
| `fingerprint` | toolmark on one URL: technologies, CVE leads by version, title and server, after following the page's redirects for up to five hops while each is in the scope file. Or on a list of up to 500, one target at a time, each sent a TCP connection first and skipped when it takes none within two seconds: returns a scan handle and a row for each target done, with its status, technologies, title, server and WAF, or why it was skipped. A name that does not resolve, or resolves only to an address the scope file does not allow, is left out of the list and named. | Yes |
| `test_injection` | plessor's injection pass on one URL or up to 100 endpoints on one origin. Returns a scan handle. | Yes |
| `scan_templates` | plessor's template checks on one target, chosen by what toolmark saw there in the last week, with that inventory's CVE leads answered. Returns a scan handle. | Yes |
| `verify_finding` | One plessor template finding checked again by its proof: reproduced, changed, not reproduced or unreachable, with the evidence. | Yes |
| `send_http_request` | One request, with redirects followed only when asked. With `save_to`, the body is saved whole to a file, up to 16 MiB, and only its id, path, size and sha256 come back. | Yes |
| `extract_saved` | The URLs, paths, GraphQL operations and keys in a body `send_http_request` saved, or the matches of a regular expression, each distinct and capped. | No |
| `oast_new` | A callback address on the OAST server for a payload sent by hand, under a label, kept alive for up to a week. | To the OAST server only |
| `oast_hits` | What reached those addresses: time, protocol, source, name, and for HTTP the method, path, user agent, referer and request. | To the OAST server only |
| `list_scans` | Scans, newest first. Names an installed engine that is not running or whose scans could not be read, since what it keeps is not in the list. | No |
| `get_scan` | One scan's status, progress, counts and notes, and for a fingerprint a row for each target done, read on with `next_cursor`. | No |
| `list_findings` | Findings, oldest first, with a cursor that also follows a running scan. Names the engines whose findings it does not have, in `not_running` for one that is stopped. | No |
| `export_findings` | One field (name, URL, host, class, parameter or template) of every finding of a scan in one call, returned or written to a file one a line. | No |
| `get_finding` | One finding with up to 32 KB of evidence. | No |
| `get_inventory` | What toolmark knows runs on each host in scope, with the CVE leads of each version and what a template scan answered for them. | No |
| `cancel_scan` | Stops a running scan. Says `stopped` when the engine confirmed it and `requested` when it could not. | No |

Seven `workbench_*` tools are added while a Crossfyre Workbench answers; see [Workbench](#workbench).

Scans and findings are read back from the engines that keep them, whoever started them: this server, another one, the command line or the Workbench. Only scans whose target is inside the loaded scope file are listed, and an id of one outside it is answered as `not_found`, as an unknown id is. A scan this server cancelled reads `cancelled`; one its engine stopped for another reason, such as the server stopping while it ran, reads `interrupted`.

A lead's answer from `scan_templates` is `confirmed`, `checked, not found` or `not checked` with the reason, and a `verify_finding` answer of `not reproduced` is the same kind of negative. Neither is proof the host is safe: a WAF, another path, a needed login or another configuration can hide what was looked for. `scan_templates` asks toolmark's daemon for its inventory and hands the answers back to it, and never starts toolmark; with toolmark stopped, or nothing seen on the target in the last week, every template runs and the result says so. `verify_finding` takes a finding whose `verifiable` is true. An injection or authorization finding keeps no proof, and a proof that needs a session cookie or token, or an out-of-band callback, is refused as `not_verifiable` with nothing sent.

## What it will not do

- Write or widen the scope. No tool takes a scope entry.
- Reach a private, loopback, link-local or cloud metadata address through a name, unless the file allows it. The engines are given the address the server checked for each name, so they do not look the name up again.
- Let an engine follow a redirect out of scope. `send_http_request` follows redirects only when asked, and `fingerprint` only on a landing page, and both check every hop against the scope file and its address before sending to it.
- Run commands or take file paths.
- Return text from a target anywhere but under `target_data`, which is marked `"untrusted": true`. That text is stripped of terminal escapes, control characters and invisible or reordering characters, and capped.

Secrets in responses and evidence (bearer tokens, common key formats, and headers, parameters, JSON members and multipart form parts whose names say they hold a password, token, key, secret, session or signature, or are `sid`, `sig` or an OAuth `code`) are masked in results, whether they arrive as structured fields or inside raw request text such as a Repeater draft. A value in quotes (`DB_PASSWORD="..."`) and the members of JSON held inside a JSON string are masked the same way. A quote right after such a name and `=` is read as the start of a value even where it closes a string, as in `'/cb?token=' + t`, so the text from there to the next such quote is masked too, or to the end when there is none. Quotes in a row, as in `"""..."""` or SQL's `''...''` in a string, open a value together and the same ones close it, and `""` is an empty value only before a space or a line break with no second pair after it. In JSON a string ends where the JSON says, and nothing past it is masked for this. In `name=value`, quoted or not, a name that only says `key` for the keyboard or an SVG animation (`onkeyup`, `data-keyboard`, `keyTimes`) or `auth` for an author hides nothing, and neither does an `accesskey` of one character in quotes. A session id carried in a URL's path (`;jsessionid=`, an ASP.NET `(S(...))` segment) is masked too, and the rest of a URL is shown as it was written. `workbench_list_history` matches `url_contains` against the URL as shown, and matches `search` against each exchange as shown, reading the rows the other filters give up to 50 a call, so neither finds text inside a masked value. Cookie headers keep each cookie's name and lose its value, so `sid=[redacted]; theme=[redacted]` still shows that a session was there. A value that has a known credential format as a whole is shown as that format, such as `[redacted:aws-access-key]` or `[redacted:jwt]`, whether it was found by its format or under a secret name. A value hidden for its name or its place that has none of those formats is shown as `[redacted:random]` when it looks generated (16 characters or more, all digits or with letters and digits mixed, as a key or a session id is) and as a plain `[redacted]` when it does not, so a key under a name such as `feature_key_name` can be told from a label under the same name without either being shown. A bearer token is a credential whatever it looks like and is shown as `Bearer [redacted]`. A masked `Authorization` value keeps a scheme known by name, as in `Basic [redacted]`. A result with anything masked in it carries a `redacted` field beside the rest: how many values were hidden, what each kind of mask stands for, the fields that hold them (down to the `target_data` that holds one, since the names below it were written by the target, and at most ten, with `more_places` when there are more), and how to see them. A mask in the line of text that sums a result up is not counted. It says nothing of a value beyond its kind: no length, no prefix and no hash, since a short label could be recovered from a hash by guessing. It is read off the result as shown and counts only the masks this server made in answering the call, so text a target sent that already reads `[redacted]` or `[redacted:github-token]` is not counted. When `export_findings` writes its values to a file with `save_to`, the field describes what went into the file, under `saved`. `--no-redact` turns that off for results; the audit log is masked either way.

A refusal is masked the same way, its sentence included, since a sentence can quote what a Workbench or an engine said, and so are the Cloud's own words in `cloud_message` and `cloud_errors`. Its `redacted` field is in the JSON after the sentence, and names the sentence as `message` when a mask is in it.

## Confirmations

The first time a tool would send traffic, the server asks you, through the client, to confirm that you are authorised to test everything in the scope file. It asks once per server process. If you say no, every later traffic call in that process is refused without asking again; restart the server to be asked again. If you dismiss the question, or leave it unanswered for two minutes, only that call is refused, and the next one asks again. A call cancelled while the question is open ends at once.

Some clients say they can show the question and then answer it without showing it to anybody. A no or a dismissal back in under a second is taken to be the client's, and the refusal says so and gives the two lines to write in the scope file. A write action refused that way says so too.

To answer the question in the file:

1. Run `crossfyre mcp scope status`, with `--scope-file` if the server is started with one. It reads the file the way the server does and prints the list's `list_sha256`, whether an answer is in force, and the lines to add. It sends nothing and writes nothing.
2. Check the list, and add `authorised_by = "<your name>, <YYYY-MM-DD>"` and `authorised_list_sha256 = "<the hash it printed>"` to the file yourself, above every `[table]` line such as `[request_headers]`. TOML puts a key written below a table's line into that table, so the server refuses to start when either key is under `[request_headers]`, where it would otherwise be sent to every host as a header.
3. Restart the MCP server. `crossfyre mcp scope status` and `status` then say the answer is in force. How fast an answer came never lets anything through, and a no from the client still holds until the server restarts. With `authorised_by` in force the question is not asked and the audit log records `"confirmation":"authorised_by"`. A call refused because the answer was written for another list records `authorised_by_stale`. `authorised_by` answers only this question: write actions still need a yes each time.

A write action needs `allow_writes` and a yes each time: every `test_injection`, `scan_templates`, `verify_finding` and `workbench_test_injection` call with `test_writes`, and the first request with a write method to each host and port in `send_http_request`, and in `workbench_replay` for each project. In `send_http_request`, a write whose Host, X-Forwarded-Host, X-Original-Host, X-Host, X-Forwarded-Server, X-HTTP-Host-Override or Forwarded header names another host is asked about on its own, and the question names that host, or says the value is not a plain host name; one that names more than six is refused. A yes in one of those two does not count in the other, since a replay goes out as the captured user. A GET, HEAD or OPTIONS request that asks for another method through `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` (with `-` or `_` in the name, since a CGI or FastCGI front end reads both the same), a `_method` query field, or a `_method` form field, JSON member or multipart part in its body counts as a write in `send_http_request`, and so does a proof's request in `verify_finding`, where POST is a write too. A field whose name only ends in `_method`, such as `payment_method`, does not. A redirect whose Location asks for a write that way is not followed without `allow_writes`, and is asked about unless a write to that host and port, with the same Host and forwarding headers, was already allowed. A client that cannot show a confirmation gets the first-traffic check from the file alone, unless the file's `authorised_by` was written for another list, and is refused write actions.

A POST of GraphQL queries is a read in `send_http_request`, since most GraphQL APIs take nothing but POST. It has to go to a path ending in `/graphql`, `/graphql.json` or `/gql`, every segment of it plain characters, with no query string, since express-graphql takes `query` from the query string ahead of the body. It has to be sent with `Content-Type: application/json` (UTF-8 if a charset is given), since a form body can carry a second `query` inside a JSON string. The body has to be one JSON object of `query`, `operationName` and `variables`, or a list of them, with no member given twice and no `extensions`, where a persisted query names a stored document in place of the text. Every `query` is parsed, not matched, and has to hold only query operations and fragments. A mutation or a subscription anywhere, a document that does not parse, and a batch with any write in it are writes, and so is a redirect that takes the POST to a path that is not a GraphQL endpoint. A query whose resolver changes data, against the GraphQL spec, still changes it.

A GET, HEAD or OPTIONS is a write in `send_http_request` and `workbench_replay`, and as a proof's request in `verify_finding`, when its query string carries a GraphQL write, since many GraphQL servers run a document sent as `?query=` on a GET, mutations included, and some do on any method. On any path, a query string value that holds a mutation or a subscription with a selection set makes it a write, whether or not the rest of the document parses, and so does a value nested too deep or too long to parse whole, or a JSON value with such a document in one of its strings, as a batch carries one. A search such as `?query=shoes` or `?query=subscription+plans` has no selection set and stays a read. On a GraphQL endpoint, a path whose last segment is `graphql` or `gql` with any extension, or a query string with a `graphql` key as WPGraphQL takes it, every `query` or `queries` value must also parse as queries only, so one that does not parse is a write, and a persisted query (`extensions`, `documentId`, `queryId`, `doc_id` or `id`) is a write, since it names a stored document that cannot be checked. Keys are read as PHP and Rails read them, so `query[]` and `Query` count, and values are read split on `&` alone and on `;` as well. A redirect's Location goes through the same check, including the GET that a 301, 302 or 303 turns a POST into.

The body of a GET, HEAD or OPTIONS is checked too, since some GraphQL servers read one on any method. On any path, a mutation or a subscription with a selection set makes the request a write: as the body itself, in a string of a JSON body, or in a field of a form or multipart body, whatever the Content-Type says outside multipart. On a GraphQL endpoint, the body has to be the JSON of queries only that a POST may send as a read, or empty, and anything else is a write. A search body, such as `{"query": {"match_all": {}}}`, holds none and stays a read. `workbench_replay` reads the captured body with the edits applied, and a body it cannot read whole, over 32 KiB or not text, makes a GET, HEAD or OPTIONS a write. In a multipart body, what follows each blank line is read as the content of a part, up to the end of the body, and a body with more than 100 blank lines is a write.

`test_injection` tests POST endpoints without `test_writes`, as plessor always has, since POST is its main injection surface and what it creates is usually recoverable. Without `test_writes` a POST is not sent the SQL payloads that can make a DELETE or UPDATE behind it reach other rows: an `OR`, or a comment or `;` that ends the statement early. A parameter that looks like a list of ids (`ids`, `id[]`, or a value such as `5,6`) is sent no `AND` condition or delay either, because inside an SQL `IN (...)` those select another row. A parameter that goes into such a list without looking like one is still sent them. Nor is the JSON body of a POST tested for NoSQL injection, since the operator that check sends matches every record, and a delete or an update behind the request would reach them all. An endpoint recorded as a GET sends its body as a POST, so that body is held to the same. The scan's notes say when either was left out: that is said before any endpoint is tested, and `get_scan` keeps a scan's first 10 notes along with its latest 10. Only PUT, PATCH and DELETE endpoints wait for `test_writes`, along with any endpoint whose `_method` query or body field asks for one of those, or for any method other than GET, HEAD, OPTIONS or POST. `workbench_test_injection` holds a captured request to the same rule, counting the override headers as well. Leave POST endpoints out of the list if the target cannot take that.

## Audit log

Every tool call, refusals and malformed calls included, writes one line to `audit.jsonl` next to the scope file. A call still open when the server stops gets its line then, with `"decision":"interrupted"`. Each line carries the hash of the scope file the server loaded, so a line can be matched to the permission it was made under. The `start` line also keeps the file's `authorised_by`, if it has one, with whether it was in force and the `list_sha256` it was checked against, since the file can be edited later. Arguments are masked: URLs lose secret query and fragment values, header values are masked by name, and a request body is reduced to its length and hash. A `workbench_*` call also records the Workbench it went to, as `"workbench":{"pid":4242,"project_uid":"3f9a..."}`.

```json
{"ts":"2026-10-30T09:12:44.512Z","event":"call","session":"m_5c1e0a9b2f","seq":7,"pid":4242,"client":"example-client 1.0","tool":"send_http_request","args":{"method":"GET","url":"https://evil.example/?token=[redacted]"},"scope_sha256":"9f2c...","decision":"refused","reason":"out_of_scope","message":"Out of scope: evil.example:443. Nothing was sent. ...","refused":[{"host":"evil.example","port":443,"at":"tool_boundary"}],"confirmation":null,"scan_id":null,"result":null,"workbench":null,"duration_ms":1}
```

The server also writes a `start` and a `stop` line, the `stop` line on Ctrl-C, SIGTERM and SIGHUP too. If a line cannot be written, traffic tools refuse until the server is restarted; the read-only tools keep working. Lines are plain JSON, so `tail` and `jq` read them.

## Workbench

When a Crossfyre Workbench (0.1.2 or later) is open with Agent access on, `crossfyre mcp` reads its open project and sends through it. It is free and needs no account.

Agent access is off until you turn it on. Click the Agents chip in the Workbench's status bar; the chip then shows how many agents are connected and what each said it was. Turning it off closes every connection, and the tools leave the client's list.

The server finds a running Workbench through the files it writes in its data directory, `~/.local/share/io.crossfyre.workbench/control/` on Linux, and talks to it over a Unix socket there. `CROSSFYRE_WORKBENCH_DIR` points somewhere else, for example for a client in a sandbox that cannot see `~/.local/share`; a client sandboxed tighter than that cannot reach the Workbench at all. A file that another user owns or can read, or that names a socket outside the Workbench's own directories, is ignored, and `status` lists it under `workbench.ignored` with the reason. The process on the other end of the socket has to be yours, and has to show the token from that file. Each Workbench is reached separately, up to four at once. The bridge needs Linux or macOS; elsewhere `status` says it is not available.

`--workbench` decides when the tools are listed:

| Mode | The `workbench_*` tools |
| --- | --- |
| `auto` (default) | Listed while a Workbench with Agent access on answers. The client is told when that changes. |
| `always` | Always listed, for a client that never rereads the tool list. With no Workbench answering, a call is refused with `workbench_unavailable` and what to do about it. |
| `off` | Not listed, and no Workbench is looked for. |

```sh
claude mcp add crossfyre -- crossfyre mcp --workbench always
```

| Tool | What it does | Sends traffic |
| --- | --- | --- |
| `workbench_list_history` | The project's captured requests, newest first, filtered by host, method, status, origin, URL text, search words or time. Each row has an exchange handle (`wx_...`). | No |
| `workbench_get_exchange` | One captured request and its response, bodies cut to `max_body_bytes`. | No |
| `workbench_get_selection` | What is selected in the Workbench, and the Repeater draft. | No |
| `workbench_get_site_map` | The project's endpoints, one row per host, method and path. | No |
| `workbench_get_scope` | The project's scope beside the scope file's, and whether targets are admitted by each. Records nothing. | No |
| `workbench_replay` | A captured request sent again through the Workbench with named edits: path, query, headers, form fields, top-level JSON members or the whole body. The method cannot be edited. The send is recorded in the project as a new exchange marked AG. | Yes |
| `workbench_test_injection` | plessor's injection pass on a captured request, run as the captured session. Returns a scan handle for `get_scan` and `list_findings`. | Yes |

**Both scopes have to admit a send.** The scope file is checked first, here, with the same address, write and confirmation rules as `send_http_request` and `test_injection`; for a replay, the Host header is checked too. A replay asks first, even for a read, when its Host is not the URL's host as written, is empty, or is missing, and when an X-Forwarded-Host, X-Original-Host, X-Host, X-Forwarded-Server, X-HTTP-Host-Override or Forwarded header names another host, since a front end that routes by those can hand the captured session to another site. The question lists every such name, Host values first; a replay whose forwarding header gives a name that is not a plain host name, naming more than six other hosts, or with a Host too long to show, is refused. The Workbench then checks the open project's scope and records a refusal in the project. A project with no scope written admits everything, so the scope file alone decides; `workbench_get_scope` says which applies. For a replay, the server picks the addresses a name may be dialled at, and the Workbench dials only one of those that its own lookup also returns. When the two lookups share no address the replay is refused as `unresolvable`, and calling again normally works. For `workbench_test_injection`, the captured Host and forwarding headers are not handed to plessor, plessor's own follow-ups are held to the entries both lists admit, and the scan is cancelled with a note if the project's scope stops admitting the target or the project is closed or switched while it runs.

A handle names its project. After the person switches projects, a handle from the old one is refused as `project_changed` rather than reaching whatever exchange has that number in the new one. With projects open in more than one Workbench, the list tools take `project` to say which.

What comes back is shaped like any other result: everything from captured traffic (URLs, paths, headers, bodies, the Repeater draft, refused hosts) is under `target_data`, stripped and capped, and masked as described above unless `--no-redact`. The captured session's cookies and headers that `workbench_test_injection` hands to plessor go over loopback only, are never written to a result or the audit log, and are not kept with the scan. plessor sends them to the target only past a certificate that checks out, as the Workbench does unless the project trusts any certificate, so a target with a self-signed, expired or mismatched certificate is not tested this way; and it never sends them to its out-of-band API. A plessor too old to be told to check certificates is refused with `engine_unavailable`. They go only to a plessor that runs as you: any account on the machine can listen on a loopback port while plessor is stopped, so before handing them on the server asks the kernel who owns the other end of its connection. Only Linux can be asked, so on macOS `workbench_test_injection` refuses a captured request that carries cookies or headers, with `engine_unavailable`. Its findings are shown masked, since plessor reports them on the captured URL, so `--no-redact` shows them masked too.

Not reachable from an agent: starting or stopping the proxy, intercept decisions, opening, closing or deleting projects, pinning or deleting exchanges, editing the scope, identities, the client certificate, network and upstream proxy settings, the account, findings and reports, and the CA. The Workbench has no message for any of them.

Limits that come with it:

- A replay goes out with the cookies and headers that were captured, so it acts as the captured user, with exactly that user's rights.
- GET, HEAD and OPTIONS are reads to every check here. A GET with side effects, such as `/logout` or `/delete?id=3`, is sent without a confirmation. A replay that asks for another method through `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` (with `-` or `_`) or a `_method` query, form or JSON field, as captured or edited, is a write, and so is one whose replaced body sets `_method`. A query edit takes a captured `_method` away only when it names that parameter exactly, in the same case, as the Workbench applies it. A GET, HEAD or OPTIONS whose query string or body, as captured or edited, carries a GraphQL write is a write, as in `send_http_request`. The Workbench sends a `#` in the path or query as written, so for this check the target is read both up to the `#` and past it.
- The name an agent shows in the Workbench is what its client said it was. Nothing checks it.
- Any program running as you can read the same captured traffic, from the socket or from the project files themselves. Agent access being off, the file modes, the owner check and the token keep other users out.

## Cloud

Cloud mode has been live on crossfyre.io since 1 November 2026. Setting it up from the dashboard side is covered at https://crossfyre.io/docs/mcp; this section describes the client.

With an MCP key, the same `crossfyre mcp` also reaches one workspace on the platform: its scans, results, verdicts, assets and nodes, and, with a launch key, scans started on the workspace's nodes. Without a key nothing changes: the tool list, the results and the audit log are what they are above.

### Keys

A key is made in the dashboard's Settings, Agent access. It is `cfm_` and 32 hex characters, bound to one workspace, and expires after 7, 30 or 90 days. It is one of two kinds:

- read: scans, results, verdicts, assets, nodes and the scope;
- launch: also starts and stops scans on the workspace's nodes. Making one asks you to confirm that you are authorised to test every entry in the workspace's scope at that moment, and the key can launch only against those entries, as long as they stay in the scope. An entry added later needs confirming again.

A key is not your account's `cfk_` key, and neither works in place of the other. Changing your password revokes every MCP key you hold.

### Logging in

```sh
crossfyre mcp cloud login                 # asks for the key without echoing it
echo "$KEY" | crossfyre mcp cloud login   # or reads one line of stdin
crossfyre mcp cloud status                # what the platform says about the saved key
crossfyre mcp cloud logout --revoke       # revokes it, then removes the file
```

`login` asks the platform about the key first and saves it only if the platform accepts it. The key is never taken from the command line. It goes to `<data-dir>/mcp/cloud.toml` (or `--cloud-file`), next to the scope file, written with mode 0600. The origin is `--api-url`, else the one `crossfyre login` saved, else this build's. It must be `https`, except for `http://localhost`, `127.0.0.1` and `[::1]`.

`crossfyre mcp` reads the file when it starts. It starts without Cloud, and `status` says why, when the file belongs to another user, has any group or other permission bit, sits in a directory others can write, or names a plain `http` origin on another machine. `--no-cloud` serves without Cloud whatever is set up, and `--cloud-file PATH` reads another file.

When there is no file, `CROSSFYRE_MCP_CLOUD_KEY` is read instead, and that key goes only to this build's origin, `https://crossfyre.io` for a release. A client starts the server with your environment and the server entry's own `env` block together, so an origin taken from the environment could come from a project's config rather than from you. `CROSSFYRE_MCP_CLOUD_URL` set to any other origin leaves Cloud off; save a key for another origin with `crossfyre mcp cloud login --api-url`. Prefer the file in any case: a key in an `env` block of a project's `.mcp.json` ends up in the repository sooner or later. Either way, the key goes nowhere but the `Authorization` header of requests to its origin. No redirect is followed. It is never in a tool's arguments or results, `status`, the audit log or stderr, which show at most `cfm_` and the next 8 characters.

### What the agent gets

With a read key, the shared tools take Cloud ids as well as local ones, and four tools are added to the 22 local ones: 26 in all, not counting the `workbench_*` tools. A launch key adds six more: 32. If the platform refuses the key, at start or later in the session, the Cloud tools are withdrawn, and a client that already has the list is told it changed.

| Tool | With a Cloud key |
| --- | --- |
| `status` | Gains a `cloud` object: state, API host, key prefix, permission, workspace, expiry, approval policy and whether a phone is registered. |
| `get_scope` | Gains the workspace's entries, the entries a launch may target, and whether the scope file narrows them. `launches_refused` says why when no launch starts under the file at all. |
| `check_scope` | Adds the platform's answer for each target and `cloud_launch_allowed`, which also needs the scope file to admit it when the file has entries. While the file sets a request budget or `request_headers` for its entries, it is false for every target and `launches_refused` says why. `kind: zone` checks a recon domain. |
| `list_scans` | Both backends merged newest first, or one with `backend`. Each row says its backend. |
| `get_scan` | Also `cs_` (a Cloud scan, with progress) and `ap_` (a launch waiting for approval). |
| `list_findings` | Also a Cloud scan's results (`cs_`), or the workspace's verdicts with `backend: cloud`. |
| `get_finding` | Also `cf_` (a result) and `cv_` (a verdict). |
| `cancel_scan` | Also `cs_` (stops a scan the key's owner started; needs a launch key) and `ap_` (withdraws a launch still waiting for approval). |
| `whoami` | The key's prefix, permission and expiry, its workspace, plan limits, approval policy and scope counts. |
| `list_nodes`, `list_assets`, `get_asset` | The workspace's nodes (never their addresses), assets (`ca_`) and one asset in full. |
| `start_recon`, `start_port_scan`, `start_crawl`, `start_content_discovery`, `start_vuln_scan`, `start_authz_scan` | Launch key only. Targets, node ids (`cn_`) and a few options per type. Everything else is fixed by the platform. |

Local ids are `s_` and `f_` with 10 hex characters and never leave this machine. Cloud ids are a prefix and 32 hex characters: `cs_` scan, `cf_` result, `cv_` verdict, `ca_` asset, `cn_` node, `ap_` approval. A tool given an id of the wrong kind refuses it before anything is sent.

### Scope for Cloud launches

The platform admits a launch only against the workspace scope entries the key's owner confirmed that are still in the workspace's scope. That check is the one that counts.

When the scope file has entries, `crossfyre mcp` also holds every launch to them before it sends anything, and refuses with `out_of_local_scope`, naming each target, when one is not admitted. It can only narrow what the platform would allow, never widen it. Targets are judged as the platform judges them: a URL by its host and port; a port scan's host or address by an entry that covers every port on it (a `host:port` entry is not one), and its range by one entry that contains all of it; a recon domain by an entry for the domain, or for active recon by a `*.` entry over it. A host or a domain with letters outside ASCII is read in the plain or `xn--` form it is looked up by, and sent in that form. Names are not looked up here: the nodes resolve them, so an exclusion written as an address does not keep out a target given as a name that resolves to it. When the file is missing or has no entries, it does not narrow Cloud launches, and `get_scope` says so.

### Confirmation and approval

The first launch in a server process asks you to confirm that you are authorised to test everything the key may launch against, with the list shown. A no holds until the server restarts. A client that cannot show a form proceeds on the confirmation you gave when the key was made, and the audit log records `key_attestation`.

The platform's start cannot be told the scope file's exclusions. Each target is checked against the entries and exclusions here, but what a launch reaches beyond its targets is not held to them. These launches reach past the file: a port scan whose `ports` include one a `host:port` exclusion keeps out of its host (a preset, or no `ports`, counts as every port); a crawl or an authz scan of a host the file lists on one port or with a `host:port` exclusion (a crawl follows links to any port of its host, and an authz scan replays the requests recorded on any port of it); a vulnerability scan of a URL on port 80 when the file does not admit port 443 of the same host (it follows a redirect from http to https); and active recon of a domain with an excluded name under it, or with any address or range excluded (the names it finds may have that address). Such a launch starts only on a yes to a question that names every exclusion it reaches, and a later one that reaches an exclusion not named yet is asked about again. The exception is a workspace that holds every launch for a person, where the approval takes the place of the question (see below). A client that cannot ask is refused with `not_confirmed`, and so is a launch that reaches more exclusions than a question can name (4000 characters). A no to a question asked only for this is kept for such launches until the server restarts, and the rest still start. The result says what was reached in `scope_note`. The audit line of every such launch sent to the platform says it in `past_scope_file` of its `result`, with as many of the exclusions as fit in 4 KB and a count of the rest, whatever the call came to: one that was cancelled, or was open when the server stopped, can leave a launch a person approves later.

When the scope file has entries and its `authorised_by` is in force for them, that answer stands for this question too, for a launch that does not reach past the file: nobody is asked, and the audit log records `authorised_by`. The platform holds the launch to the entries you confirmed for the key as well. An `authorised_by` written for another list means the file changed after you answered, so it stands for no launch: the question is asked, and a client that cannot ask is refused, as for local traffic, with `authorised_by_stale` in the audit log, rather than proceeding on the key's confirmation. A file with no entries holds no launch to anything, so its answer stands for nothing here. A no or a dismissal back in under a second says the client most likely gave it, and how to answer in the scope file instead, or, when the launch reaches past the file, that it needs a client that shows the question.

A workspace can hold launches for a person. Then the launch call waits, up to 100 seconds or the approval's 10 minute expiry, whichever is sooner:

- If you have a phone registered in the Crossfyre app, only the phone can approve. The call waits and reports which phone it is waiting on.
- If you have none and the workspace allows it, you are asked in the agent's client: sent to the approval page when the client can open a URL, or shown what would start in a form (type, node count, every option, with the recon mode always named, and every target, a URL over 120 characters as its origin, the start of its path and its length), whose answer is sent as your decision. A launch too long to show whole in the form is left to the approval page. The platform records that the decision came from the agent's client, since a client can be set to answer on its own.
- Otherwise the call returns an `ap_` handle and the approval page. `get_scan` on the handle says whether it is still waiting, was denied or expired, failed to start, or became a `cs_` scan.

The platform launches the request it stored, so nothing the agent sends after asking can change what is approved. When the workspace holds every launch, the approval replaces the confirmation question. The phone and the approval page show the launch as the platform stored it, without what it reaches past the scope file, so an approval there can be given without seeing that. The agent's client is told it: in the form that asks for the approval, in the message that opens the approval page, in the progress of a call that waits on a phone, and in the result. A form or a message that cannot name all of it is not shown: the handle comes back at once, with all of it in `scope_note`. The server learns that when it starts, so such a launch also asks the platform to hold it for a person: if the workspace has stopped asking since, the launch is still held rather than started with nobody asked.

### Long scans

A `start_*` call returns at once with a `cs_` handle, or after `wait_seconds` (up to 50), reporting progress while it waits. `get_scan` says how long to wait before asking again, 10, 20, 40 and then 60 seconds. `list_findings` with a `cs_` scan and the last `next_cursor` returns only what the scan recorded since. Cancelling the call stops the waiting, not the scan; `cancel_scan` stops the scan. Once the platform has made a launch, a request in the same call that then fails does not hide it: the call returns the `cs_` or `ap_` handle as last seen, with `cloud_error` saying what failed. When `scans/start` itself gets no answer, the refusal says the launch may have been made and `list_scans` shows it.

### What comes back

The platform is ours, but most of what it holds was written by someone else. Ids, severities, statuses, kinds, timestamps, hosts and URLs reach the top of a result only when they pass a check a sentence cannot: a known word, a parsed time, a name that parses as a host. Anything a scanned system or an engine wrote goes under `target_data`, marked untrusted, stripped and capped like local findings, and masked unless `--no-redact`. Names written by people in the workspace (scan names, node names, scope notes) go under `workspace_text`.

### Audit

With a key set up, each line, the one written for a call still open when the server stops included, also carries `backend` (`local`, `cloud` or `both`), `key_prefix`, `workspace_id`, `cloud_call_id` (the platform's record of the request, for matching the two logs) and `approval_id`. `confirmation` can also be `key_attestation`, `authorised_by`, `approval:phone`, `approval:dashboard` or `approval:agent_client`.

## Known limits

- `scan_ports`, `discover_content`, `test_injection`, `scan_templates` and `verify_finding` run the engines with redirects off (a port scan follows none) and each name pinned to the address the server checked. An endpoint that answers with a redirect is tested on the redirect response itself. `fingerprint` is sent the scope file's entries and follows a landing page's redirects itself, up to five hops, checking each hop's host, port and address as `send_http_request` does; the paths it asks after that are asked with redirects off. `scan_templates` never uses plessor's challenge solver, since its browser looks names up itself and follows the page wherever it leads.
- If the plessor daemon has an OAST endpoint configured (`PLESSOR_OAST_DOMAIN` and `PLESSOR_OAST_API_URL` in its environment), `test_injection` and `scan_templates` register with and poll that endpoint, and blind payloads ask the target to call it. Neither host has to be in the scope file. `verify_finding` gives plessor no OAST endpoint, so a finding confirmed by a callback is not checked again.
- `oast_new` and `oast_hits` use the OAST server named by `PLESSOR_OAST_DOMAIN` and `PLESSOR_OAST_API_URL` in this server's own environment, the managed pool or your own `crossfyre oast serve`, and refuse without them. The server seals every callback to a key this server holds, so only it can read them. The key, each label's registration and every hit read so far are kept in `oast.json` in the server's directory, readable only by you, so an address outlives a restart: a blind payload often fires days after it was sent. The OAST server forgets a registration an hour after it was made, so each one is made again every half hour until the time asked for has passed, and then removed. The OAST server is not a target and does not have to be in the scope file.
- A body `send_http_request` saves with `save_to` goes into `saved/` in the server's directory, readable only by you, under a name the server makes from your label and eight random hex digits, never from anything the target sent. The file is the body as the target sent it and is not masked; redaction applies to what `extract_saved` returns from it. `extract_saved` reads a save only while the origin it came from is in the scope file. `export_findings` with `save_to` writes its file there too, named the same way. The newest 200 saves and 512 MiB are kept, and older ones are removed as new ones are written.
- `find_subdomains` asks voyage's passive sources, which are third-party services, about the domain, and looks names up through the resolvers voyage is set up with. Neither has to be in the scope file. A name's records show only the addresses the scope file would let a send reach: one `exclude` takes in on every port is left out, a private, loopback or link-local one needs `allow_private`, and a cloud metadata one needs the address listed. The others are counted as `withheld`, and the name still counts as resolving. `partial` on a name that resolves says that one of the queries for its records was not answered, so it may have more of them. The names under the domain voyage probes over HTTP and HTTPS are held to the file's entries by voyage itself, since none of them is known before the call, and are not probed at an address `exclude` takes in, on every port or on one voyage probes.
- `check_takeover` looks names up through the resolvers voyage is set up with, and confirms a CNAME to a service with a GET over HTTPS and HTTP that voyage holds to the file's entries, as `find_subdomains` does. For a name with no CNAME that the resolvers answer SERVFAIL for, voyage asks the parent zone's name servers (at most two) for its delegation and the name servers it is delegated to (at most eight) about it, directly, over TCP on port 53, as a resolver would. None of them has to be in the scope file. Each is asked at most twice, with two seconds for an answer, and a delegated zone's name servers are asked once a check however many of its names are checked: the first alone, and the rest at once when it refuses or gives no answer. With a domain, voyage asks its passive sources first, leaves out the names the file excludes before anything is looked up, and checks at most 250 of the rest.
- ambulo, doorward and voyage's enumeration do not answer a cancel: `cancel_scan` closes their connection and says `requested`. Each stops once it finds nobody reads what it sends, which can be a few requests later, and what it sent is still counted.
- A request to a name never goes through a proxy, since the proxy would look the name up again. `HTTP(S)_PROXY` is not used for it, and while `CROSSFYRE_EGRESS_PROXY` is set the request is refused rather than sent directly. The same holds for the engines `fingerprint`, `test_injection`, `scan_templates` and `verify_finding` run, when their daemons have either set. A destination the scope file lists as an address can still be reached through a proxy, from wherever that proxy runs. `status` reports `egress_proxy: true` when one is set.
- A `CROSSFYRE_EGRESS_PROXY` value that is not a usable proxy URL stops every request instead of being ignored. It names its type (`http`, `https`, `socks4`, `socks4a`, `socks5` or `socks5h`), and a name always goes to the proxy unresolved, whichever SOCKS type it names.
- The scan caps are counted across every `crossfyre mcp` process started with the same scope file, from the scans the engines keep, but each process checks them under its own lock, so two processes can both start a scan in the last free slot. While an engine is running and its list of scans cannot be read, no scan starts, since the ones on it could not be counted. An engine that is not running is counted as having none.
- A client can be set to answer confirmations on its own. The scope file is the real gate.
- Redaction matches names and known formats, not meaning. A secret with an ordinary name in an ordinary format is not masked.
- Cloud: the platform checks each launch's targets. Requests an engine makes on its own (recon's active pass, takeover probes, redirects, follow-ups to other entries in the workspace scope) are fenced only where that engine fences them. A Cloud crawl is pinned to its target's host.
- Cloud: an approval reaches a phone only while the app is open or polling. The approval page works whenever you are signed in.
