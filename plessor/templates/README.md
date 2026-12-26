# Plessor templates

The templates `plessor scan` runs on top of its built-in checks. Each toolchain release
compiles in a copy of this folder. The format is a practical subset of the nuclei
schema, so many existing nuclei templates work here unchanged.

The folder is read recursively, so the subdirectories below are just categories.

## Categories

| Folder | What it holds |
|---|---|
| `exposures/` | Sensitive files left web-readable (.git/HEAD, .npmrc, .htpasswd, Dockerfile, docker-compose, Spring actuator env and heapdump, backups). |
| `misconfigurations/` | Insecure defaults and exposed services (CORS reflection, open redirect, unauthenticated Elasticsearch, Docker registry, Kubernetes, Prometheus). |
| `panels/` | Reachable admin and login consoles (Tomcat Manager, Adminer, Swagger UI, Keycloak, Portainer). |
| `default-logins/` | Well-known default credentials being accepted (Tomcat Manager, Grafana admin/admin). |
| `vulnerabilities/` | Active probes for injection and logic flaws (SQLi, XXE, SSRF, command injection, reflected XSS, SSTI, CRLF, cloud-metadata SSRF, mass assignment, JWT alg:none). |
| `cves/` | Specific known CVEs, detected without running a destructive payload. |

Naming the technology a host runs is toolmark's job, from its own signatures in
[`toolmark/`](../toolmark/), so there is no category for it here.

## Adding a template

Drop a `.yaml` file into the category folder it fits and give it a unique `id`. It ships
in the next toolchain release; to run one before that, keep it in a folder of your own
and pass `plessor scan <target> --templates <folder>`. A file that fails to parse, has a request
with no `path` or no matcher that can match, or uses something plessor does not run is left
out without breaking the rest, and the scan says which and why. See
[Supported subset](#supported-subset).

A template about one product names it in `info.metadata` the way toolmark's signature
for it in [`toolmark/`](../toolmark/) names it, as `vendor` and `product`, not by an alias
in [`mappings/aliases.yaml`](../mappings/aliases.yaml). Given what toolmark saw on a host,
plessor runs such a template only where toolmark saw its product, and says which it held
back; `--all-templates` runs them all. When the product cannot be seen from outside, as a
library inside an application cannot, the template says `unseen: true` instead, and
always runs. A template that finds the product itself, as a panel check does, names none,
and always runs.

Every push is checked the way plessor reads templates: each file parses, has a request,
keeps every path on the target, uses only the matchers below and patterns that compile,
has an id no other file has, and names a product toolmark names. A CVE template can also name a container where its product
is vulnerable and one where it is patched, and is then run against both; see
[`labs/`](../labs/). To run the check before sending a change:

```sh
toolmark check toolmark --mappings mappings --names /tmp/names.txt
plessor check plessor --known /tmp/names.txt
```

## Writing good templates

A few rules keep templates useful instead of noisy:

- Confirm before you fire. plessor re-issues every response-based match once and needs
  the same result twice before it reports, so avoid matchers that depend on one-off
  state.
- Combine signals. Use `matchers-condition: and` with a content match plus a `status`
  (and a header where you can). A single loose `word` is the usual cause of false
  positives. Matching only "PHP Version", for example, flags a blog post about PHP.
- Match what the target actually sends: real header names and values, real body
  strings, real error text, not guesses that look plausible.
- Set severity by impact, not by how interesting it sounds. A fingerprint is `info`.
  A readable private key or heap dump is `critical`.
- Prove active findings with a unique marker. XSS, SSTI, and CRLF probes echo a
  distinctive token (`cxss7h9k`, `cxk1337`, `cxcrlf9k2`) so a hit cannot be chance.

## Supported subset

Templates may use:

- `http[].method`, `http[].path`, `headers`, `body`, `payloads` with `attack`, and
  `matchers-condition`, which is `or` when a request does not give one. The method goes out
  as written. Payloads make at most 256 requests of a path, and a template with more is
  named as not settled when those find nothing. A path begins `{{BaseURL}}` or
  `{{RootURL}}` and then has a `/` or ends there, so that it cannot leave the target.
  `{{Hostname}}` may be used after that.
- matcher `type`: `status`, `word`, `regex`, `dsl`, `size`.
- matcher `part`: `body`, `header` or `all_headers`, `all` or `raw` or `response`.
- out-of-band via `{{interactsh-url}}`, when an OAST endpoint is set (see the
  [plessor README](../README.md)).
- `unsafe: true` on an http entry sends the request path exactly as written, so `.`
  and `%2e` sequences are not collapsed before the request goes out. Path-traversal
  checks need this, because the bypass depends on the target resolving the path, not
  the client.

A template that would be sent or judged other than as written is not loaded: one with a
matcher type or part not in the lists above, a matcher or a payload list that is empty, a
method that is not one or is `CONNECT` without `unsafe: true`, a `dsl` expression with a
name or function plessor does not have, one of more than 2000 names, values and operators
or nested more than 100 deep, `raw`, `fuzzing`, `flow`, `variables` or
`pre-condition`, `encoding` or `case-insensitive` on a matcher, a value of nuclei's own such
as `{{randstr}}`, one of those or `{{Hostname}}` in the value of a payload, or several
documents in a file. An extractor is not run: a template that
depends on what one finds, as an `internal` one or a request with no matcher, is not loaded, and any other extractor is ignored. `info.classification` and the
rest of `info.metadata` are kept for readability and ignored when running.

`info.tags` gives a finding its class, and says who a template asks as. One about what
anyone can reach (`exposure`, `disclosure`, `misconfig`, `panel`, `default-login`,
`auth-bypass` or `unauth`) is sent without the credential of a scan that has one, so that it
does not report what only that credential reaches. Its class does not matter, so
`panel,rce` and `cve,exposure` are sent that way too, and a CVE that needs no login says
`unauth`. A tag that names a bug to look for, as `cors`, `redirect` or `sqli` does, or
`authenticated`, goes before `exposure`, `disclosure`, `misconfig` and `panel`, and such a
template keeps the credential.
