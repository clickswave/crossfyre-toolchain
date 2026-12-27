# plessor

The vulnerability engine. plessor runs template-based checks against a target,
confirms anything that looks like a hit before reporting it, and can confirm blind
bugs out of band. It reads nuclei-style templates (a supported subset) plus its own
built-ins, so a lot of existing template packs work as-is.

Part of the [Crossfyre toolchain](../).

## How it runs

The checks run in plessor's daemon, on 127.0.0.1:4445, and the commands here are its
clients. The first command starts the daemon when none is running, and a daemon
started that way exits after 30 minutes with no client and no scan. `plessor daemon`
runs one by hand, and `--no-autostart` turns the starting off. It keeps each scan in
PostgreSQL with what it found, and for a template scan where each template got to, so
a scan stopped part way carries on from there when the same scan is asked for again
within 24 hours, says when it was started, and reports what it had found before. With
`--fresh-start`, or later than that, every template runs again. The first daemon makes
the database, so install PostgreSQL's programs before the first scan (`sudo apt
install postgresql` on Debian, Ubuntu or Kali), or point it at a database you run with
`crossfyre db external`. `plessor scans` lists the scans it keeps, the latest first,
and Enter on a stopped template scan takes it up again, however old it is. `plessor db
purge --scan ID` deletes one scan, and `plessor db reset` everything it keeps. The
root [README](../#how-the-engines-run) has the details.

```sh
# scan a target
plessor scan https://example.com

# same run, as JSON in the terminal
plessor scan https://example.com --no-tui
```

In a terminal, `scan` and `inject` bring up the shared toolchain dashboard, with
findings ordered by severity so a critical sits at the top the moment it is
confirmed. `--no-tui` prints the events as JSON instead, which is what piped or
redirected output always gets, so the node and any scripts still get JSON.

Every finding streams back as a JSON event. plessor only emits a finding after it
re-issues the request and gets the same result twice, so what you get out is the set
of checks it could actually reproduce, not a pile of maybes.

## Templates

`plessor scan` runs the built-in checks and the starter pack in
[`templates/`](templates/), which is compiled into the binary, so an installed copy
needs no folder beside it. Add your own with `--templates`:

```sh
plessor scan https://example.com --templates ./my-templates
```

plessor reads the nuclei format (a supported subset: matchers, status/word/regex/dsl
conditions, and payload fuzzing), so a lot of existing packs work as-is. A template in
your folder replaces a pack template with the same `id`. The pack's
[README](templates/README.md) covers the layout and how to write your own.

## Injection

`plessor inject` tests the parameters of URLs you give it: SQL, command and template
injection, XSS, file inclusion and the rest of the injection engine. Every query
parameter is tried, and `-d` sends a form as a POST and tests its fields too. A
cookie or headers carry a login:

```sh
plessor inject 'https://example.com/item?id=1' --cookie 'session=...'
plessor inject https://example.com/search -d 'q=shoes&page=1' -H 'Authorization: Bearer ...'
```

With no URLs it reads them from stdin, one per line, so another engine's output can
be piped in. It only sends GET and POST: a DELETE, PUT or PATCH could change or
remove what it tests, and those go through `plessor exec`, with `"test_writes": true`. A
POST is tested without the SQL payloads that can make a DELETE or UPDATE behind it reach
other rows (an `OR`, or a comment or `;` that ends the statement early), and the pass says
so. `--test-writes` sends them too, for a target you are willing to change.
Inside an SQL `IN (...)` an `AND` selects another row too, so a parameter that looks like
a list of ids (`ids`, `id[]`, or a value such as `5,6`) is sent no `AND` condition or
delay without that flag. One that goes into such a list without looking like it still is.
The JSON body of a POST, which `plessor exec` and other callers can give, is not tested for
NoSQL injection without `"test_writes": true` either: the operator it would send matches
every record.

## Out-of-band confirmation

Blind bugs (SSRF, blind RCE, some XXE and OOB SQLi) do not show up in the response, so
plessor confirms them with a callback. Set an OAST endpoint and any template using
`{{interactsh-url}}` / `{{oast-url}}` gets a real callback host injected; if the target
calls back, the finding is confirmed.

```sh
export PLESSOR_OAST_DOMAIN=oob.yourdomain.com
export PLESSOR_OAST_API_URL=https://api.oob.yourdomain.com
```

You can run your own OAST server with [`oast`](../oast/) / `crossfyre oast setup`, or,
on the platform, pick a managed one per scan. Interactions are encrypted to a
per-scan key, so the OAST server only ever stores ciphertext.

## exec

`plessor exec '<json>'` sends a raw op to the daemon and prints the stream. This is the
low-level interface the node uses:

```sh
plessor exec '{"operation":"scan","target":"https://example.com","response":"stream"}'
```

## Notes

This one actively sends attack payloads, not just probes. Only run it against targets
you own or have explicit permission to test.
