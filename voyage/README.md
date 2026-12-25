# voyage

Subdomain enumeration. It pulls names from passive sources and, if you give it a
wordlist, brute-forces more on top of that, then probes what it finds to see what is
actually live. Like the other engines it has a live TUI and keeps state in a local
database, so a big run survives a stop and restart.

Part of the [Crossfyre toolchain](../). Standalone, no account.

## Usage

```sh
# passive sources only
voyage scan example.com

# add active brute-forcing with a wordlist
voyage scan example.com --wordlist-path ./subdomains.txt

# passive off, active only
voyage scan example.com -w ./subdomains.txt --disable-passive-enum
```

Resumes by default; pass `--fresh-start` to run clean.

`exec` checks a single subdomain and prints the result, for scripting. It takes
one JSON argument:

```sh
voyage exec '{"domain":"api.example.com","volatility":0}'
```

The dashboard is on by default when stdout is a terminal, and off when it is
not, so piping or redirecting a scan gives you the daemon's newline-delimited
JSON rather than escape sequences. `--no-tui` forces the JSON path even in a
terminal.

## How it runs

The enumeration runs in voyage's daemon, on 127.0.0.1:4442, and the commands here are
its clients. The first command starts the daemon when none is running, and a daemon
started that way exits after 30 minutes with no client and no scan. `voyage daemon`
runs one by hand, and `--no-autostart` turns the starting off. It keeps each scan's
state in PostgreSQL, and the first daemon makes the database, so install PostgreSQL's
programs before the first scan (`sudo apt install postgresql` on Debian, Ubuntu or
Kali), or point it at a database you run with `crossfyre db external`. `voyage scans`
lists the enumerations it keeps, the latest first, and Enter on a stopped one takes it
up again. The root [README](../#how-the-engines-run) has the details.

## Handy flags

- `-w, --wordlist-path` list for active brute-forcing
- `--disable-passive-enum` turn the passive sources off; without `-w` there is no active half
- `--exclude-passive-source` skip a specific source
- `--exclude-active-technique` skip a specific active technique
- `-t, --tasks` concurrency, `-i, --interval` delay between requests (ms)
- `--http-probing-port` / `--https-probing-port` where to probe for a live host
- `--active-random-user-agent`
- `--resolve-names` look up each name found and show its answer and its A, AAAA and
  CNAME records; a name whose CNAMEs end in a name that does not exist is graded low.
  The names the passive sources found are looked up for at most 10 minutes, and any left
  then are shown without records

`voyage scan --help` has the rest.

## Notes

Where a zone has a wildcard record, every word of a list resolves. voyage asks for a few
made-up names beside a word that resolves, and leaves the word out when it gets the same
answer as they do; the log says which wildcard it was and how many names it left out. A
real name whose records say exactly what the wildcard's do is left out with them, unless a
passive source lists it. When the lookups of made-up names fail, or a wildcard gives more
than 50 different answers, a word is listed without the check, and the log counts those.

Passive sources vary in quality and rate limits, so results differ run to run. Keep
your scope to domains you own or are authorized to test.
