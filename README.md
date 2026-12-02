# BANSHEE — HTTP fuzzer

HTTP fuzzing for **authorized** security testing. Put a keyword (`FUZZ` by
default) anywhere in a URL, a header, or request data, and BANSHEE tries every
value from a wordlist in its place, the same value in every spot the keyword
appears at once. Run it as a full-screen console, or as a scriptable
command-line tool.

BANSHEE pairs naturally with [WRAITH](https://github.com/cyberraavan/WRAITH):
WRAITH finds the accessible paths, BANSHEE can then read WRAITH's report and
discover hidden parameters on each one (`--from-wraith`, see below).

**Only test systems you own or have written permission to test.**

## What it fuzzes

One generic mechanism covers all four of these - they are just different
places to put the keyword:

| Goal | Example |
|---|---|
| A path or generic value | `https://target/FUZZ` |
| A GET/POST parameter | `https://target/page?FUZZ=1` |
| A header (name or value) | `-H "FUZZ: 127.0.0.1"` or `-H "X-Api-Key: FUZZ"` |
| A virtual host / subdomain | `-H "Host: FUZZ.target.com"` |

BANSHEE is a **discovery** fuzzer: its wordlists are parameter, header and
subdomain *names* to find, not SQLi/XSS/SSTI payloads. It does not ship
exploit strings, and finding a hit is not proof of a vulnerability - it is a
lead to look at by hand.

## Install

Needs Python 3.10 or newer.

```sh
git clone https://github.com/cyberraavan/BANSHEE.git
cd BANSHEE
pip install -r requirements.txt
```

On Kali, use a virtual environment:

```sh
git clone https://github.com/cyberraavan/BANSHEE.git && cd BANSHEE
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python banshee.py "https://example.com/FUZZ" --authorized
```

## Wordlists

The lists come with the repository. `wordlists/<part>.txt` holds each part,
`banshee-wordlist.txt` combines them with a heading per part, and
`wordlists/manifest.json` records each source URL, SHA-256 and entry count.
To update them from their sources:

```sh
python fetch_wordlists.py
```

| Part | What it finds | Runs by default |
|---|---|---|
| `params` | GET/POST parameter names | yes |
| `headers` | custom/debug header names | no |
| `vhosts` | subdomain / virtual-host names | no |
| `secrets` | environment-variable and debug keywords | no |

See [CREDITS.md](CREDITS.md) for sources.

## Console

Run BANSHEE with no URL to open a full-screen console, built with
[Textual](https://textual.textualize.io/):

```sh
python banshee.py
```

Fill in the sidebar - **target** (must contain the keyword, `FUZZ` by
default), **method**, **keyword**, an optional single **header**, **parts**
and **rate** - then press **EXECUTE**. A Rules of Engagement prompt shows the
target, the selected parts and an estimated request count and time; nothing
is sent until you confirm it. Results land in the **HITS** tab as they come
in, with the full run in **LOG**.

| Key | Action |
|---|---|
| `Enter` | run the fuzz on the target in the sidebar |
| `Ctrl+S` | save a JSON report to `reports/` |
| `Ctrl+L` | clear the log |
| `Ctrl+Q` | quit |
| `Esc` | abort on the Rules of Engagement prompt |

The console covers one target, one optional header, parts and rate. For
multiple headers, POST data, `--from-wraith`, manual filters, or scriptable
JSON output, use the command line below.

## Command line

```sh
banshee.py "https://target/page?FUZZ=1"                    # GET parameters
banshee.py "https://target/" -H "FUZZ: 127.0.0.1" -p headers        # header names
banshee.py "https://target/" -H "Host: FUZZ.target.com" -p vhosts   # virtual hosts
banshee.py "https://target/FUZZ"                            # generic/path fuzzing
banshee.py "https://target/api" -X POST -d '{"FUZZ":"1"}' -p params # POST body
banshee.py --from-wraith reports/target_20261130.json       # fuzz WRAITH's finds
```

| Option | Default | Meaning |
|---|---|---|
| `-p` | `params` | part names, or `all` |
| `-w` | none | your own list, repeatable (replaces the default parts) |
| `--keyword` | `FUZZ` | the placeholder to replace |
| `-X` | `GET` | HTTP method (`POST` if `-d` is given and `-X` is not) |
| `-H` | none | `'Name: value'`, repeatable, may contain the keyword |
| `-d` | none | request body, may contain the keyword |
| `-c` | 20 | parallel workers |
| `-r` | 20 | maximum requests per second |
| `--mc` | `all` | match only these status codes |
| `--fc` / `--fs` / `--fw` | none | filter out these status codes / sizes / word counts |
| `--no-calibrate` | off | show every match instead of hiding baseline-like responses |
| `-t` | 10 | timeout in seconds |
| `-o` | none | JSON output file |
| `-k` | off | skip TLS certificate verification |
| `--authorized` | off | skip the confirmation prompt |
| `--from-wraith` | none | a WRAITH JSON report; fuzz each URL it found |
| `--template` | `{url}?FUZZ=1` | with `--from-wraith`, how each found URL is turned into a target |
| `--wraith-status` | `200-299,301,302,307,308,401,403,405` | which of WRAITH's results to use |
| `--proxy` | none | route all requests through this proxy |

If no parts are present, the small `wordlists/starter.txt` list is used.

### Using a proxy (including Tor)

`--proxy` takes any URL `httpx` understands: `http://127.0.0.1:8080` (Burp,
for example) or `socks5://127.0.0.1:9050` (a running Tor instance). BANSHEE
only ever sends its requests through that one proxy; it does not rotate or
manage the proxy itself.

To keep a Tor circuit rotating (a fresh exit IP every so often) while BANSHEE
runs, run [SHROUD](https://github.com/cyberraavan/SHROUD) alongside Tor and
point `--proxy` at Tor directly (`socks5://127.0.0.1:9050`) - SHROUD and
BANSHEE don't talk to each other, SHROUD just keeps signalling Tor to rotate.
Note that Tor's exit IPs are a well-known, widely published list; many WAFs
block them outright, so this is not a reliable way to get past a WAF that
already blocks Tor itself.

### Using a WRAITH report

```sh
wraith.py https://target/ -o results.json
banshee.py --from-wraith results.json -p params
```

For each URL WRAITH found (filtered by `--wraith-status`), BANSHEE builds a
target from `--template` (`{url}` is replaced by that URL, then the keyword
is fuzzed as usual) and runs the chosen parts against it, under one shared
rate limit across every discovered endpoint. The default template appends a
`?FUZZ=1` query parameter, which turns the `params` part into automatic
parameter discovery across every page WRAITH found. Point `--template` at a
header instead (e.g. with `-H "X-Forwarded-For: FUZZ"` and `--template
"{url}"`) to repeat header or vhost fuzzing across all of them too.

## Behaviour

- **Scope.** Every request's host must match the target's (or, with
  `--from-wraith`, one of the discovered URLs' hosts); nothing else is
  contacted.
- **Calibration.** Before fuzzing, BANSHEE sends two random nonsense values
  and records their response shape (status, size, word count, a hash with
  the sent value itself stripped out first). Responses that look like that
  baseline are hidden unless `--no-calibrate` is given - most parameter and
  header names will not exist, and this keeps their identical "nothing here"
  responses out of the way.
- **Parallel workers.** Each selected part is its own queue, same as WRAITH:
  every worker has a home part, a worker whose part is finished helps with
  the part that has the most left, and a value in several selected parts is
  tried once. `-r` is the real, shared speed limit; `-c` only helps once
  enough workers exist to reach it.
- **Rate limits.** On HTTP 429 it pauses and retries, and tells you how many
  values stayed rate limited and were not checked.
- It stops after repeated failures in a row (25, or twice the worker count
  if higher).

## Files

| File | What it is |
|---|---|
| `banshee.py` | the fuzzing engine and the command-line entry point |
| `ui.py` | the Textual console (`python banshee.py` with no URL) |
| `banshee.tcss` | the console's colour theme |
| `fetch_wordlists.py` | downloads and rebuilds `wordlists/` |
| `wordlists/` | the parts, plus `manifest.json` and the small `starter.txt` |
| `banshee-wordlist.txt` | all parts combined, one heading per part |
| `CREDITS.md` | wordlist sources and their authors |

## Disclaimer

BANSHEE is for authorized security testing and education. It does not send
exploit payloads, but a fuzz run is still real traffic to a real server, and
a badly built application can act on any request it is sent, GET or POST.
You are responsible for having permission before fuzzing any target. The
author accepts no liability for misuse.

**Made by CyberRaavan**
