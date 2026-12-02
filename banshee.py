#!/usr/bin/env python3
"""BANSHEE: HTTP fuzzing for authorized security testing.

Put a keyword (FUZZ by default) in the URL, a header value, POST data, or a
--from-wraith request template, and BANSHEE substitutes each wordlist value
into every spot the keyword appears, the same value everywhere at once.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import re
import secrets
import sys
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import httpx

USER_AGENT = "BANSHEE/0.1 (authorized security testing)"
BODY_LIMIT = 1024 * 1024
PARTS_DIR = Path(__file__).with_name("wordlists")
DEFAULT_WORDLIST = PARTS_DIR / "starter.txt"
DEFAULT_PARTS = ("params",)
DEFAULT_KEYWORD = "FUZZ"
DEFAULT_TEMPLATE = "{url}?FUZZ=1"
PROGRESS_SECONDS = 5
MAX_CONSECUTIVE_ERRORS = 25
RETRIES_429 = 3


class Abort(Exception):
    """The fuzz run cannot usefully continue."""


@dataclass(frozen=True)
class Target:
    """One fully-rendered request: the keyword has already been substituted."""

    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: str | None


@dataclass(frozen=True)
class Response:
    status: int
    size: int
    words: int
    lines: int
    digest: str


@dataclass(frozen=True)
class Hit:
    value: str
    part: str
    status: int
    size: int
    words: int
    url: str


Lanes = dict[str, list[str]]


def parse_status(spec: str) -> set[int] | None:
    """'200-204,301' -> {200, 201, 202, 203, 204, 301}. 'all' -> None (no filter)."""
    if spec.strip().lower() == "all":
        return None
    codes: set[int] = set()
    for part in spec.split(","):
        low, _, high = part.strip().partition("-")
        codes.update(range(int(low), int(high or low) + 1))
    return codes


def parse_int_set(spec: str) -> set[int]:
    """'0,1234,5000' -> {0, 1234, 5000}. Empty string -> an empty set (no filter)."""
    return {int(part) for part in spec.split(",") if part.strip()} if spec.strip() else set()


def load_words(path: Path) -> list[str]:
    words: dict[str, None] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        word = line.strip()
        if word and not word.startswith("#"):
            words[word] = None
    return list(words)


def build_lanes(sources: list[tuple[str, Path]]) -> Lanes:
    """One lane of values per wordlist part. A value is only tried once overall."""
    seen: set[str] = set()
    lanes: Lanes = {}
    for name, file in sources:
        fresh = [w for w in load_words(file) if w not in seen]
        seen.update(fresh)
        if fresh:
            lanes[name] = fresh
    return lanes


def select_sources(parts_arg: str | None, wordlists: list[Path] | None) -> list[tuple[str, Path]]:
    """Turn -p/-w into (part name, file) pairs."""
    sources = []
    if parts_arg or not wordlists:
        available = {f.stem: f for f in sorted(PARTS_DIR.glob("*.txt")) if f.stem != "starter"}
        if parts_arg == "all":
            names = [n for n in DEFAULT_PARTS if n in available]
            names += [n for n in available if n not in DEFAULT_PARTS]
        elif parts_arg:
            names = [n.strip() for n in parts_arg.split(",") if n.strip()]
        else:
            names = [n for n in DEFAULT_PARTS if n in available]
        missing = [n for n in names if n not in available]
        if missing or (parts_arg and not names):
            have = ", ".join(available) or "none, run: python fetch_wordlists.py"
            raise ValueError(f"unknown part(s): {', '.join(missing) or parts_arg}. Available: {have}")
        sources = [(n, available[n]) for n in names]
    sources += [(f.stem, f) for f in wordlists or []]
    if not sources:
        print("[!] no wordlist parts yet, using the starter list. Run: python fetch_wordlists.py", file=sys.stderr)
        sources = [("starter", DEFAULT_WORDLIST)]
    named: dict[str, Path] = {}
    for name, file in sources:
        unique, n = name, 2
        while unique in named:
            unique, n = f"{name}-{n}", n + 1
        named[unique] = file
    return list(named.items())


def printable(text: str) -> str:
    """Server-controlled text must not be able to send terminal escape codes."""
    return "".join(c if c.isprintable() else "?" for c in text)


def render(text: str | None, keyword: str, value: str) -> str | None:
    return text.replace(keyword, value) if text is not None else None


def strip_value(text: str, value: str) -> str:
    """Remove a reflected fuzz value before hashing, so an echoed-input page
    still matches its own baseline instead of looking unique every time."""
    return re.sub(re.escape(value), "\0", text, flags=re.I) if value else text


def shape(body: bytes, value: str) -> tuple[int, int, str]:
    text = strip_value(body.decode("utf-8", errors="replace"), value)
    digest = hashlib.sha256(text.encode()).hexdigest()
    return len(text.split()), text.count("\n") + 1, digest


class ScopeViolation(httpx.HTTPError):
    """A request attempted to leave the explicitly authorized host."""


def _host_matches(url: str, allowed: set[str]) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in allowed


class Scanner:
    def __init__(self, client: httpx.AsyncClient, rate: float, allowed_hosts: set[str]) -> None:
        self.client = client
        self.interval = 1 / rate
        self.allowed_hosts = allowed_hosts
        self.next_slot = 0.0
        self.errors = 0
        self.consecutive_errors = 0
        self.rate_limited = 0
        self.max_errors = MAX_CONSECUTIVE_ERRORS

    async def _throttle(self) -> None:
        now = asyncio.get_running_loop().time()
        slot = max(now, self.next_slot)
        self.next_slot = slot + self.interval
        await asyncio.sleep(slot - now)

    async def fetch(self, target: Target, value: str) -> Response | None:
        if not _host_matches(target.url, self.allowed_hosts):
            raise ScopeViolation(f"blocked out-of-scope request to {target.url}")
        for attempt in range(RETRIES_429 + 1):
            await self._throttle()
            try:
                response = await self.client.request(
                    target.method,
                    target.url,
                    headers=dict(target.headers),
                    content=target.body,
                )
                if response.status_code == 429 and attempt < RETRIES_429:
                    retry_after = response.headers.get("retry-after", "")
                    delay = min(int(retry_after), 60) if retry_after.isdecimal() else 2 ** (attempt + 1)
                    loop_time = asyncio.get_running_loop().time()
                    self.next_slot = max(self.next_slot, loop_time + delay)
                    continue
                body = response.content[:BODY_LIMIT]
            except httpx.HTTPError:
                self.errors += 1
                self.consecutive_errors += 1
                if self.consecutive_errors >= self.max_errors:
                    raise Abort(f"{self.max_errors} requests failed in a row, is the target up?") from None
                return None
            self.consecutive_errors = 0
            if response.status_code == 429:
                self.rate_limited += 1
                return None
            words, lines, digest = shape(body, value)
            return Response(status=response.status_code, size=len(body), words=words, lines=lines, digest=digest)
        return None

    async def calibrate(self, build: Callable[[str], Target]) -> list[tuple[str, Response]]:
        found = []
        for length in (10, 14):
            value = secrets.token_hex(length)
            result = await self.fetch(build(value), value)
            if result:
                found.append((value, result))
        if not found:
            raise Abort("could not get a baseline response for calibration")
        return found

    async def fuzz(
        self,
        build: Callable[[str], Target],
        lanes: Lanes,
        workers: int,
        filters: "Filters",
        report,
        on_progress=None,
    ) -> None:
        """Try every value across all lanes, flagging responses that pass the filters
        and don't look like the calibration baseline.

        Each worker has a home part so all parts progress side by side; a worker
        whose part is empty helps with the part that has the most left.
        """
        baseline = [] if filters.show_all else await self.calibrate(build)
        queues = {name: deque(values) for name, values in lanes.items()}
        names = list(queues)
        total = sum(map(len, queues.values()))

        async def worker(home: str) -> None:
            while True:
                part = home if queues[home] else max(names, key=lambda n: len(queues[n]))
                if not queues[part]:
                    return
                value = queues[part].popleft()
                target = build(value)
                result = await self.fetch(target, value)
                if result is None:
                    continue
                if not filters.passes(result):
                    continue
                if not filters.show_all and any(_looks_like(result, b) for _, b in baseline):
                    continue
                report(Hit(value, part, result.status, result.size, result.words, target.url))

        async def progress() -> None:
            loop = asyncio.get_running_loop()
            started = loop.time()
            while True:
                await asyncio.sleep(PROGRESS_SECONDS)
                left = sum(map(len, queues.values()))
                speed = (total - left) / (loop.time() - started)
                if on_progress:
                    active = {n: (len(lanes[n]) - len(queues[n]), len(lanes[n])) for n in names if queues[n]}
                    on_progress(total - left, total, speed, active)
                    continue
                eta = f"{left / speed / 60:.1f} min left" if speed else "waiting"
                active = " ".join(f"{n}:{len(lanes[n]) - len(queues[n])}/{len(lanes[n])}" for n in names if queues[n])
                print(f"[~] {total - left}/{total} {speed:.0f} req/s, {eta} | {active}", file=sys.stderr, flush=True)

        reporter = asyncio.create_task(progress())
        tasks = [asyncio.create_task(worker(names[i % len(names)])) for i in range(workers)]
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in [*tasks, reporter]:
                task.cancel()


def _looks_like(result: Response, baseline: Response) -> bool:
    if result.status != baseline.status:
        return False
    if result.digest == baseline.digest:
        return True
    return (
        baseline.words > 3
        and result.words == baseline.words
        and abs(result.size - baseline.size) <= max(16, baseline.size // 50)
    )


@dataclass
class Filters:
    match_status: set[int] | None
    filter_status: set[int]
    filter_size: set[int]
    filter_words: set[int]
    show_all: bool

    def passes(self, result: Response) -> bool:
        if self.match_status is not None and result.status not in self.match_status:
            return False
        if result.status in self.filter_status:
            return False
        return result.size not in self.filter_size and result.words not in self.filter_words


# ----------------------------------------------------------------- requests


HUB_URL = os.environ.get("COVEN_HUB_URL")
HUB_TOKEN = os.environ.get("COVEN_HUB_TOKEN")
# Set only by COVEN when this run is one step of a chain. Invoked via
# --from-wraith, BANSHEE has no single URL of its own to describe itself with
# (target_desc below falls back to the --from-wraith path) - without this,
# every hub push from a chained run would be tagged with that path instead of
# the chain's actual target, and COVEN's live view (which filters by the
# chain's exact target) would never see it.
HUB_TARGET = os.environ.get("COVEN_HUB_TARGET")


async def _push_hub(client: httpx.AsyncClient, path: str, payload: dict) -> None:
    """Optionally mirror a result to COVEN's local hub, in real time, in
    addition to the normal -o file this tool already writes. A complete
    no-op unless COVEN itself set COVEN_HUB_URL/COVEN_HUB_TOKEN for this
    process; BANSHEE works exactly as before when run on its own. The hub
    being slow, offline, or gone mid-scan must never fail or stall the scan
    itself, so failures here are swallowed.
    """
    if not HUB_URL:
        return
    with contextlib.suppress(httpx.HTTPError, asyncio.TimeoutError):
        await client.post(
            f"{HUB_URL}{path}", json=payload, headers={"Authorization": f"Bearer {HUB_TOKEN}"}, timeout=2.0
        )


def _severity(status: int) -> str:
    """A rough severity bucket from a hit's status code, for the hub's finding feed."""
    if 200 <= status < 400:
        return "info"
    if status in (401, 403, 405):
        return "medium"
    return "low"


def make_client(timeout: float, insecure: bool, proxy: str | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
        follow_redirects=False,
        verify=not insecure,
        proxy=proxy,
    )


def parse_headers(raw: list[str]) -> list[tuple[str, str]]:
    headers = []
    for item in raw:
        name, sep, value = item.partition(":")
        if not sep:
            raise ValueError(f"'{item}' is not a 'Name: value' header")
        headers.append((name.strip(), value.strip()))
    return headers


def builder(method: str, url: str, headers: list[tuple[str, str]], body: str | None, keyword: str):
    """A function that renders one Target for a given wordlist value."""

    def build(value: str) -> Target:
        return Target(
            method=method,
            url=render(url, keyword, value),
            headers=tuple((render(n, keyword, value), render(v, keyword, value)) for n, v in headers),
            body=render(body, keyword, value),
        )

    return build


def from_wraith_urls(report_path: Path, status: set[int] | None) -> list[str]:
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read WRAITH report: {exc}") from exc
    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError("not a WRAITH report (no 'results' list)")
    urls = []
    for entry in results:
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("url"), str)
            and (status is None or entry.get("status") in status)
        ):
            urls.append(entry["url"])
    if not urls:
        raise ValueError("the WRAITH report has no matching URLs")
    return urls


# --------------------------------------------------------------------- CLI


def positive(kind):
    def convert(value: str):
        number = kind(value)
        if not number > 0:
            raise argparse.ArgumentTypeError("must be greater than 0")
        return number

    return convert


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="banshee", description=__doc__)
    parser.add_argument(
        "url", nargs="?", help="URL containing the keyword, e.g. 'https://target/FUZZ'. Omit to open the console."
    )
    parser.add_argument("-w", "--wordlist", type=Path, action="append", help="your own list, repeat for several")
    parser.add_argument("-p", "--parts", help=f"downloaded parts, or 'all' (default: {','.join(DEFAULT_PARTS)})")
    parser.add_argument("--keyword", default=DEFAULT_KEYWORD, help=f"placeholder to replace (default {DEFAULT_KEYWORD})")
    parser.add_argument("-X", "--method", default="GET", help="HTTP method (default GET)")
    parser.add_argument("-H", "--header", action="append", default=[], help="'Name: value', repeatable, may contain the keyword")
    parser.add_argument("-d", "--data", help="request body, may contain the keyword (implies POST unless -X is given)")
    parser.add_argument("-c", "--concurrency", type=positive(int), default=20, help="parallel workers (default 20)")
    parser.add_argument("-r", "--rate", type=positive(float), default=20, help="max requests per second (default 20)")
    parser.add_argument("--mc", default="all", help="match these status codes, or 'all' (default: all, rely on calibration)")
    parser.add_argument("--fc", default="", help="filter out these status codes, comma separated")
    parser.add_argument("--fs", default="", help="filter out these exact response sizes, comma separated")
    parser.add_argument("--fw", default="", help="filter out these exact word counts, comma separated")
    parser.add_argument("--no-calibrate", action="store_true", help="show every match, skip the baseline filter")
    parser.add_argument("-t", "--timeout", type=positive(float), default=10, help="seconds per request (default 10)")
    parser.add_argument("-o", "--output", type=Path, help="save results as JSON")
    parser.add_argument("-k", "--insecure", action="store_true", help="skip TLS certificate verification")
    parser.add_argument("--authorized", action="store_true", help="confirm you may test this target, skips the prompt")
    parser.add_argument(
        "--proxy",
        help="proxy URL, e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:9050 (for Tor, run it and point "
        "here; see github.com/cyberraavan/SHROUD to keep its circuit rotating)",
    )
    parser.add_argument("--from-wraith", type=Path, help="a WRAITH JSON report; fuzz each URL it found instead of one")
    parser.add_argument(
        "--template",
        default=DEFAULT_TEMPLATE,
        help=f"with --from-wraith, how each found URL becomes a target (default '{DEFAULT_TEMPLATE}')",
    )
    parser.add_argument("--wraith-status", default="200-299,301,302,307,308,401,403,405", help="status filter for --from-wraith URLs")
    args = parser.parse_args(argv)

    if not args.url and not args.from_wraith:
        return args
    if args.url and args.from_wraith:
        parser.error("pass a url or --from-wraith, not both")
    if args.url:
        if args.keyword not in args.url and not any(args.keyword in h for h in args.header) and not (
            args.data and args.keyword in args.data
        ):
            parser.error(f"the keyword '{args.keyword}' was not found in the url, any -H header, or -d data")
        parts = urlsplit(args.url.replace(args.keyword, "x"))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            parser.error("url must be http(s)://host/...")
    for name, spec in (("--mc", args.mc), ("--wraith-status", args.wraith_status)):
        if spec.strip().lower() != "all":
            try:
                parse_status(spec)
            except ValueError:
                parser.error(f"invalid status spec in {name}")
    try:
        parse_int_set(args.fc)
        parse_int_set(args.fs)
        parse_int_set(args.fw)
    except ValueError:
        parser.error("invalid --fc/--fs/--fw value")
    try:
        parse_headers(args.header)
    except ValueError as exc:
        parser.error(str(exc))
    return args


async def run(args: argparse.Namespace, lanes: Lanes, hits: list[Hit]) -> Scanner:
    method = args.method if args.method != "GET" or not args.data else "POST"
    headers = parse_headers(args.header)
    filters = Filters(
        match_status=parse_status(args.mc),
        filter_status=parse_int_set(args.fc),
        filter_size=parse_int_set(args.fs),
        filter_words=parse_int_set(args.fw),
        show_all=args.no_calibrate,
    )
    if args.from_wraith:
        urls = from_wraith_urls(args.from_wraith, parse_status(args.wraith_status))
        targets = [args.template.replace("{url}", url) for url in urls]
        allowed = {urlsplit(u).hostname or "" for u in urls}
    else:
        targets = [args.url]
        allowed = {urlsplit(args.url.replace(args.keyword, "x")).hostname or ""}
    target_desc = args.url or f"--from-wraith {args.from_wraith}"
    workers = max(20, len(lanes))
    async with make_client(args.timeout, args.insecure, args.proxy) as client:
        hub_pushes: list[asyncio.Task] = []

        def report(hit: Hit) -> None:
            hits.append(hit)
            print(printable(f"{hit.status}  {hit.size:>8}  {hit.words:>6}w  {hit.part:<12} {hit.value}  {hit.url}"), flush=True)
            if HUB_URL:
                payload = {
                    "target": HUB_TARGET or target_desc,
                    "tool": "banshee",
                    "kind": "banshee-hit",
                    "severity": _severity(hit.status),
                    "detail": f"{hit.part}={hit.value} -> {hit.status} {hit.size}b {hit.words}w",
                    "url": hit.url,
                }
                # Fire-and-forget would risk the process exiting before the
                # request is sent; track it so we can wait for it below instead.
                hub_pushes.append(asyncio.create_task(_push_hub(client, "/api/findings", payload)))

        scanner = Scanner(client, args.rate, allowed)
        scanner.max_errors = max(MAX_CONSECUTIVE_ERRORS, 2 * workers)
        for index, target_template in enumerate(targets, 1):
            build = builder(method, target_template, headers, args.data, args.keyword)
            print(f"[*] fuzzing target {index}/{len(targets)}: {printable(target_template)}", file=sys.stderr)
            try:
                await scanner.fuzz(build, lanes, workers, filters, report)
            except Abort as exc:
                print(f"[x] {exc}", file=sys.stderr)
                if len(targets) == 1:
                    raise
        if hub_pushes:
            await asyncio.gather(*hub_pushes)
    return scanner


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.url and not args.from_wraith:
        from ui import run_ui  # imports textual only when the console is actually used

        return run_ui()
    try:
        lanes = build_lanes(select_sources(args.parts, args.wordlist))
    except (OSError, ValueError) as exc:
        print(f"[!] cannot load wordlists: {exc}", file=sys.stderr)
        return 2
    if not lanes:
        print("[!] the wordlist is empty", file=sys.stderr)
        return 2

    if not args.authorized:
        total = sum(map(len, lanes.values()))
        target_desc = f"--from-wraith {args.from_wraith}" if args.from_wraith else args.url
        print(f"Target: {target_desc}")
        print("Parts:  " + ", ".join(f"{name} ({len(values)})" for name, values in lanes.items()))
        minutes = total / args.rate / 60
        print(f"This sends at least {total} requests, about {minutes:.1f} min at {args.rate:g} req/s.")
        try:
            answer = input("Type 'yes' if you are authorized to test it: ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() != "yes":
            print("[-] aborted", file=sys.stderr)
            return 1

    hits: list[Hit] = []
    code = 0
    complete = False
    try:
        scanner = asyncio.run(run(args, lanes, hits))
        complete = not scanner.errors and not scanner.rate_limited
        print(f"[*] done: {len(hits)} found, {scanner.errors} request errors", file=sys.stderr)
        if scanner.rate_limited:
            print(
                f"[!] {scanner.rate_limited} values stayed rate limited (429) and were NOT checked. Lower --rate.",
                file=sys.stderr,
            )
    except Abort as exc:
        print(f"[x] {exc}", file=sys.stderr)
        code = 2
    except KeyboardInterrupt:
        print("\n[-] interrupted", file=sys.stderr)
        code = 130
    finally:
        if args.output:
            report = {"target": args.url or f"--from-wraith {args.from_wraith}", "complete": complete}
            report["results"] = [asdict(h) for h in hits]
            args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"[*] saved {args.output}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
