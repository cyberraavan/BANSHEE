"""BANSHEE // interactive fuzzing console.

Deliberately not a copy of WRAITH's layout: a side panel holds the request
setup (always visible, nothing to scroll past to find it), and HITS/LOG are
separate tabs instead of two permanently split panes. The colour theme is
its own (amber/red "siren"), not WRAITH's ice-blue.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Input, Label, RichLog, Select, Static, TabbedContent, TabPane

from banshee import (
    DEFAULT_PARTS,
    DEFAULT_WORDLIST,
    MAX_CONSECUTIVE_ERRORS,
    PARTS_DIR,
    Abort,
    Filters,
    Hit,
    Lanes,
    Scanner,
    build_lanes,
    builder,
    make_client,
    parse_headers,
    printable,
)

BRAND = "#ff6b35"
DIM = "#6b4530"
RED = "#ff3864"
AMBER = "#ffd23f"
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

TAGLINES = [
    "every quiet parameter screams eventually.",
    "ask the server what it is hiding.",
    "the field nobody checks is the one that answers.",
]

METHOD_CHOICES = [("GET", "GET"), ("POST", "POST"), ("PUT", "PUT"), ("DELETE", "DELETE"), ("HEAD", "HEAD")]
PART_CHOICES = [
    ("Params (parameter names)", "params"),
    ("Headers (header names)", "headers"),
    ("Vhosts (subdomains)", "vhosts"),
    ("Secrets (debug/env vars)", "secrets"),
    ("Everything downloaded", "all"),
]
RATE_CHOICES = [
    ("20 req/s (default)", 20),
    ("50 req/s (fast)", 50),
    ("100 req/s (max)", 100),
]
STATUS_STYLE = {2: f"bold {BRAND}", 3: f"bold {AMBER}", 4: f"bold {AMBER}", 5: f"bold {RED}"}
RATE = RATE_CHOICES[0][1]


def sources_for(choice: str) -> list[tuple[str, Path]]:
    """Map a part-selector choice to (name, file) pairs from the downloaded wordlists."""
    available = {f.stem: f for f in sorted(PARTS_DIR.glob("*.txt")) if f.stem != "starter"}
    if choice == "all":
        names = [n for n in DEFAULT_PARTS if n in available]
        names += [n for n in available if n not in DEFAULT_PARTS]
    else:
        names = [choice] if choice in available else [n for n in DEFAULT_PARTS if n in available]
    if not names:
        return [("starter", DEFAULT_WORDLIST)]
    return [(n, available[n]) for n in names]


class AuthGate(ModalScreen[bool]):
    """Scope confirmation before any request is sent."""

    BINDINGS = [Binding("escape", "deny", "Abort")]

    def __init__(self, target: str, lanes: Lanes, rate: float) -> None:
        super().__init__()
        self.target = target
        self.lanes = lanes
        self.rate = rate

    def compose(self) -> ComposeResult:
        total = sum(len(v) for v in self.lanes.values())
        minutes = total / self.rate / 60
        breakdown = ", ".join(f"{name} ({len(values)})" for name, values in self.lanes.items())
        with Vertical(id="gate"):
            yield Label("[ RULES OF ENGAGEMENT ]", id="gate-title")
            yield Static(
                Text.assemble(
                    ("target  ", DIM),
                    (self.target, f"bold {RED}"),
                    "\n\n",
                    (f"parts   {breakdown}\n", BRAND),
                    (
                        f"This sends at least {total} requests, about {minutes:.1f} min at {self.rate:g} req/s.\n\n",
                        BRAND,
                    ),
                    ("Confirm this host is inside an authorized engagement scope.", f"bold {AMBER}"),
                ),
                id="gate-body",
            )
            with Horizontal(id="gate-buttons"):
                yield Button("AUTHORIZED", id="gate-yes")
                yield Button("ABORT", id="gate-no")

    @on(Button.Pressed, "#gate-yes")
    def confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#gate-no")
    def action_deny(self) -> None:
        self.dismiss(False)


class Banshee(App):
    TITLE = "BANSHEE — HTTP fuzzer"
    CSS_PATH = "banshee.tcss"
    BINDINGS = [
        Binding("ctrl+s", "save_report", "Save report", priority=True),
        Binding("ctrl+l", "clear_log", "Clear log", priority=True),
        Binding("ctrl+q", "quit", "Quit", priority=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.authorized: set[str] = set()
        self.current_target: str | None = None
        self.hits: list[Hit] = []
        self.scan_active = False
        self.progress_text = ""
        self._spin = 0
        self._tagline = 0

    def compose(self) -> ComposeResult:
        with Horizontal(id="root"):
            with Vertical(id="sidebar"):
                yield Static(Text("BANSHEE", style=f"bold {BRAND}"), id="brand")
                yield Static(Text("fuzz console", style=DIM), id="subbrand")
                yield Static(id="tagline")
                yield Static("─" * 40, id="rule", classes="rule")
                yield Label("TARGET  (contains FUZZ)", classes="field-label")
                yield Input(placeholder="https://target/FUZZ", id="target")
                yield Label("METHOD", classes="field-label")
                yield Select(METHOD_CHOICES, value="GET", allow_blank=False, id="method")
                yield Label("KEYWORD", classes="field-label")
                yield Input(value="FUZZ", id="keyword")
                yield Label("HEADER  (optional, may contain FUZZ)", classes="field-label")
                yield Input(placeholder="Name: value", id="header")
                yield Label("PARTS", classes="field-label")
                yield Select(PART_CHOICES, value="params", allow_blank=False, id="parts")
                yield Label("RATE", classes="field-label")
                yield Select(RATE_CHOICES, value=RATE, allow_blank=False, id="rate")
                yield Button("EXECUTE", id="execute")
                yield Static(id="sidebar-status")
            with Vertical(id="main"):
                with TabbedContent(id="views"):
                    with TabPane("HITS", id="tab-hits"):
                        yield DataTable(id="results", cursor_type="row")
                    with TabPane("LOG", id="tab-log"):
                        yield RichLog(id="opslog", wrap=True)
                yield Static(id="status")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#results", DataTable).add_columns("STATUS", "SIZE", "WORDS", "PART", "VALUE", "URL")
        self.query_one("#target", Input).focus()
        self.set_interval(0.1, self.render_status)
        self.set_interval(6.0, self._next_tagline)
        self._next_tagline()
        self.log_line("[*] booting BANSHEE v0.1 ... made by CyberRaavan", DIM)
        self.log_line("[!] every target must be inside an authorized scope", AMBER)
        self.log_line("[>] fill in the sidebar and hit EXECUTE", BRAND)

    # ------------------------------------------------------------ helpers

    def _next_tagline(self) -> None:
        self._tagline = (self._tagline + 1) % len(TAGLINES)
        self.query_one("#tagline", Static).update(Text(TAGLINES[self._tagline], style=f"italic {DIM}"))

    def log_line(self, message: str, style: str = BRAND) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.query_one("#opslog", RichLog).write(Text.assemble((f"[{stamp}] ", DIM), (message, style)))

    def render_status(self) -> None:
        self._spin = (self._spin + 1) % len(SPINNER)
        line = Text()
        line.append(" TARGET ", style=f"bold #000000 on {RED}")
        line.append(f" {self.current_target or '--'} ", style=f"bold {BRAND}")
        line.append("│ ", style=DIM)
        if self.scan_active:
            line.append(f"{SPINNER[self._spin]} FUZZING  ", style=f"bold {AMBER}")
        else:
            line.append("· IDLE  ", style=DIM)
        if self.progress_text:
            line.append(self.progress_text, style=DIM)
        status = self.query("#status")
        if status:
            status.first(Static).update(line)
        side = self.query("#sidebar-status")
        if side:
            tag = Text("SCANNING", style=f"bold {AMBER}") if self.scan_active else Text("IDLE", style=DIM)
            side.first(Static).update(tag)

    # --------------------------------------------------------------- scan

    @on(Input.Submitted, "#target")
    @on(Button.Pressed, "#execute")
    def request_scan(self, event) -> None:
        raw = self.query_one("#target", Input).value.strip()
        keyword = self.query_one("#keyword", Input).value.strip() or "FUZZ"
        method = self.query_one("#method", Select).value
        header_raw = self.query_one("#header", Input).value.strip()
        choice = self.query_one("#parts", Select).value
        rate = self.query_one("#rate", Select).value

        if not raw:
            self.log_line("[!] no target given", f"bold {RED}")
            return
        if keyword not in raw and (not header_raw or keyword not in header_raw):
            self.log_line(f"[!] the keyword '{keyword}' was not found in the target or the header", f"bold {RED}")
            return
        parts = urlsplit(raw.replace(keyword, "x"))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            self.log_line("[!] target must be a full http(s):// URL", f"bold {RED}")
            return
        try:
            headers = parse_headers([header_raw] if header_raw else [])
        except ValueError as exc:
            self.log_line(f"[!] {exc}", f"bold {RED}")
            return
        try:
            lanes = build_lanes(sources_for(choice))
        except OSError as exc:
            self.log_line(f"[!] cannot load wordlists: {exc}", f"bold {RED}")
            return
        if not lanes:
            self.log_line("[!] no wordlist entries available", f"bold {RED}")
            return

        build = builder(method, raw, headers, None, keyword)
        host = parts.hostname

        def go() -> None:
            self.start_scan(raw, build, lanes, rate, {host})

        if host in self.authorized:
            go()
            return

        def on_gate(confirmed: bool | None) -> None:
            if confirmed:
                self.authorized.add(host)
                self.log_line(f"[+] scope confirmed for {host}", BRAND)
                go()
            else:
                self.log_line("[-] aborted: target not confirmed in scope", AMBER)

        self.push_screen(AuthGate(raw, lanes, rate), on_gate)

    def start_scan(self, target: str, build, lanes: Lanes, rate: float, allowed: set[str]) -> None:
        self.current_target = target
        self.hits = []
        self.progress_text = ""
        self.query_one("#results", DataTable).clear()
        self.run_scan(build, lanes, rate, allowed)

    @work(exclusive=True, group="scan")
    async def run_scan(self, build, lanes: Lanes, rate: float, allowed: set[str]) -> None:
        self.scan_active = True
        started = time.monotonic()
        self.log_line(f"[*] target acquired: {self.current_target}", f"bold {RED}")
        workers = max(20, len(lanes), int(rate))

        def report(hit: Hit) -> None:
            self.hits.append(hit)
            self.add_hit(hit)

        def on_progress(done: int, total: int, speed: float, active: dict[str, tuple[int, int]]) -> None:
            eta = f"{(total - done) / speed / 60:.1f} min left" if speed else "starting"
            parts_txt = " ".join(f"{n}:{d}/{t}" for n, (d, t) in active.items())
            self.progress_text = f"{done}/{total} {speed:.0f} req/s, {eta} | {parts_txt}"

        async with make_client(10.0, insecure=False) as client:
            scanner = Scanner(client, rate, allowed)
            scanner.max_errors = max(MAX_CONSECUTIVE_ERRORS, 2 * workers)
            filters = Filters(match_status=None, filter_status=set(), filter_size=set(), filter_words=set(), show_all=False)
            try:
                await scanner.fuzz(build, lanes, workers, filters, report, on_progress)
            except Abort as exc:
                self.log_line(f"[x] {exc}", f"bold {RED}")
                self.scan_active = False
                self.progress_text = ""
                return
        self.scan_active = False
        self.progress_text = ""
        elapsed = time.monotonic() - started
        self.log_line(
            f"[*] sweep complete in {elapsed:.1f}s, {len(self.hits)} found, {scanner.errors} errors. "
            "ctrl+s saves the report",
            f"bold {BRAND}",
        )
        if scanner.rate_limited:
            self.log_line(f"[!] {scanner.rate_limited} values stayed rate limited (429)", AMBER)

    def add_hit(self, hit: Hit) -> None:
        style = STATUS_STYLE.get(hit.status // 100, BRAND)
        self.query_one("#results", DataTable).add_row(
            Text(str(hit.status), style=style), str(hit.size), str(hit.words), hit.part, hit.value, hit.url
        )
        self.log_line(printable(f"[+] {hit.status} {hit.part} {hit.value} -> {hit.url}"), style)

    # ------------------------------------------------------------ actions

    def action_save_report(self) -> None:
        if not self.current_target or not self.hits:
            self.log_line("[!] nothing to save yet, run a scan first", AMBER)
            return
        host = urlsplit(self.current_target.replace("FUZZ", "x")).hostname or "target"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_dir = Path("reports")
        out_dir.mkdir(exist_ok=True)
        path = out_dir / f"{host}_{stamp}.json"
        payload = {
            "tool": "BANSHEE",
            "author": "CyberRaavan",
            "target": self.current_target,
            "finished": datetime.now(timezone.utc).isoformat(),
            "results": [asdict(h) for h in self.hits],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self.log_line(f"[+] report saved: {path}", f"bold {BRAND}")

    def action_clear_log(self) -> None:
        self.query_one("#opslog", RichLog).clear()


def run_ui() -> int:
    Banshee().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_ui())
