#!/usr/bin/env python3
"""Download public wordlists from GitHub and build BANSHEE's payload parts.

These are discovery payloads (parameter, header and vhost NAMES to try), not
exploit payloads: BANSHEE does not ship SQLi/XSS/SSTI strings. Add your own
with -w if you need them for an authorized engagement.
"""

from __future__ import annotations

import hashlib
import json
import sys
from urllib.parse import unquote

import httpx

from banshee import DEFAULT_PARTS, PARTS_DIR

MAX_FILE = 5 * 1024 * 1024
MAX_ENTRY = 150
# Outside PARTS_DIR, so it is not picked up as a part itself.
COMBINED = PARTS_DIR.with_name("banshee-wordlist.txt")

REPOS = {
    "seclists": ("danielmiessler/SecLists", "master"),
}

WEB = "Discovery/Web-Content/"
VARS = "Discovery/Variables/"
MISC = "Miscellaneous/Web/http-request-headers/"

# Each part is complete on its own. The scanner skips repeats between the
# parts you select, and the combined file keeps a value under the first part
# that has it.
PARTS: dict[str, list[tuple[str, str]]] = {
    "params": [
        ("seclists", WEB + "burp-parameter-names.txt"),
        ("seclists", VARS + "awesome-environment-variable-names.txt"),
    ],
    "headers": [
        ("seclists", WEB + "BurpSuite-ParamMiner/lowercase-headers"),
        ("seclists", MISC + "http-request-headers-common-non-standard-fields.txt"),
        ("seclists", MISC + "http-request-headers-common-ip-address.txt"),
    ],
    "vhosts": [
        ("seclists", "Discovery/DNS/subdomains-top1million-20000.txt"),
    ],
    "secrets": [
        ("seclists", VARS + "secret-keywords.txt"),
    ],
}


def clean(line: str) -> str | None:
    """Return a safe bare token, or None for entries BANSHEE should not send."""
    word = line.strip()
    if not word or word.startswith("#") or len(word) > MAX_ENTRY:
        return None
    if "://" in word or any(c in word for c in "?#{}<>|\\^`\"' \t") or "%EXT%" in word:
        return None
    if any(not c.isprintable() for c in word):
        return None
    decoded = unquote(unquote(word))
    if "\x00" in decoded:
        return None
    return word


def download(client: httpx.Client, url: str) -> bytes:
    data = bytearray()
    with client.stream("GET", url) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes():
            data += chunk
            if len(data) > MAX_FILE:
                raise ValueError(f"file is larger than {MAX_FILE} bytes")
    return bytes(data)


def main() -> int:
    PARTS_DIR.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    manifest: dict = {"parts": {}, "failed": []}
    sections: list[str] = []
    with httpx.Client(timeout=60, headers={"User-Agent": "BANSHEE-wordlist-fetcher"}) as client:
        for part, sources in PARTS.items():
            words: dict[str, None] = {}
            used = []
            for key, path in sources:
                repo, branch = REPOS[key]
                url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
                try:
                    data = download(client, url)
                except (httpx.HTTPError, ValueError) as exc:
                    print(f"[x] {repo}/{path}: {exc}", file=sys.stderr)
                    manifest["failed"].append(url)
                    continue
                added = 0
                for line in data.decode("utf-8", errors="replace").splitlines():
                    word = clean(line)
                    if word and word not in words:
                        words[word] = None
                        added += 1
                used.append({"url": url, "sha256": hashlib.sha256(data).hexdigest(), "added": added})
                print(f"[+] {part:<10} +{added:<6} {repo}/{path}")
            if not words:
                print(f"[!] part '{part}' got no entries, not written", file=sys.stderr)
                continue
            (PARTS_DIR / f"{part}.txt").write_text("\n".join(words) + "\n", encoding="utf-8")
            fresh = [w for w in words if w not in seen]
            seen.update(fresh)
            sections.append(f"# ===== {part} ({len(fresh)}) =====\n" + "".join(f"{w}\n" for w in fresh))
            manifest["parts"][part] = {"entries": len(words), "default": part in DEFAULT_PARTS, "sources": used}
    COMBINED.write_text("\n".join(sections), encoding="utf-8")
    (PARTS_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print()
    for part, info in manifest["parts"].items():
        print(f"{part:<10} {info['entries']:>7}  {'default' if info['default'] else ''}")
    print(f"{'unique total':<10} {len(seen):>7}")
    if manifest["failed"]:
        print(f"[!] {len(manifest['failed'])} source(s) failed, see manifest.json", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
