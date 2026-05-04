#!/usr/bin/env python3
"""Brute-force split-letter routes such as /s/u/p/e/r."""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import re
import string
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Sequence
from urllib.parse import urlparse

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

DEFAULT_POSITIVE_CODES = {200, 204, 301, 302, 307, 308, 401, 403, 405}
DEFAULT_ALPHABET = string.ascii_lowercase
DEFAULT_USER_AGENT = "split-route-bruteforcer/1.0"

_thread_local = threading.local()


@dataclass(frozen=True)
class ProbeHit:
    letter: str
    tested_path: str
    canonical_path: str
    status_code: int
    location: str | None
    content_length: int


@dataclass(frozen=True)
class RouteResult:
    word: str
    path: str
    reason: str
    depth: int


@dataclass(frozen=True)
class SearchConfig:
    base_url: str
    prefix: str
    start_word: str
    alphabet: str
    timeout: float
    max_depth: int | None
    positive_codes: set[int]
    workers: int
    verify_tls: bool
    stop_on_first_leaf: bool
    user_agent: str


def build_url(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def normalize_path(path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return path


def extract_path(location: str | None, fallback: str) -> str:
    if not location:
        return normalize_path(fallback)
    if location.startswith(("http://", "https://")):
        parsed = urlparse(location)
        return normalize_path(parsed.path or fallback)
    if location.startswith("/"):
        return normalize_path(location)
    return normalize_path(fallback)


def derive_word_from_prefix(prefix: str) -> str:
    return "".join(re.findall(r"[A-Za-z]", prefix)).lower()


def parse_positive_codes(raw: str) -> set[int]:
    codes: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        code = int(part)
        if not 100 <= code <= 599:
            raise ValueError(f"invalid HTTP status code: {code}")
        codes.add(code)
    if not codes:
        raise ValueError("at least one positive status code is required")
    return codes


def parse_alphabet(raw: str) -> str:
    cleaned = "".join(ch for ch in raw.lower() if ch.isalpha())
    deduped = "".join(dict.fromkeys(cleaned))
    if not deduped:
        raise ValueError("alphabet cannot be empty")
    return deduped


def get_session(user_agent: str, verify_tls: bool) -> requests.Session:
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update({"User-Agent": user_agent})
        _thread_local.session = session
    if not verify_tls:
        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    return session


def probe_path(config: SearchConfig, path: str) -> ProbeHit | None:
    session = get_session(config.user_agent, config.verify_tls)
    candidates = [normalize_path(path), normalize_path(path) + "/"]
    seen: set[str] = set()

    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        url = build_url(config.base_url, candidate)
        try:
            response = session.get(
                url,
                allow_redirects=False,
                timeout=config.timeout,
                verify=config.verify_tls,
            )
        except requests.RequestException:
            continue

        if response.status_code in config.positive_codes:
            return ProbeHit(
                letter="",
                tested_path=candidate,
                canonical_path=extract_path(response.headers.get("Location"), candidate),
                status_code=response.status_code,
                location=response.headers.get("Location"),
                content_length=len(response.content),
            )
    return None


def find_children(
    executor: cf.Executor,
    config: SearchConfig,
    current_path: str,
) -> list[ProbeHit]:
    futures: dict[cf.Future[ProbeHit | None], str] = {}
    for letter in config.alphabet:
        next_path = normalize_path(current_path) + "/" + letter
        futures[executor.submit(probe_path, config, next_path)] = letter

    children: list[ProbeHit] = []
    for future, letter in futures.items():
        hit = future.result()
        if hit is None:
            continue
        children.append(
            ProbeHit(
                letter=letter,
                tested_path=hit.tested_path,
                canonical_path=hit.canonical_path,
                status_code=hit.status_code,
                location=hit.location,
                content_length=hit.content_length,
            )
        )

    children.sort(key=lambda item: item.letter)
    return children


def walk_routes(config: SearchConfig) -> list[RouteResult]:
    results: list[RouteResult] = []
    visited: set[tuple[str, str]] = set()
    stack: list[tuple[str, str]] = [(config.prefix, config.start_word)]

    with cf.ThreadPoolExecutor(max_workers=config.workers) as executor:
        while stack:
            current_path, current_word = stack.pop()
            norm_path = normalize_path(current_path)
            state = (norm_path, current_word)
            if state in visited:
                continue
            visited.add(state)

            if config.max_depth is not None and len(current_word) >= config.max_depth:
                results.append(
                    RouteResult(
                        word=current_word,
                        path=norm_path,
                        reason="max_depth",
                        depth=len(current_word),
                    )
                )
                if config.stop_on_first_leaf:
                    break
                continue

            children = find_children(executor, config, norm_path)
            if not children:
                results.append(
                    RouteResult(
                        word=current_word,
                        path=norm_path,
                        reason="leaf",
                        depth=len(current_word),
                    )
                )
                if config.stop_on_first_leaf:
                    break
                continue

            for child in reversed(children):
                stack.append((child.canonical_path, current_word + child.letter))

    return sorted(results, key=lambda item: (item.depth, item.word, item.path))


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Brute-force routes split one letter per path segment (e.g. /s/u/p/e/r)."
    )
    parser.add_argument(
        "-u",
        "--url",
        required=True,
        help="Base URL, e.g. http://192.0.2.10 or https://target.example",
    )
    parser.add_argument(
        "-p",
        "--prefix",
        default="/s",
        help="Starting prefix, e.g. /s or /s/u",
    )
    parser.add_argument(
        "-d",
        "--max-depth",
        type=int,
        default=64,
        help="Maximum word length. Use 0 for unlimited (default: 64).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=5.0,
        help="Per-request timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=10,
        help="Concurrent requests per layer (default: 10).",
    )
    parser.add_argument(
        "-a",
        "--alphabet",
        default=DEFAULT_ALPHABET,
        help="Characters to try at each layer (default: lowercase a-z).",
    )
    parser.add_argument(
        "--positive-codes",
        default=",".join(str(code) for code in sorted(DEFAULT_POSITIVE_CODES)),
        help="Comma-separated HTTP status codes treated as existing routes.",
    )
    parser.add_argument(
        "--user-agent",
        default=DEFAULT_USER_AGENT,
        help=f"Custom User-Agent header (default: {DEFAULT_USER_AGENT}).",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification for HTTPS targets.",
    )
    parser.add_argument(
        "--stop-on-first-leaf",
        action="store_true",
        help="Stop as soon as the first leaf or max-depth result is found.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write JSON results to a file.",
    )
    return parser


def format_results(results: Sequence[RouteResult]) -> str:
    lines = []
    for item in results:
        word = item.word or "(empty)"
        lines.append(f"{word:40} -> {item.path} [{item.reason}]")
    return "\n".join(lines)


def dump_json(config: SearchConfig, results: Sequence[RouteResult], output: Path) -> None:
    payload = {
        "base_url": config.base_url,
        "prefix": config.prefix,
        "start_word": config.start_word,
        "alphabet": config.alphabet,
        "timeout": config.timeout,
        "max_depth": config.max_depth,
        "positive_codes": sorted(config.positive_codes),
        "workers": config.workers,
        "verify_tls": config.verify_tls,
        "stop_on_first_leaf": config.stop_on_first_leaf,
        "results": [asdict(item) for item in results],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()

    alphabet = parse_alphabet(args.alphabet)
    positive_codes = parse_positive_codes(args.positive_codes)
    prefix = normalize_path(args.prefix)
    start_word = derive_word_from_prefix(prefix)
    max_depth = None if args.max_depth == 0 else args.max_depth
    if max_depth is not None and max_depth < len(start_word):
        parser.error(
            f"max-depth ({max_depth}) cannot be smaller than the derived start word length ({len(start_word)})"
        )
    if args.workers < 1:
        parser.error("workers must be >= 1")
    if args.timeout <= 0:
        parser.error("timeout must be > 0")

    config = SearchConfig(
        base_url=args.url,
        prefix=prefix,
        start_word=start_word,
        alphabet=alphabet,
        timeout=args.timeout,
        max_depth=max_depth,
        positive_codes=positive_codes,
        workers=args.workers,
        verify_tls=not args.insecure,
        stop_on_first_leaf=args.stop_on_first_leaf,
        user_agent=args.user_agent,
    )

    results = walk_routes(config)

    print(f"[+] base_url     : {config.base_url}")
    print(f"[+] prefix       : {config.prefix}")
    print(f"[+] start_word   : {config.start_word or '(empty)'}")
    print(f"[+] alphabet     : {config.alphabet}")
    print(f"[+] max_depth    : {'unlimited' if config.max_depth is None else config.max_depth}")
    print(f"[+] workers      : {config.workers}")
    print(f"[+] positive     : {sorted(config.positive_codes)}")
    print(f"[+] leaf_count   : {len(results)}")
    print()

    if results:
        print(format_results(results))
    else:
        print("[!] no routes matched the configured criteria")

    if args.output:
        output = Path(args.output)
        dump_json(config, results, output)
        print(f"\n[+] wrote JSON results to: {output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
