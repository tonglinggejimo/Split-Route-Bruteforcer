# Split Route Bruteforcer

A small Python tool for discovering routes that encode words as one character per path segment, for example:

- `/s/u/p/e/r`
- `/a/d/m/i/n`
- `/s/u/p/e/r/c/a/l/i/f/r/a/g/i/l/i/s/t/i/c`

The script starts from a prefix such as `/s`, tests the next layer with a configurable alphabet, and recursively continues until it reaches one or more leaves.

> Use this only on systems you are authorized to test, such as CTF/lab targets or environments you own.

## Features

- Supports split-letter routes such as `/s/u/p/e/r`
- Automatically derives the starting word from the prefix (e.g. `/s/u` → `su`)
- Concurrent probing per layer for faster enumeration
- Configurable positive HTTP status codes
- Configurable alphabet, depth limit, timeouts, and worker count
- JSON export for later processing
- Optional `--stop-on-first-leaf` mode when you only care about the first complete path

## Requirements

- Python 3.10+
- `requests`

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Usage

```bash
python3 route_word_finder.py -u http://TARGET_HOST -p /s
```

### Common options

- `-u, --url` — Base URL
- `-p, --prefix` — Starting prefix, such as `/s` or `/s/u`
- `-d, --max-depth` — Maximum word length; `0` means unlimited
- `-w, --workers` — Concurrent probes per layer
- `-t, --timeout` — Per-request timeout in seconds
- `-a, --alphabet` — Characters to try at each layer
- `--positive-codes` — Comma-separated HTTP status codes treated as “route exists”
- `--stop-on-first-leaf` — Stop after the first leaf is found
- `--insecure` — Disable TLS verification for HTTPS targets
- `-o, --output` — Write JSON results to a file

## Example commands

### Basic scan

```bash
python3 route_word_finder.py \
  -u http://192.0.2.10 \
  -p /s
```

### Long route without depth limit

```bash
python3 route_word_finder.py \
  -u http://192.0.2.10 \
  -p /s \
  -d 0 \
  -w 16 \
  -o ./results/s_routes.json
```

### HTTPS target with self-signed certificate

```bash
python3 route_word_finder.py \
  -u https://target.example \
  -p /a/d \
  --insecure \
  --stop-on-first-leaf
```

### Custom positive status codes

```bash
python3 route_word_finder.py \
  -u http://192.0.2.10 \
  -p /s \
  --positive-codes 200,301,302,403
```

## Example output

```text
[+] base_url     : http://192.0.2.10
[+] prefix       : /s
[+] start_word   : s
[+] alphabet     : abcdefghijklmnopqrstuvwxyz
[+] max_depth    : unlimited
[+] workers      : 16
[+] positive     : [200, 204, 301, 302, 307, 308, 401, 403, 405]
[+] leaf_count   : 1

supercalifragilisticexpialidocious   -> /s/u/p/e/r/c/a/l/i/f/r/a/g/i/l/i/s/t/i/c/e/x/p/i/a/l/i/d/o/c/i/o/u/s [leaf]
```

## JSON output format

When `-o` is supplied, the tool writes a JSON file containing:

- `base_url`
- `prefix`
- `start_word`
- `alphabet`
- `timeout`
- `max_depth`
- `positive_codes`
- `workers`
- `verify_tls`
- `stop_on_first_leaf`
- `results`

Each result entry contains:

- `word`
- `path`
- `reason` (`leaf` or `max_depth`)
- `depth`

## Notes

- If your prefix is `/s/u`, the script starts from the word `su`.
- If the target route is longer than your depth limit, you will get a `max_depth` result instead of a final leaf.
- Some applications may return the same status code for both real and fake routes. In that case, refine `--positive-codes` or add your own content-based filtering.
