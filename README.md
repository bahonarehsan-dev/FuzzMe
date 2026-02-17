<p align="center">
  <img src="assets/FuzzMe.png" alt="FuzzMe" width="600">
</p>


# FuzzMe

**Enterprise Host Header Recon Engine** — Virtual host discovery via Host header fuzzing.

FuzzMe sends HTTP(S) requests to target IP:port with different `Host` headers and compares responses to detect virtual hosts, misconfigurations, and potential host header injection issues.

![FuzzMe Banner](https://img.shields.io/badge/FuzzMe-1.0.0-blue)

## Features

- **Async I/O** — High concurrency with `aiohttp` and configurable semaphore
- **SSL certificate parsing** — Extracts domain names from TLS certificates (ports 443, 8443) as candidate hosts
- **Built-in wordlist** — Common subdomains (www, admin, api, staging, etc.) plus optional external wordlist
- **Response diffing** — Compares status, body hash, title, Location header, and length to find meaningful differences
- **Flexible input** — JSON file (`-j`) or single IP (`-i`); JSON supports `"port": 80`, `"port": "80/tcp"` (nmap-style)
- **Severity** — Marks findings as HIGH (2xx/3xx) or MEDIUM

## Requirements

- Python 3.8+
- `aiohttp>=3.8.0`

## Installation

### From source (recommended for dev)

```bash
git clone https://github.com/YOUR_USERNAME/FuzzMe.git
cd FuzzMe
pip install -r requirements.txt
# or install as package:
pip install .
```

### PyPI (when published)

```bash
pip install fuzzme
```

## Usage

### Input JSON format

Array of objects with `ip` and `ports`. Each port can be a number or string:

```json
[
  { "ip": "192.168.1.1", "ports": [{"port": 80}, {"port": "443/tcp"}] },
  { "ip": "10.0.0.5", "ports": [{"port": "8443"}] }
]
```

### Basic run (JSON input)

```bash
fuzzme -j scan.json -o results.json
```

### Single IP (no JSON)

```bash
# Scan one IP on default ports 80, 443, 8443
fuzzme -i 192.168.1.1 -o results.json

# Custom ports
fuzzme -i 10.0.0.5 -p 80,443 --word
```

### With optional wordlist

```bash
fuzzme -j scan.json -w wordlist/hosts.txt
fuzzme -i 192.168.1.1 --word
```

### All options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--json` | `-j` | Input JSON file (one of `-j` or `-i` required) | — |
| `--ip` | `-i` | Single IP to scan (one of `-j` or `-i` required) | — |
| `--ports` | `-p` | Comma-separated ports for `-i` (any 1–65535); if omitted with `-i`, uses 80,443,8443 | `80,443,8443` |
| `--output` | `-o` | Output JSON file (path; default: current directory) | `./enterprise_results.json` (in CWD) |
| `--wordlist` | `-w` | Path to host wordlist (one host per line) | — |
| `--word` | — | Use built-in wordlist shipped with FuzzMe (works from any directory; mutually exclusive with `-w`) | — |
| `--concurrency` | `-c` | Max concurrent HTTP requests (shared across targets) | `150` |
| `--max-targets` | — | Max targets (sessions) processed at once | `30` |
| `--timeout` | `-t` | Request total timeout (seconds) | `12` |
| `--connect-timeout` | — | Connect timeout (seconds); fail fast on dead hosts | `5` |
| `--verbose` | `-v` | Enable debug logging | — |
| `--no-banner` | — | Skip ASCII banner | — |

Defaults are tuned for high-throughput host discovery: many requests in parallel per target, multiple targets at once, and fast connect timeout to avoid blocking on unreachable hosts.

### After install via `pip install .`

```bash
# با وردلیست پیش‌فرض (از پوشهٔ جاری)
fuzzme -j scan.json --word

# با وردلیست دلخواه
fuzzme -j scan.json -w wordlist/hosts.txt -o results.json -c 150 --max-targets 30
```

## Output

Results are written as JSON: list of findings, each with `ip`, `port`, `host`, `severity`, `baseline`, and `new_response` (status, length, title, location, hash).

## License

MIT

## Contributing

Contributions are welcome. Open an issue or submit a pull request.
