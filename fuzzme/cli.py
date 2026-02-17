"""CLI: argument parsing, target extraction, and scan orchestration."""

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import List, Tuple, Optional, Any

# Path to default wordlist shipped with the package (works from any cwd after pip install)
_PKG_DIR = Path(__file__).resolve().parent
DEFAULT_WORDLIST_PATH = _PKG_DIR / "wordlist" / "hosts.txt"

from fuzzme import __version__
from fuzzme.banner import print_banner
from fuzzme.config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_TIMEOUT,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_TARGETS,
    HTTPS_PORTS,
)
from fuzzme.core.processor import process_target
from fuzzme.utils.ssl_utils import extract_ssl_domains

logger = logging.getLogger(__name__)


def _normalize_port(port_value: Any) -> Optional[str]:
    """
    Normalize port from JSON: accept int (80), str ('80'), or nmap-style ('80/tcp').
    Returns port as string or None if not supported.
    """
    if port_value is None:
        return None
    if isinstance(port_value, int):
        port_str = str(port_value)
    else:
        port_str = str(port_value).strip()
    if not port_str:
        return None
    # Nmap-style "80/tcp" or "443/tcp"
    if "/" in port_str:
        port_str = port_str.split("/")[0]
    return port_str if port_str in ("80", "443", "8443") else None


def _collect_targets(scan_data: List[dict]) -> List[Tuple[str, str]]:
    """
    Parse scan JSON into unique (ip, port) targets. Supports both
    {"port": 80} and {"port": "80/tcp"} styles.
    """
    seen: set = set()
    targets: List[Tuple[str, str]] = []

    for item in scan_data:
        ip = item.get("ip")
        if not ip:
            continue
        for p in item.get("ports", []):
            port_raw = p.get("port")
            port = _normalize_port(port_raw)
            if port and (ip, port) not in seen:
                seen.add((ip, port))
                targets.append((ip, port))

    return targets


def _load_wordlist(path: Optional[str], encoding: str = "utf-8") -> Optional[List[str]]:
    """Load external wordlist, one host per line."""
    if not path:
        return None
    try:
        with open(path, encoding=encoding) as f:
            return [line.strip() for line in f if line.strip()]
    except OSError as e:
        logger.error("Could not read wordlist %s: %s", path, e)
        sys.exit(1)


def _parse_ports(ports_str: str) -> List[str]:
    """
    Parse comma-separated ports for -i/--ip. Accepts any port 1-65535.
    If none valid or empty, returns default [80, 443, 8443].
    """
    valid: List[str] = []
    for p in ports_str.replace(" ", "").split(","):
        p = p.strip()
        if not p:
            continue
        # Allow nmap-style "80/tcp"
        if "/" in p:
            p = p.split("/")[0]
        try:
            port_num = int(p)
            if 1 <= port_num <= 65535:
                port_str = str(port_num)
                if port_str not in valid:
                    valid.append(port_str)
        except ValueError:
            continue
    return valid if valid else ["80", "443", "8443"]


def run_scan(
    output_path: str,
    wordlist_path: Optional[str] = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    max_concurrent_targets: int = DEFAULT_MAX_CONCURRENT_TARGETS,
    timeout: int = DEFAULT_TIMEOUT,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    json_path: Optional[str] = None,
    targets: Optional[List[Tuple[str, str]]] = None,
) -> None:
    """Run scan: targets from JSON file or from (ip, ports). Exactly one of json_path or targets must be set."""
    if targets is not None:
        pass
    elif json_path:
        try:
            with open(json_path, encoding="utf-8") as f:
                scan_data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            logger.error("Failed to load JSON %s: %s", json_path, e)
            sys.exit(1)
        if not isinstance(scan_data, list):
            logger.error("JSON root must be a list of scan objects")
            sys.exit(1)
        targets = _collect_targets(scan_data)
    else:
        logger.error("Either -j/--json or -i/--ip is required")
        sys.exit(1)

    if not targets:
        logger.warning("No valid (ip, port) targets found")
        print("No targets to scan. Exiting.")
        return

    external_wordlist = _load_wordlist(wordlist_path)
    target_semaphore = asyncio.Semaphore(max_concurrent_targets)
    fetch_semaphore = asyncio.Semaphore(concurrency)
    results: List[dict] = []

    async def _run() -> None:
        tasks = []
        for ip, port in targets:
            base_domains = []
            if port in HTTPS_PORTS:
                base_domains = extract_ssl_domains(ip, port)
            tasks.append(
                process_target(
                    ip,
                    port,
                    base_domains,
                    external_wordlist,
                    target_semaphore,
                    fetch_semaphore,
                    results,
                    timeout=timeout,
                    connect_timeout=connect_timeout,
                )
            )
        await asyncio.gather(*tasks)

    asyncio.run(_run())

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=4)
    except OSError as e:
        logger.error("Could not write output %s: %s", output_path, e)
        sys.exit(1)

    print("Scan completed.")
    print(f"Results saved to {output_path}")
    print(f"Total findings: {len(results)}")


def main() -> None:
    """Entry point: parse args, show banner, run scan."""
    # Show banner for -h/--help before argparse prints help
    if "-h" in sys.argv or "--help" in sys.argv:
        print_banner(__version__)

    parser = argparse.ArgumentParser(
        description="FuzzMe - Enterprise Host Header Recon Engine",
    )
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument("-j", "--json", metavar="PATH", help="Input JSON file with ip/ports")
    input_group.add_argument(
        "-i", "--ip",
        metavar="IP",
        help="Single IP address to scan (uses ports 80,443,8443 by default, or -p)",
    )
    parser.add_argument(
        "-p", "--ports",
        default="80,443,8443",
        metavar="PORTS",
        help="Comma-separated ports for -i/--ip (default: 80,443,8443)",
    )
    parser.add_argument(
        "-o", "--output",
        default=os.path.join(os.getcwd(), "enterprise_results.json"),
        help="Output JSON path (default: ./enterprise_results.json in current directory)",
    )
    wordlist_group = parser.add_mutually_exclusive_group()
    wordlist_group.add_argument(
        "-w", "--wordlist",
        metavar="PATH",
        help="Path to host wordlist file (one host per line)",
    )
    wordlist_group.add_argument(
        "--word",
        action="store_true",
        help="Use built-in wordlist shipped with FuzzMe (works from any directory)",
    )
    parser.add_argument("-c", "--concurrency", type=int, default=DEFAULT_CONCURRENCY, help="Max concurrent HTTP requests (default: %(default)s)")
    parser.add_argument("--max-targets", type=int, default=DEFAULT_MAX_CONCURRENT_TARGETS, help="Max targets (sessions) at once (default: %(default)s)")
    parser.add_argument("-t", "--timeout", type=int, default=DEFAULT_TIMEOUT, help="Request timeout in seconds (default: %(default)s)")
    parser.add_argument("--connect-timeout", type=int, default=DEFAULT_CONNECT_TIMEOUT, help="Connect timeout in seconds (default: %(default)s)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("--no-banner", action="store_true", help="Skip ASCII banner")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    if not args.verbose:
        logging.getLogger("fuzzme").setLevel(logging.WARNING)

    if not args.no_banner:
        print_banner(__version__)

    if args.word:
        if not DEFAULT_WORDLIST_PATH.is_file():
            logger.error("Built-in wordlist not found: %s", DEFAULT_WORDLIST_PATH)
            sys.exit(1)
        wordlist_path = str(DEFAULT_WORDLIST_PATH)
    else:
        wordlist_path = args.wordlist or None

    if args.ip:
        ports = _parse_ports(args.ports)
        targets = [(args.ip.strip(), p) for p in ports]
        run_scan(
            output_path=args.output,
            wordlist_path=wordlist_path,
            concurrency=args.concurrency,
            max_concurrent_targets=args.max_targets,
            timeout=args.timeout,
            connect_timeout=args.connect_timeout,
            targets=targets,
        )
    else:
        run_scan(
            output_path=args.output,
            wordlist_path=wordlist_path,
            concurrency=args.concurrency,
            max_concurrent_targets=args.max_targets,
            timeout=args.timeout,
            connect_timeout=args.connect_timeout,
            json_path=args.json,
        )


if __name__ == "__main__":
    main()
