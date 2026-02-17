"""Target processing: baseline fetch, candidate fuzzing, diff detection."""

import asyncio
import ssl
from typing import List, Optional

import aiohttp

from fuzzme.config import (
    HTTPS_PORTS,
    LENGTH_DIFF_THRESHOLD,
    HIGH_SEVERITY_STATUSES,
    DEFAULT_TIMEOUT,
    DEFAULT_CONNECT_TIMEOUT,
    CONNECTOR_LIMIT_PER_HOST,
)
from fuzzme.core.fetcher import fetch
from fuzzme.core.candidates import generate_candidates
from fuzzme.utils.ssl_utils import extract_ssl_domains


def _make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _fetch_candidate(
    session: aiohttp.ClientSession,
    url: str,
    candidate: str,
    fetch_semaphore: asyncio.Semaphore,
    timeout: int,
    connect_timeout: int,
) -> tuple:
    """Fetch one candidate; semaphore limits global concurrency. Returns (candidate, data)."""
    async with fetch_semaphore:
        data = await fetch(
            session, url, candidate, timeout=timeout, connect_timeout=connect_timeout
        )
    return (candidate, data)


async def process_target(
    ip: str,
    port: str,
    base_domains: List[str],
    external_wordlist: Optional[List[str]],
    target_semaphore: asyncio.Semaphore,
    fetch_semaphore: asyncio.Semaphore,
    results: List[dict],
    timeout: int = DEFAULT_TIMEOUT,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    """
    For one (ip, port): get baseline with Host=IP, then probe all candidates
    in parallel (respecting fetch_semaphore). Append to results when response differs.
    """
    scheme = "https" if port in HTTPS_PORTS else "http"
    url = f"{scheme}://{ip}:{port}/"
    ssl_ctx = _make_ssl_context()

    async with target_semaphore:
        connector = aiohttp.TCPConnector(
            ssl=ssl_ctx,
            limit=CONNECTOR_LIMIT_PER_HOST,
            limit_per_host=CONNECTOR_LIMIT_PER_HOST,
        )
        async with aiohttp.ClientSession(connector=connector) as session:
            baseline = await fetch(
                session, url, ip, timeout=timeout, connect_timeout=connect_timeout
            )
            if not baseline:
                return

            candidates = generate_candidates(base_domains, external_wordlist)
            if not candidates:
                return

            tasks = [
                _fetch_candidate(
                    session, url, c, fetch_semaphore, timeout, connect_timeout
                )
                for c in candidates
            ]
            completed = await asyncio.gather(*tasks, return_exceptions=True)

    for item in completed:
        if isinstance(item, BaseException):
            continue
        candidate, data = item
        if not data:
            continue
        if (
            data["status"] != baseline["status"]
            or data["hash"] != baseline["hash"]
            or data["title"] != baseline["title"]
            or data["location"] != baseline["location"]
            or abs(data["length"] - baseline["length"]) > LENGTH_DIFF_THRESHOLD
        ):
            severity = (
                "HIGH"
                if data["status"] in HIGH_SEVERITY_STATUSES
                else "MEDIUM"
            )
            results.append({
                "ip": ip,
                "port": port,
                "host": candidate,
                "severity": severity,
                "baseline": baseline,
                "new_response": data,
            })
