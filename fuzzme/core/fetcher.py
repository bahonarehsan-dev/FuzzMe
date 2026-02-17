"""HTTP fetch logic with Host header support."""

import asyncio
import logging
from typing import Optional

import aiohttp

from fuzzme.utils.helpers import sha256_hash, extract_title
from fuzzme.config import DEFAULT_TIMEOUT, DEFAULT_CONNECT_TIMEOUT

logger = logging.getLogger(__name__)


async def fetch(
    session: aiohttp.ClientSession,
    url: str,
    host: str,
    timeout: int = DEFAULT_TIMEOUT,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
) -> Optional[dict]:
    """
    Fetch URL with a custom Host header. Returns response metadata or None on failure.
    """
    headers = {"Host": host}
    try:
        timeout_ctx = aiohttp.ClientTimeout(total=timeout, connect=connect_timeout)
        async with session.get(
            url, headers=headers, allow_redirects=False, timeout=timeout_ctx
        ) as response:
            body = await response.read()
            text = body.decode(errors="ignore")
            return {
                "status": response.status,
                "length": len(body),
                "title": extract_title(text),
                "location": response.headers.get("Location"),
                "hash": sha256_hash(body),
            }
    except asyncio.TimeoutError:
        logger.debug("Timeout fetching %s with Host: %s", url, host)
        return None
    except aiohttp.ClientError as e:
        logger.debug("Client error for %s Host %s: %s", url, host, e)
        return None
    except Exception as e:
        logger.warning("Unexpected error fetching %s Host %s: %s", url, host, e)
        return None
