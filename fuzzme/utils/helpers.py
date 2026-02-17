"""General helper functions."""

import hashlib
import re
import logging

logger = logging.getLogger(__name__)


def sha256_hash(content: bytes) -> str:
    """Return SHA-256 hex digest of content."""
    return hashlib.sha256(content).hexdigest()


def extract_title(text: str) -> str:
    """Extract <title>...</title> from HTML text."""
    match = re.search(r"<title>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1).strip()
    return ""
