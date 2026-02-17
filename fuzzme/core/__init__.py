"""Core logic for host header fuzzing."""

from .fetcher import fetch
from .candidates import generate_candidates
from .processor import process_target

__all__ = ["fetch", "generate_candidates", "process_target"]
