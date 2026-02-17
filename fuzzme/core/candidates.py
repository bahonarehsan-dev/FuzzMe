"""Candidate hostname generation for fuzzing."""

from typing import List, Optional, Set

from fuzzme.config import COMMON_SUBDOMAINS


def generate_candidates(
    base_domains: List[str],
    external_wordlist: Optional[List[str]] = None,
) -> List[str]:
    """
    Build list of candidate hostnames: base domains plus subdomain prefixes
    from built-in list and optional external wordlist.
    """
    candidates: Set[str] = set()

    for domain in base_domains:
        candidates.add(domain)
        for sub in COMMON_SUBDOMAINS:
            candidates.add(f"{sub}.{domain}")

    if external_wordlist:
        candidates.update(external_wordlist)

    return list(candidates)
