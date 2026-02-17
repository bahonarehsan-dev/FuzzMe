"""ASCII banner for FuzzMe."""

BANNER = r"""
╔════════════════════════════════════════════════════════════════════╗
║                                                                    ║
║     _____  _   _  _____  _____  __  __  _____                      ║
║    |  ___|| | | ||__  / |__  / |  \/  || ____|                     ║
║    | |_   | | | |  / /    / /  | |\/| ||  _|                       ║
║    |  _|  | |_| | / /    / /   | |  | || |___                      ║
║    |_|     \___/ /____| /____| |_|  |_||_____|                     ║
║                                                                    ║
║    Enterprise Host Header Recon Engine                             ║
║    Virtual host discovery via Host header fuzzing                  ║
║                                                                    ║
╚════════════════════════════════════════════════════════════════════╝
"""


def print_banner(version: str = "") -> None:
    """Print the ASCII banner, optionally with version."""
    print(BANNER)
    if version:
        print(f"  version {version}\n")
