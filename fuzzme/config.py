"""Configuration and constants for FuzzMe."""

# Default request timeout (seconds)
DEFAULT_TIMEOUT = 12

# Default max concurrent HTTP requests (shared across all targets)
DEFAULT_CONCURRENCY = 150

# Max targets processed at once (limits open sessions/connections)
DEFAULT_MAX_CONCURRENT_TARGETS = 30

# Connector: max connections per host (per target session)
CONNECTOR_LIMIT_PER_HOST = 100

# Connect timeout (fail fast on unreachable hosts)
DEFAULT_CONNECT_TIMEOUT = 5

# Length difference threshold to consider response as different
LENGTH_DIFF_THRESHOLD = 200

# HTTP ports that use TLS
HTTPS_PORTS = ("443", "8443")

# Built-in subdomain wordlist
COMMON_SUBDOMAINS = [
    "www", "admin", "api", "dev", "staging", "test", "beta", "mail",
    "webmail", "cpanel", "panel", "dashboard", "app", "portal",
    "auth", "account", "login", "db", "data", "cdn", "static",
    "img", "internal", "intranet", "gateway", "proxy",
    "shop", "store", "blog", "news", "crm", "erp",
    "support", "help", "m", "mobile", "secure", "vpn",
]

# Success status codes for severity
HIGH_SEVERITY_STATUSES = (200, 301, 302, 307)
