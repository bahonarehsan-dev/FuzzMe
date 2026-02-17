"""SSL/TLS utilities for certificate inspection."""

import ssl
import socket
import logging
from typing import List, Set

logger = logging.getLogger(__name__)

SSL_CONNECT_TIMEOUT = 5


def extract_ssl_domains(ip: str, port: str) -> List[str]:
    """
    Connect to ip:port over TLS and extract all domain names from the certificate
    (subject CN and subjectAltName DNS).
    """
    domains: Set[str] = set()
    port_int = int(port)

    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, port_int), timeout=SSL_CONNECT_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()

                # subject: sequence of sequences of (oid, value) tuples
                for component in cert.get("subject", []):
                    for (oid, value) in component:
                        if oid == "commonName":
                            domains.add(value)

                # subjectAltName: (type, value) e.g. ('DNS', 'example.com')
                for entry in cert.get("subjectAltName", []):
                    if isinstance(entry, (list, tuple)) and len(entry) >= 2 and entry[0] == "DNS":
                        domains.add(entry[1])

    except ssl.SSLError as e:
        logger.debug("SSL error for %s:%s: %s", ip, port, e)
    except (socket.timeout, socket.error, OSError) as e:
        logger.debug("Connection error for %s:%s: %s", ip, port, e)
    except Exception as e:
        logger.warning("Unexpected error extracting SSL domains for %s:%s: %s", ip, port, e)

    return list(domains)
