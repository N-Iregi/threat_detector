"""Input validation helpers shared by the CLI and the HTTP server."""

import ipaddress
import re

HASH_PATTERNS = {
    "md5": r"[a-fA-F0-9]{32}",
    "sha1": r"[a-fA-F0-9]{40}",
    "sha256": r"[a-fA-F0-9]{64}",
}

DOMAIN_REGEX = (
    r"(?=.{1,253}$)"
    r"(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})"
)
URL_REGEX = r"(https?|ftp)://[^\s/$.?#].[^\s]*"


def hash_validity(file_hash, hash_type=None):
    """Return True if file_hash is a valid hash.

    With hash_type ("md5", "sha1" or "sha256") only that type is accepted;
    without it, any of the three is.
    """
    if not isinstance(file_hash, str):
        return False
    if hash_type is None:
        patterns = list(HASH_PATTERNS.values())
    else:
        pattern = HASH_PATTERNS.get(hash_type.lower())
        patterns = [pattern] if pattern else []
    return any(re.fullmatch(pattern, file_hash) for pattern in patterns)


def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def valid_ip_port(value):
    """IPv4 address plus port, e.g. 203.0.113.5:443 (ThreatFox's ip:port)."""
    host, sep, port = str(value).rpartition(":")
    if not sep or not port.isdigit() or not 1 <= int(port) <= 65535:
        return False
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def valid_domain(domain):
    return isinstance(domain, str) and bool(re.fullmatch(DOMAIN_REGEX, domain))


def valid_url(url):
    return isinstance(url, str) and bool(re.fullmatch(URL_REGEX, url))
