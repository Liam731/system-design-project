from urllib.parse import urlparse, urlunparse

MAX_URL_LENGTH = 2048

BLOCKED_DOMAINS = {
    "evil.com",
    "malware.example.com",
    "phishing.example.com",
}


def is_blocked_domain(hostname: str | None) -> bool:
    if hostname is None:
        return True
    return hostname.lower() in BLOCKED_DOMAINS


def validate_url(url: str) -> str:
    """Format check, normalization, and blocklist validation."""
    url = url.strip()
    if not url:
        raise ValueError("URL is required")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL exceeds max length")

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme")
    if is_blocked_domain(parsed.hostname):
        raise ValueError("URL is on blocklist")

    scheme = "https"
    hostname = parsed.hostname.lower()
    netloc = hostname
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"

    path = parsed.path.rstrip("/")
    return urlunparse(
        (
            scheme,
            netloc,
            path,
            "",
            parsed.query,
            parsed.fragment,
        )
    )
