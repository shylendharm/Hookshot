import asyncio
import ipaddress
import socket
from urllib.parse import urlparse

from app.core.config import get_settings

_FORBIDDEN_PROD_HOST_EXACT = frozenset({"localhost", "localhost.localdomain"})
_FORBIDDEN_PROD_HOST_SUFFIXES = (".internal", ".local", ".localhost")
_METADATA_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.goog"})


def _is_forbidden_private_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if an IP belongs to loopback, private, link-local, or reserved space."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _check_resolved_ips(hostname: str, port: int) -> None:
    """Resolve DNS records and block any private/loopback/metadata destination IP."""
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        # Offline environments or transient DNS hiccups are handled safely at delivery/HTTP connect.
        return

    for _family, _socktype, _proto, _canonname, sockaddr in addr_infos:
        raw_ip = sockaddr[0].split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_forbidden_private_ip(resolved_ip):
            raise ValueError("Resolved target IP address is private or forbidden in production")


def validate_webhook_url(raw_url: str) -> str:
    """Validate scheme, credentials, host, literal IP, and DNS SSRF safety for webhook URLs."""
    url = raw_url.strip()
    if not url or len(url) > 2048:
        raise ValueError("URL must be between 1 and 2048 characters")

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must be a valid http or https URL with a hostname")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Webhook URLs must not contain embedded credentials")

    hostname = parsed.hostname.lower().rstrip(".")
    if hostname in _METADATA_HOSTNAMES:
        raise ValueError("Cloud metadata hosts are forbidden")

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None and (ip_obj.is_link_local or ip_obj.is_unspecified):
        raise ValueError("Link-local or unspecified IP addresses are forbidden")

    if get_settings().APP_ENV == "production":
        if parsed.scheme != "https":
            raise ValueError("Production webhook URLs must use https")
        if hostname in _FORBIDDEN_PROD_HOST_EXACT or hostname.endswith(
            _FORBIDDEN_PROD_HOST_SUFFIXES
        ):
            raise ValueError("Private or localhost URLs are forbidden in production")
        if ip_obj is not None:
            if _is_forbidden_private_ip(ip_obj):
                raise ValueError("Private or loopback IP addresses are forbidden in production")
        else:
            _check_resolved_ips(hostname, parsed.port or 443)

    return url


async def assert_safe_delivery_url(url: str) -> None:
    """Run non-blocking production SSRF/DNS validation right before outbound HTTP dispatch."""
    if get_settings().APP_ENV != "production":
        return
    await asyncio.to_thread(validate_webhook_url, url)