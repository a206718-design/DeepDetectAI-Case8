"""Flaw 4 Remediation (CWE-78 / CWE-918): Safe Remote Media URL Fetcher."""

from __future__ import annotations

import ipaddress
import socket
import subprocess
from typing import Callable, List
from urllib.parse import urlparse

FORBIDDEN_SHELL_CHARS = {";", "&", "|", "$", "`", "\n", "\r", ">", "<"}
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "169.254.169.254"}


class UnsafeUrlError(Exception):
    """Raised when a URL contains shell metacharacters, invalid schemes, or non-public IPs."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = 400


def _is_non_public_ip(ip_str: str) -> bool:
    """Block private, loopback, link-local (IMDS), multicast, reserved, and IPv4-mapped non-public IPs."""
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_remote_media_url(
    raw_url: str,
    resolver: Callable[[str], List[str]] | None = None,
) -> str:
    """Validate that raw_url is a clean HTTPS URL resolving strictly to public IP addresses.

    Note for production deployments:
    Pair application-level DNS checks with connection-time IP pinning (or an egress proxy)
    to defend against DNS rebinding TOCTOU races, and enforce cloud IMDSv2 hop-limit=1.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise UnsafeUrlError("URL must be a non-empty string.")

    url = raw_url.strip()
    if any(ch in url for ch in FORBIDDEN_SHELL_CHARS) or "\x00" in url:
        raise UnsafeUrlError("Shell metacharacters are forbidden in URLs.")

    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeUrlError("Only HTTPS URLs are allowed for remote media verification.")
    if parsed.username or parsed.password:
        raise UnsafeUrlError("Embedded credentials in URLs are prohibited.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or hostname in BLOCKED_HOSTNAMES:
        raise UnsafeUrlError(f"Blocked or missing target hostname: '{hostname}'.")

    # Direct IP literal validation (supports IPv4, IPv6, and IPv4-mapped IPv6)
    try:
        if _is_non_public_ip(hostname):
            raise UnsafeUrlError(f"Blocked non-public target IP: {hostname}.")
        return url
    except ValueError:
        pass

    # DNS resolution check (reject if any resolved address is non-public)
    lookup = resolver or (lambda h: [info[4][0] for info in socket.getaddrinfo(h, 443)])
    try:
        resolved_ips = lookup(hostname)
    except OSError as exc:
        raise UnsafeUrlError(f"Unable to resolve hostname '{hostname}'.") from exc

    if not resolved_ips:
        raise UnsafeUrlError(f"No DNS records resolved for '{hostname}'.")

    for ip_addr in resolved_ips:
        if _is_non_public_ip(ip_addr):
            raise UnsafeUrlError(f"Hostname '{hostname}' resolved to restricted IP {ip_addr}.")

    return url


def extract_video_frame_safe(
    raw_url: str,
    output_path: str,
    resolver: Callable[[str], List[str]] | None = None,
    dry_run: bool = False,
) -> List[str]:
    """Validate URL and invoke FFmpeg via argv list with shell=False (never os.system)."""
    if not isinstance(output_path, str) or not output_path or output_path.startswith("-") or "\x00" in output_path:
        raise UnsafeUrlError("Invalid output path.")

    safe_url = validate_remote_media_url(raw_url, resolver=resolver)
    cmd = [
        "ffmpeg",
        "-nostdin",
        "-loglevel",
        "error",
        "-i",
        safe_url,
        "-frames:v",
        "1",
        output_path,
    ]
    if not dry_run:
        subprocess.run(cmd, shell=False, check=True, timeout=15)
    return cmd
