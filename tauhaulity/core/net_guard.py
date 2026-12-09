"""SSRF-resistant URL validation and bounded HTTP opening helpers."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import urllib.parse
import urllib.request
from collections.abc import Mapping
from email.message import Message
from typing import Final, IO

_SENSITIVE_REDIRECT_HEADERS: Final[frozenset[str]] = frozenset(
    {"authorization", "proxy-authorization", "cookie"}
)

_CGNAT_V4: Final[ipaddress.IPv4Network] = ipaddress.ip_network("100.64.0.0/10")
_LINK_LOCAL_V4: Final[ipaddress.IPv4Network] = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6: Final[ipaddress.IPv6Network] = ipaddress.ip_network("fe80::/10")
_ULA_V6: Final[ipaddress.IPv6Network] = ipaddress.ip_network("fc00::/7")
_NAT64_WELL_KNOWN_V6: Final[ipaddress.IPv6Network] = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_V6: Final[ipaddress.IPv6Network] = ipaddress.ip_network("64:ff9b:1::/48")


class UnsafeUrlError(ValueError):
    """Raised when a URL fails scheme, host, IP, or redirect validation."""


def _is_disallowed_addr(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> bool:
    """Return True when a parsed IPv4/IPv6 address belongs to a disallowed range."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_disallowed_addr(addr.ipv4_mapped, allow_loopback=allow_loopback)
        if addr.sixtofour is not None and _is_disallowed_addr(
            addr.sixtofour, allow_loopback=allow_loopback
        ):
            return True
        if addr.teredo is not None:
            server, client = addr.teredo
            if _is_disallowed_addr(server, allow_loopback=allow_loopback) or _is_disallowed_addr(
                client, allow_loopback=allow_loopback
            ):
                return True

    if addr.is_loopback:
        return not allow_loopback

    if (
        addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return True

    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _CGNAT_V4 or addr in _LINK_LOCAL_V4
    return (
        addr in _ULA_V6
        or addr in _LINK_LOCAL_V6
        or addr in _NAT64_WELL_KNOWN_V6
        or addr in _NAT64_LOCAL_V6
    )


def is_disallowed_ip(ip_str: str, *, allow_loopback: bool = False) -> bool:
    """Return True if an IP string is unparseable or resolves to a disallowed range.

    Handles scoped IPv6 identifiers (for example ``fe80::1%eth0``) and IPv4-mapped
    IPv6 addresses (for example ``::ffff:169.254.169.254``), failing closed on any
    parse error.
    """
    if not isinstance(ip_str, str):
        return True
    cleaned = ip_str.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.split("%", 1)[0].strip()
    if not cleaned:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    return _is_disallowed_addr(addr, allow_loopback=allow_loopback)


def _has_control_chars(text: str) -> bool:
    """Return True when text contains ASCII control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def validate_url(
    url: str,
    *,
    allow_http: bool = False,
    allow_loopback: bool = False,
    allowed_hosts: frozenset[str] | None = None,
) -> tuple[str, str]:
    """Validate URL scheme, host allowlist, and resolved IP addresses.

    Returns:
        A ``(scheme, host)`` tuple where both values are lowercased.

    Raises:
        UnsafeUrlError: If the scheme, hostname, port, allowlist, or any resolved
            IP address violates policy.
    """
    if not isinstance(url, str) or not url.strip():
        raise UnsafeUrlError("URL must be a non-empty string")
    if _has_control_chars(url):
        raise UnsafeUrlError("URL contains control characters")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise UnsafeUrlError(f"malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    permitted_schemes = {"http", "https"} if allow_http else {"https"}
    if scheme not in permitted_schemes:
        raise UnsafeUrlError(f"blocked URL scheme {scheme!r}")

    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrlError("URL userinfo credentials are not allowed")

    raw_host = parsed.hostname
    if not raw_host:
        raise UnsafeUrlError("URL has no hostname")
    if (
        raw_host != raw_host.strip()
        or any(ch.isspace() for ch in raw_host)
        or any(ch.isspace() for ch in parsed.netloc)
    ):
        raise UnsafeUrlError("URL hostname contains whitespace")
    if "%" in raw_host:
        raise UnsafeUrlError("URL hostname contains percent-encoding or zone identifier")
    host = raw_host.lower().rstrip(".")
    if not host or _has_control_chars(host):
        raise UnsafeUrlError("URL hostname is empty or invalid")

    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeUrlError(f"invalid URL port: {exc}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80

    if allowed_hosts is not None:
        normalized_allowed = frozenset(item.strip().lower().rstrip(".") for item in allowed_hosts)
        if host not in normalized_allowed:
            raise UnsafeUrlError(f"host {host!r} is not in allowed_hosts")

    # Reject literal disallowed IPs (including scoped IPv6) before DNS resolution.
    host_no_scope = host.split("%", 1)[0]
    try:
        ipaddress.ip_address(host_no_scope)
    except ValueError:
        pass
    else:
        if is_disallowed_ip(host, allow_loopback=allow_loopback):
            raise UnsafeUrlError(f"blocked disallowed IP literal {host!r}")

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeUrlError(f"DNS resolution failed for {host!r}: {exc}") from exc

    if not addr_infos:
        raise UnsafeUrlError(f"DNS resolution returned no addresses for {host!r}")

    for entry in addr_infos:
        sockaddr = entry[4]
        ip_text = str(sockaddr[0]) if sockaddr else ""
        if is_disallowed_ip(ip_text, allow_loopback=allow_loopback):
            raise UnsafeUrlError(f"blocked disallowed IP {ip_text!r} for host {host!r}")

    return scheme, host


def _origin_tuple(url: str) -> tuple[str, str, int]:
    """Return canonical ``(scheme, host, port)`` origin tuple for redirect comparison."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler enforcing redirect count limits and URL re-validation."""

    def __init__(
        self,
        *,
        max_redirects: int = 0,
        allow_http: bool = False,
        allow_loopback: bool = False,
        allowed_hosts: frozenset[str] | None = None,
    ) -> None:
        super().__init__()
        self._max_redirects = max(0, int(max_redirects))
        self._allow_http = bool(allow_http)
        self._allow_loopback = bool(allow_loopback)
        self._allowed_hosts = allowed_hosts
        self._redirect_count = 0

    @staticmethod
    def _close_response(fp: object) -> None:
        close = getattr(fp, "close", None)
        if callable(close):
            try:
                close()
            except OSError:
                pass

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> urllib.request.Request | None:
        """Count redirects, reject when disallowed/exceeded, and validate target URL."""
        if self._max_redirects == 0:
            self._close_response(fp)
            raise UnsafeUrlError(f"HTTP redirect {code} blocked (max_redirects=0)")
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            self._close_response(fp)
            raise UnsafeUrlError(
                f"HTTP redirect limit exceeded ({self._max_redirects})"
            )

        abs_newurl = urllib.parse.urljoin(req.full_url, newurl)
        try:
            validate_url(
                abs_newurl,
                allow_http=self._allow_http,
                allow_loopback=self._allow_loopback,
                allowed_hosts=self._allowed_hosts,
            )
        except UnsafeUrlError:
            self._close_response(fp)
            raise

        next_req = super().redirect_request(req, fp, code, msg, headers, abs_newurl)
        if next_req is not None and _origin_tuple(req.full_url) != _origin_tuple(abs_newurl):
            for hdr in list(next_req.headers):
                if hdr.lower() in _SENSITIVE_REDIRECT_HEADERS:
                    del next_req.headers[hdr]
            for hdr in list(next_req.unredirected_hdrs):
                if hdr.lower() in _SENSITIVE_REDIRECT_HEADERS:
                    del next_req.unredirected_hdrs[hdr]
        return next_req


def build_safe_request(
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    method: str | None = None,
    allow_http: bool = False,
    allow_loopback: bool = False,
    allowed_hosts: frozenset[str] | None = None,
) -> urllib.request.Request:
    """Validate ``url`` and construct a ``urllib.request.Request`` safely."""
    validate_url(
        url,
        allow_http=allow_http,
        allow_loopback=allow_loopback,
        allowed_hosts=allowed_hosts,
    )
    return urllib.request.Request(  # noqa: S310 - validated immediately above via validate_url
        url,
        data=data,
        headers=dict(headers) if headers else {},
        method=method,
    )


def safe_urlopen(
    request_or_url: str | urllib.request.Request,
    *,
    timeout: float = 5.0,
    allow_http: bool = False,
    allow_loopback: bool = False,
    allowed_hosts: frozenset[str] | None = None,
    max_redirects: int = 0,
) -> http.client.HTTPResponse:
    """Validate URL and open via a restricted, redirect-guarded ``OpenerDirector``.

    Explicitly disables environment proxies via ``ProxyHandler({})`` and omits
    ``FileHandler``, ``FTPHandler``, and ``DataHandler`` so only validated
    HTTP(S) transport and ``_SafeRedirectHandler`` can run.
    """
    if isinstance(request_or_url, urllib.request.Request):
        req = request_or_url
        target_url = req.full_url
        validate_url(
            target_url,
            allow_http=allow_http,
            allow_loopback=allow_loopback,
            allowed_hosts=allowed_hosts,
        )
    else:
        target_url = str(request_or_url)
        req = build_safe_request(
            target_url,
            allow_http=allow_http,
            allow_loopback=allow_loopback,
            allowed_hosts=allowed_hosts,
        )

    redirect_handler = _SafeRedirectHandler(
        max_redirects=max_redirects,
        allow_http=allow_http,
        allow_loopback=allow_loopback,
        allowed_hosts=allowed_hosts,
    )
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(urllib.request.UnknownHandler())
    if allow_http:
        opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(redirect_handler)
    return opener.open(req, timeout=timeout)
