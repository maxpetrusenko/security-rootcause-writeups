"""SSRF guard with IPv4-mapped unwrapping, userinfo rejection, and per-hop IP pinning."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_ALLOWED_PORTS = frozenset({80, 443})

_BLOCKED_IPV4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_BLOCKED_IPV6_NETS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


class SSRFError(ValueError):
    """Raised when a URL, resolved address, or redirect target violates SSRF policy."""


@dataclass(frozen=True)
class PinnedTarget:
    scheme: str
    host: str
    port: int
    path_and_query: str
    pinned_ip: str
    resolved_ips: tuple[str, ...]


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes = b""


ResolverFn = Callable[[str, int], list[str]]
TransportFn = Callable[[PinnedTarget], HttpResponse]


def _unwrap_embedded_ip(addr: IpAddress) -> IpAddress:
    """Unwrap IPv4-mapped IPv6 addresses and inspect embedded transition IPv4s."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
    return addr


def _assert_public_address(addr: IpAddress) -> None:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            _assert_public_address(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            _assert_public_address(addr.sixtofour)
        if addr.teredo is not None:
            _assert_public_address(addr.teredo[0])
            _assert_public_address(addr.teredo[1])
        if any(addr in net for net in _BLOCKED_IPV6_NETS):
            raise SSRFError(f"blocked IPv6 range: {addr}")
    else:
        if any(addr in net for net in _BLOCKED_IPV4_NETS):
            raise SSRFError(f"blocked IPv4 range: {addr}")

    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise SSRFError(f"non-public address rejected: {addr}")


def validate_public_ip(ip_str: str) -> IpAddress:
    """Validate that an IP string resolves strictly to a globally routable unicast address."""
    raw = ip_str.strip()
    if not raw or "%" in raw:
        raise SSRFError("empty or zone-scoped IP address rejected")

    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise SSRFError(f"invalid IP address: {raw}") from exc

    unwrapped = _unwrap_embedded_ip(parsed)
    _assert_public_address(parsed)
    _assert_public_address(unwrapped)
    return unwrapped


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve all A/AAAA socket addresses for host without filtering."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for {host}") from exc

    ips: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_raw = sockaddr[0]
        if ip_raw not in ips:
            ips.append(ip_raw)
    return ips


def _has_control_or_space(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def resolve_and_pin_url(
    url: str,
    *,
    resolver: ResolverFn = default_resolver,
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
) -> PinnedTarget:
    """Validate URL syntax, reject userinfo/bad ports, resolve DNS, and pin validated IP."""
    if not url or _has_control_or_space(url):
        raise SSRFError("empty URL or control characters rejected")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFError(f"unsupported scheme: {parsed.scheme!r}")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SSRFError("userinfo in URL authority is forbidden")

    host = (parsed.hostname or "").strip().rstrip(".")
    if not host or "%" in host:
        raise SSRFError("missing or invalid hostname")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFError("invalid port in URL") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in allowed_ports:
        raise SSRFError(f"port {port} is not in allowlist")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        raw_ips = resolver(host, port)
    else:
        raw_ips = [host]
    if not raw_ips:
        raise SSRFError(f"no addresses resolved for {host}")

    validated_ips = tuple(str(validate_public_ip(ip)) for ip in raw_ips)
    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path

    return PinnedTarget(
        scheme=scheme,
        host=host,
        port=port,
        path_and_query=path_and_query,
        pinned_ip=validated_ips[0],
        resolved_ips=validated_ips,
    )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection whose socket connects to pinned_ip while TLS verifies original host."""

    def __init__(self, target: PinnedTarget, timeout: float) -> None:
        super().__init__(
            target.host,
            port=target.port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._pinned_ip = target.pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def pinned_stdlib_transport(target: PinnedTarget, timeout: float = 5.0) -> HttpResponse:
    """Execute one HTTP/HTTPS request directly against target.pinned_ip with Host preserved."""
    conn: http.client.HTTPConnection
    if target.scheme == "https":
        conn = _PinnedHTTPSConnection(target, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(target.pinned_ip, port=target.port, timeout=timeout)

    host_header = target.host
    if (target.scheme == "http" and target.port != 80) or (
        target.scheme == "https" and target.port != 443
    ):
        host_header = f"{target.host}:{target.port}"

    try:
        conn.request("GET", target.path_and_query, headers={"Host": host_header})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read()
        return HttpResponse(status=resp.status, headers=headers, body=body)
    finally:
        conn.close()


class SafeRedirectFetcher:
    """Fetch URLs with per-hop SSRF validation and pinned-IP connections."""

    def __init__(
        self,
        *,
        resolver: ResolverFn = default_resolver,
        transport: TransportFn = pinned_stdlib_transport,
        max_redirects: int = 3,
        allow_https_downgrade: bool = False,
        allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
    ) -> None:
        self._resolver = resolver
        self._transport = transport
        self._max_redirects = max_redirects
        self._allow_https_downgrade = allow_https_downgrade
        self._allowed_ports = allowed_ports

    def fetch(self, url: str) -> tuple[HttpResponse, list[PinnedTarget]]:
        current_url = url
        hops: list[PinnedTarget] = []

        for hop_idx in range(self._max_redirects + 1):
            pinned = resolve_and_pin_url(
                current_url,
                resolver=self._resolver,
                allowed_ports=self._allowed_ports,
            )
            if (
                not self._allow_https_downgrade
                and hops
                and hops[-1].scheme == "https"
                and pinned.scheme == "http"
            ):
                raise SSRFError("https to http redirect downgrade blocked")

            hops.append(pinned)
            response = self._transport(pinned)
            if response.status not in REDIRECT_STATUSES:
                return response, hops

            location = _get_header_case_insensitive(response.headers, "location")
            if not location:
                raise SSRFError("redirect response missing Location header")
            if hop_idx >= self._max_redirects:
                raise SSRFError(f"exceeded max redirects ({self._max_redirects})")

            base_url = f"{pinned.scheme}://{pinned.host}:{pinned.port}{pinned.path_and_query}"
            current_url = urljoin(base_url, location)

        raise SSRFError("unreachable redirect termination")


def _get_header_case_insensitive(headers: dict[str, str], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None
