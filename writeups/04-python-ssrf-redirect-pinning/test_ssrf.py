"""Unit tests for SSRF IP unwrapping, userinfo rejection, DNS pinning, and redirects."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from ssrf_guard import (  # noqa: E402
    HttpResponse,
    PinnedTarget,
    SafeRedirectFetcher,
    SSRFError,
    resolve_and_pin_url,
    validate_public_ip,
)


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.20.30.40",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "fe80::1%lo0",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "2002:7f00:0001::",
    ],
)
def test_validate_public_ip_rejects_private_mapped_and_transition_ranges(bad_ip: str) -> None:
    with pytest.raises(SSRFError):
        validate_public_ip(bad_ip)


def test_validate_public_ip_accepts_public_unicast() -> None:
    assert str(validate_public_ip("93.184.216.34")) == "93.184.216.34"
    assert str(validate_public_ip("2606:2800:220:1:248:1893:25c8:1946")) == (
        "2606:2800:220:1:248:1893:25c8:1946"
    )


def test_userinfo_scheme_and_port_rejected() -> None:
    def dummy_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    for bad_url in [
        "https://public.example@127.0.0.1/status",
        "https://user:pass@example.com/status",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://example.com:8443/hook",
        "https://example.com/a\nb",
    ]:
        with pytest.raises(SSRFError):
            resolve_and_pin_url(bad_url, resolver=dummy_resolver)


def test_mixed_public_and_private_dns_records_rejected() -> None:
    def split_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.8"]

    with pytest.raises(SSRFError):
        resolve_and_pin_url("https://dual.example.test/webhook", resolver=split_resolver)


def test_dns_rebinding_prevented_by_returning_pinned_ip_to_transport() -> None:
    dns_answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    seen_targets: list[PinnedTarget] = []

    def rebinding_resolver(_host: str, _port: int) -> list[str]:
        return next(dns_answers)

    def mock_transport(target: PinnedTarget) -> HttpResponse:
        seen_targets.append(target)
        return HttpResponse(status=200, headers={}, body=b"ok")

    fetcher = SafeRedirectFetcher(resolver=rebinding_resolver, transport=mock_transport)
    resp, hops = fetcher.fetch("https://rebind.example.test/data")

    assert resp.status == 200
    assert len(hops) == 1
    # Transport receives exact pinned IP from validated lookup without re-resolving DNS.
    assert seen_targets[0].pinned_ip == "93.184.216.34"
    assert seen_targets[0].host == "rebind.example.test"


@pytest.mark.parametrize(
    "redirect_location",
    [
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.internal/latest/meta-data/",
    ],
)
def test_redirect_to_metadata_or_private_ip_is_blocked(redirect_location: str) -> None:
    dns_map = {
        "public.example.test": ["93.184.216.34"],
        "metadata.internal": ["169.254.169.254"],
    }

    def fake_resolver(host: str, _port: int) -> list[str]:
        return dns_map[host]

    def fake_transport(target: PinnedTarget) -> HttpResponse:
        if target.host == "public.example.test":
            return HttpResponse(
                status=302,
                headers={"Location": redirect_location},
            )
        raise AssertionError("transport must not connect to blocked redirect target")

    fetcher = SafeRedirectFetcher(
        resolver=fake_resolver,
        transport=fake_transport,
        allow_https_downgrade=True,
    )
    with pytest.raises(SSRFError):
        fetcher.fetch("https://public.example.test/start")


def test_valid_public_redirect_chain_pins_each_hop_and_blocks_downgrade() -> None:
    dns_map = {
        "a.example.test": ["93.184.216.34"],
        "b.example.test": ["151.101.1.69"],
    }

    def fake_resolver(host: str, _port: int) -> list[str]:
        return dns_map[host]

    def ok_transport(target: PinnedTarget) -> HttpResponse:
        if target.host == "a.example.test":
            return HttpResponse(status=301, headers={"Location": "https://b.example.test/final"})
        return HttpResponse(status=200, headers={}, body=b"done")

    fetcher = SafeRedirectFetcher(resolver=fake_resolver, transport=ok_transport)
    resp, hops = fetcher.fetch("https://a.example.test/init")
    assert resp.status == 200
    assert [h.pinned_ip for h in hops] == ["93.184.216.34", "151.101.1.69"]

    def downgrade_transport(target: PinnedTarget) -> HttpResponse:
        return HttpResponse(status=302, headers={"Location": "http://b.example.test/plain"})

    strict_fetcher = SafeRedirectFetcher(resolver=fake_resolver, transport=downgrade_transport)
    with pytest.raises(SSRFError):
        strict_fetcher.fetch("https://a.example.test/init")


def test_redirect_loop_terminates_at_max_redirects() -> None:
    def fake_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    def loop_transport(_target: PinnedTarget) -> HttpResponse:
        return HttpResponse(status=302, headers={"Location": "/next"})

    fetcher = SafeRedirectFetcher(
        resolver=fake_resolver,
        transport=loop_transport,
        max_redirects=2,
    )
    with pytest.raises(SSRFError):
        fetcher.fetch("https://loop.example.test/start")
