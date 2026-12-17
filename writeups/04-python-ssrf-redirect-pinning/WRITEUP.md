# Python SSRF bypasses via IPv4-mapped IPv6, redirects, and DNS rebinding (CWE-918)

## Root cause

Outbound URL fetchers frequently validate `urlparse(url).hostname` once before handing the original URL string to an HTTP client. That separation leaves four gaps between validation and the TCP connection.

1. IPv4-mapped IPv6 literals such as `::ffff:127.0.0.1` and `::ffff:169.254.169.254` resolve on dual-stack hosts to loopback or link-local metadata endpoints.
2. Userinfo authority segments like `https://allowed.example@127.0.0.1/` confuse prefix or hostname regex checks while directing the HTTP client to `127.0.0.1`.
3. Passing the original hostname string into `urllib` or `requests` triggers a second DNS lookup after validation and enables DNS rebinding between check time and socket `connect()`.
4. Allowing automatic HTTP redirect handling lets a public endpoint return a `302` with `Location` pointing at `http://169.254.169.254/` or an internal host without re-running address checks.

## Why shallow fixes fail on Python 3.11

Testing Python 3.11.8 directly demonstrates why naive `ipaddress` checks miss real targets.

- `ipaddress.ip_address("::ffff:127.0.0.1").is_loopback` returns `False` on Python 3.11.8 unless `addr.ipv4_mapped` is unwrapped first.
- `ipaddress.ip_address("::ffff:169.254.169.254").is_link_local` also returns `False` on Python 3.11.8 without unwrapping `ipv4_mapped`.
- `ipaddress.ip_address("100.64.0.1").is_private` returns `False` on Python 3.11.8, so RFC 6598 CGNAT addresses stay exposed unless `is_global` and explicit CIDR deny lists are both checked.

Validating only the first A record also breaks when DNS returns one public IP alongside a private IPv4/IPv6 record.

## Verified defensive architecture

`ssrf_guard.py` couples validation directly to the transport connection so the verified IP is the exact IP connected to on every hop.

- `validate_public_ip` rejects zone identifiers (`%`), unwraps `ipv4_mapped`, inspects `sixtofour` and `teredo` inner IPv4 addresses, rejects any CIDR inside blocked IPv4/IPv6 ranges (`100.64.0.0/10`, `169.254.0.0/16`, `127.0.0.0/8`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`, and others), and requires `is_global`.
- `resolve_and_pin_url` permits only `http` and `https`, rejects control bytes, whitespace, `username`/`password` or `@` in `netloc`, and non-allowlisted ports. It resolves all DNS records, validates every returned IP, and returns a `PinnedTarget` carrying `pinned_ip`.
- `pinned_stdlib_transport` opens the TCP socket directly to `target.pinned_ip`, passes `Host` and TLS `server_hostname=target.host`, and skips any second DNS lookup.
- `SafeRedirectFetcher` disables implicit redirects, resolves relative `Location` headers with `urljoin`, blocks `https` to `http` downgrades by default, bounds hop count, and re-runs `resolve_and_pin_url` on every hop.

## Verification

Run the unit tests directly with `pytest`.

```sh
uv run pytest -v writeups/04-python-ssrf-redirect-pinning/test_ssrf.py
```

The test suite covers 25 parameterized and unit checks verifying private/CGNAT/mapped/transition IP rejection, userinfo/port/scheme blocks, split-DNS rejection, DNS rebinding pinning, redirect target validation, downgrade blocking, and redirect loop bounds.
