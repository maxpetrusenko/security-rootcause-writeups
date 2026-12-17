# Forum and community share drafts

Held unposted.

## Show HN draft

### Post title

Six execution-verified security root-cause writeups in C, Go, and Python

### Body

I put together a small defensive repo with six bug classes where the common patch compiles cleanly, passes happy-path tests, and still breaks under real checks.

The six modules cover checked `size_t` math under C11 ASan/UBSan, generation-tagged handle tables vs raw-pointer alias UAF, split-lock TOCTOU vs unified mutexes under `go test -v -race` with 16 goroutines, Python 3.11 SSRF (`ipv4_mapped`, `100.64.0.0/10` CGNAT, userinfo rejection, and per-hop IP pinning), tar extraction with `realpath`/`commonpath`/`O_NOFOLLOW`, and Git option injection plus dynamic `GIT_ALLOW_PROTOCOL` under `shell=False`.

One detail that caught me when verifying on Python 3.11.8 is that `ipaddress.ip_address("::ffff:127.0.0.1").is_loopback` returns `False` unless you unwrap `.ipv4_mapped` first, and `.is_private` returns `False` on `100.64.0.1`. Everything runs locally with `uv run pytest -v` and zero external network calls or exploit payloads.

## r/netsec draft

### Post title

Six defensive writeups comparing shallow patches against ASan, Go `-race`, and Python pinning checks

### Body

Built a MIT-licensed repo pairing root-cause notes with working guards and tests across C, Go, and Python. Each directory holds the failure analysis (`WRITEUP.md`), the defensive implementation, and tests verified under `-Wall -Wextra -Werror -fsanitize=address,undefined`, `go test -v -race -count=1 ./...`, and `pytest`.

Writeups included in the repository

- `01-c-integer-wrap-allocation` checks `size_t` bounds before addition/multiplication and validates wire truncation by subtraction.
- `02-c-alias-lifetime-uaf` replaces dual raw pointers with generation-tagged handles, full alias purging on eviction, and saturation retirement against ABA reuse.
- `03-go-split-lock-toctou` shows why `RLock()` then `Lock()` passes `-race` while still failing double-spend invariants under 16 concurrent goroutines.
- `04-python-ssrf-redirect-pinning` unwraps `ipv4_mapped`, rejects `@` userinfo, pins TCP/TLS sockets to validated IPs, and validates every redirect hop.
- `05-python-archive-symlink-containment` rejects links and special files, walks relative parents with `lstat`, and opens regular files with `O_EXCL | O_NOFOLLOW`.
- `06-python-git-option-injection` enforces `--` before user inputs under `shell=False`, blocks `ext::`/`fd::` helpers, and derives `GIT_ALLOW_PROTOCOL` from `allowed_schemes`.

No weaponized inputs or external targets, just defensive reference code and regression tests.

## AppSec community note

If you review patches for SSRF, tar extraction, or Git subprocess wrappers, `tests/test_all_writeups.py` in this repo runs C ASan/UBSan builds, Go `-race` tests, and Python unit checks from one command (`uv run pytest -v`). Useful as a checklist for catching patches that pass basic unit tests while leaving parser or race gaps open.
