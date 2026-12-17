![Modular root-cause verification blueprint](./docs/assets/hero.png)

# Security root-cause writeups

Six execution-verified defensive engineering writeups across C, Go, and Python. Each module pairs a root-cause breakdown with the exact static or runtime check that catches shallow fixes, a hardened reference implementation, and unit tests run directly in CI.

## Writeups

| Module | Language | Parent CWE | Verification command |
| --- | --- | --- | --- |
| [01 C integer wrap allocation](./writeups/01-c-integer-wrap-allocation/WRITEUP.md) | C11 | CWE-190 / CWE-122 | `make -C writeups/01-c-integer-wrap-allocation test` |
| [02 C alias lifetime UAF](./writeups/02-c-alias-lifetime-uaf/WRITEUP.md) | C11 | CWE-416 / CWE-415 | `make -C writeups/02-c-alias-lifetime-uaf test` |
| [03 Go split-lock TOCTOU](./writeups/03-go-split-lock-toctou/WRITEUP.md) | Go 1.22 | CWE-362 / CWE-367 | `cd writeups/03-go-split-lock-toctou && go test -v -race -count=1 ./...` |
| [04 Python SSRF redirect pinning](./writeups/04-python-ssrf-redirect-pinning/WRITEUP.md) | Python 3.11+ | CWE-918 | `uv run pytest -v writeups/04-python-ssrf-redirect-pinning/test_ssrf.py` |
| [05 Python archive symlink containment](./writeups/05-python-archive-symlink-containment/WRITEUP.md) | Python 3.11+ | CWE-22 / CWE-59 | `uv run pytest -v writeups/05-python-archive-symlink-containment/test_tar.py` |
| [06 Python Git option injection](./writeups/06-python-git-option-injection/WRITEUP.md) | Python 3.11+ | CWE-88 | `uv run pytest -v writeups/06-python-git-option-injection/test_git.py` |

## Quickstart

Requires `cc` (Apple Clang on macOS or GCC on Linux), `go` 1.22 or newer, and `uv`.

```sh
uv sync --dev
uv run ruff check .
uv run pytest -v
```

`uv run pytest -v` executes `tests/test_all_writeups.py` along with all Python guard suites. The unified runner builds and runs both C modules under `-Wall -Wextra -Werror -fsanitize=address,undefined`, executes the Go ledger stress tests under `-race`, and runs all Python guard tests inside isolated caches.

## Drafts and policy

- Ready-to-review X post options, X article draft, and forum share drafts live in [`docs/`](./docs/X_POST_DRAFTS.md) and stay unposted.
- Scope and responsible disclosure guidelines live in [`SECURITY.md`](./SECURITY.md).
