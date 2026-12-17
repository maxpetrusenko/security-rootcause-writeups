![Modular root-cause verification blueprint](assets/hero.png)

# Six security fixes that compile cleanly and still fail verification

Most security regressions do not come from ignoring validation. They come from checking the wrong layer or splitting the check from the operation. Everything compiles, happy-path tests stay green, and the real bug survives under ASan, `-race`, or an odd input parser.

I put six of these patterns into standalone defensive modules in C, Go, and Python with tests that verify the failure boundaries directly.

## 1. Checking size after integer wrap

Adding `header_len + payload_len + 1` in `uint32_t` or unchecked `size_t` wraps past zero when `payload_len` sits near `SIZE_MAX`. A post-calculation cap check like `if (total > MAX_ALLOC)` passes because the wrapped sum is tiny.

`malloc(total)` hands back a small chunk and `memcpy` writes past the allocation. Checking `payload_len <= max_payload` before `tlv_checked_add`, then checking `declared_payload_len <= wire_len - TLV_HEADER_SIZE` by subtraction, eliminates both heap overflow and wire over-read under `-fsanitize=address,undefined`.

## 2. Clearing only the primary pointer

When a session object lives in a main table and an alias map, any handler that runs `free(slot->session)` and sets `slot->session = NULL` leaves the alias holding freed memory. If you switch from raw pointers to an integer slot index, you still hit ABA confusion once that slot is reused for a new tenant.

The fix replaces pointers with a `{slot, generation}` struct. `session_evict` scrubs and frees the heap payload, purges all matching entries in the alias table, and increments `generation` (retiring the slot at `UINT32_MAX`). Any stale handle fails with `SESSION_ERR_STALE`.

## 3. Split-lock checks under Go `-race`

Running `mu.RLock()` to verify `!seenTx[txID]` and `balance >= amount`, then releasing the read lock and taking `mu.Lock()` to write leaves an unprotected gap. Go's race detector stays silent because every access holds a lock, yet 16 goroutines racing on the same `txID` or balance still overdraft the account.

Moving `accounts` and `seenTx` behind one `sync.Mutex` across the entire read-check-write cycle closes the window. Under `go test -v -race -count=1 ./...` with 16 concurrent goroutines, duplicate `txID` retries resolve once and total supply stays exact.

## 4. Python SSRF pinning and `::ffff:` addresses

On Python 3.11.8, `ipaddress.ip_address("::ffff:127.0.0.1").is_loopback` returns `False`. So does `.is_link_local` on `::ffff:169.254.169.254`, and `.is_private` on CGNAT `100.64.0.1`. Unwrapping `ipv4_mapped` is still incomplete if you pass the original hostname string back to `urllib` because `urllib` runs a second DNS lookup after validation and skips re-checking `302` redirect targets.

`ssrf_guard.py` unwraps `ipv4_mapped`, `sixtofour`, and `teredo`, rejects userinfo (`@`), validates every returned DNS record, pins the socket directly to `pinned_ip` with `Host` and TLS `server_hostname` preserved, and re-runs validation on every redirect hop.

## 5. Tar prefix checks without `O_NOFOLLOW`

Checking `".." not in member.name` misses a tar entry that drops a symlink `sub -> /outside` followed by `sub/payload.txt`. Calling `abspath(target).startswith(dest)` misses `/tmp/extract_sibling` and ignores pre-existing symlinks sitting on disk inside `dest`.

`tar_guard.py` blocks every symlink, hardlink, FIFO, and device node, walks each relative directory component with `os.lstat`, verifies `os.path.commonpath` against `os.path.realpath(dest)`, and opens files with `os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW`.

## 6. Treating `shell=False` as safe for `git`

`subprocess.run(["git", "ls-remote", url], shell=False)` stops `/bin/sh` injection, yet `git` itself still reads `--upload-pack=cmd` as a flag. Even after adding `--`, strings like `ext::sh -c ...` invoke remote transport helpers unless the environment restricts protocols.

`git_guard.py` rejects leading `-` and `::` helper syntax, enforces `--` before URLs, refs, and destinations, sets `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`, and builds `GIT_ALLOW_PROTOCOL` dynamically from the caller's validated `allowed_schemes` allowlist.

All six modules run in one `uv run pytest -v` pass with zero external network calls.
