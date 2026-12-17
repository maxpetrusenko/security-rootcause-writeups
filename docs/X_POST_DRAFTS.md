# X post drafts

Held unposted. Attach `docs/assets/hero.png` when posting.

## Option 1

Put 6 security fixes under real runtime checks.

`ipaddress.is_loopback` misses `::ffff:127.0.0.1` on Python 3.11. `shell=False` still lets `git` parse `--upload-pack=`. `RLock` then `Lock` still double-spends.

Verified under ASan, UBSan, `-race`, and pytest.

## Option 2

Most security patches look right until you turn on the right checker.

15 C tests under ASan+UBSan, 4 Go `-race` tests at 16 goroutines, 52 Python guard checks across SSRF pinning, tar `O_NOFOLLOW`, and `GIT_ALLOW_PROTOCOL`.

Open source MIT, zero exploit payloads.

## Option 3

Six bugs where the shallow patch still ships broken.

Checking `total > MAX` after `size_t` wraps. Clearing only the primary pointer while aliases stay live.

Built a repo with runnable root-cause writeups and verification suites for all six.
