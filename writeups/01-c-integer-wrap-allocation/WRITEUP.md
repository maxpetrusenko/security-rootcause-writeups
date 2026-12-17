# C integer wrap before heap allocation (CWE-190 to CWE-122)

## Root cause

Network decoders frequently allocate a buffer by summing a fixed header size, an attacker-controlled length field, and a trailing NUL byte (`total = header_len + payload_len + 1`) or multiplying `count * elem_size + header_len`. When that arithmetic runs in 32-bit `uint32_t` or wraps past `SIZE_MAX`, the sum produces a small positive number. `malloc(total)` returns a tiny heap allocation, and the subsequent `memcpy(buf + header_len, src, payload_len)` writes far beyond the allocated chunk.

A second error sits right next to the first. If `total` stays within bounds yet the parser copies `payload_len` bytes from `wire` without verifying `payload_len <= wire_len - header_len`, `memcpy` reads past the end of a short input slice.

## Why shallow fixes fail under checks

1. Checking `if (total > MAX_ALLOC)` after computing `total = header_len + payload_len + 1` fails when `header_len + payload_len + 1` wraps modulo $2^{32}$ or $2^{64}$ to a small value like `16`, because `16 <= MAX_ALLOC` evaluates true.
2. Checking `if ((int)total < 0)` relies on signed integer overflow undefined behavior. Under `-O2`, Clang and GCC assume signed arithmetic never wraps and can eliminate the check completely, while values that wrap cleanly back into positive range pass anyway.
3. Checking `payload_len + header_len > wire_len` introduces a second addition overflow when `payload_len` approaches `SIZE_MAX`. Under `-fsanitize=address,undefined`, any over-copy or wrap trips immediately on real edge lengths.

## Verified defensive architecture

`tlv_guard.h` and `tlv_guard.c` enforce four invariants in strict order before touching the heap or copying wire bytes.

- All size math executes in `size_t` through `tlv_checked_add` and `tlv_checked_mul` using pre-operation `SIZE_MAX` comparisons (`a > SIZE_MAX - b` and `a > SIZE_MAX / b`) with zero compiler-specific extensions and zero signed overflow.
- `tlv_decode_checked_frame` validates `wire_len >= TLV_HEADER_SIZE` first and compares `declared_payload_len > wire_len - TLV_HEADER_SIZE` by subtraction so the frame-length check itself cannot wrap.
- `tlv_compute_frame_alloc` checks `payload_len <= max_payload` before performing checked addition for header and trailer bytes, and rejects `total == 0` so zero-byte `malloc` ambiguity is avoided.
- `tlv_compute_batch_alloc` checks `elem_size > 0`, runs `tlv_checked_mul(elem_count, elem_size, &array_bytes)`, adds `header_len` via `tlv_checked_add`, and rejects any result above `max_total`.

## Verification

Run the AddressSanitizer and UndefinedBehaviorSanitizer suite from this directory.

```sh
make clean && make test
```

The 9 unit tests in `test_tlv.c` exercise `SIZE_MAX` addition and multiplication boundaries, high-cap wrap rejection, payload cap enforcement, wire truncation via subtraction, zero-length payload allocation, and `NULL` pointer guards under `-Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11`.
