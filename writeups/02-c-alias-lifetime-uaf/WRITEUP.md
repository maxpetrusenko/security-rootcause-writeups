# C alias lifetime and use-after-free on eviction (CWE-416 and CWE-415)

## Root cause

Session registries and connection pools often store a raw `session_t *` pointer in two places, such as a primary slot array and a secondary timer, connection, or alias lookup table. When an eviction handler calls `free(slot->session)` and nulls only the primary pointer (`slot->session = NULL`), every secondary alias retains the freed address. Dereferencing that stale alias reads freed heap memory (CWE-416), and calling `free` through a second alias triggers a double free (CWE-415).

If the allocator returns that same heap chunk to a newly created session before the stale alias runs, the old alias silently operates on live data belonging to a different user or tenant.

## Why shallow fixes fail under checks

1. Clearing only the primary slot pointer misses any cached pointer held by callbacks, timers, or secondary lookup maps.
2. Replacing raw pointers with a bare integer array index `uint32_t slot` creates an ABA vulnerability. Once slot `0` is evicted and reallocated to a new session, an older handle `slot = 0` still passes bounds validation and resolves to the new tenant.
3. Relying solely on manual reference counting breaks whenever a forced administrative eviction must invalidate live aliases immediately or when an error path skips a release call. Under AddressSanitizer, a missed alias path triggers `heap-use-after-free` or `attempting double-free` on the freed heap payload.

## Verified defensive architecture

`session_guard.h` and `session_guard.c` replace raw pointers with opaque generation-tagged handles and table-managed alias invalidation.

- Callers never receive `session_slot_t *` or heap pointers with mutable ownership. Creation returns `session_handle_t { uint32_t slot; uint32_t generation; }`, and lookups expose only read-only snapshots.
- Every slot starts at `generation = 1` (`0` is permanently invalid). On `session_evict`, the registry scrubs the heap-allocated `subject` string, calls `free`, sets `subject = NULL`, marks `active = false`, and increments `generation`. If `generation` reaches `UINT32_MAX`, the slot sets `retired = true` instead of wrapping back to `1`.
- Secondary aliases store `(slot, generation)` pairs rather than raw pointers. `session_evict` calls `purge_aliases_for_slot` to clear every alias matching `(handle.slot, old_generation)`, and any caller holding a copied `session_handle_t` fails lookup with `SESSION_ERR_STALE`.
- Reallocating slot `0` advances the slot to `generation + 1`, so older handles and cached alias copies still fail with `SESSION_ERR_STALE` instead of reading the replacement session.

## Verification

Run the AddressSanitizer and UndefinedBehaviorSanitizer suite from this directory.

```sh
make clean && make test
```

The 6 unit tests in `test_session.c` verify alias binding, full alias invalidation on eviction, double-evict safety, ABA slot reuse rejection, generation saturation retirement, capacity limits, and clean heap teardown under `-Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11`.
