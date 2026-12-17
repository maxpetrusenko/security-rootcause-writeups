# Go split-lock TOCTOU and double-spend race (CWE-362 and CWE-367)

## Root cause

Concurrent account processors often split validation and mutation across two separate lock acquisitions. A handler acquires `mu.RLock()` (or acquires and releases `mu.Lock()`) to verify `!seenTx[txID]` and `balance >= amount`, drops the lock while performing auxiliary checks, and then acquires `mu.Lock()` again to debit the account and write `seenTx[txID]`.

When 16 goroutines enter that window simultaneously with either the same `txID` or competing debits against one balance, multiple goroutines pass the read check before any writer updates the state. The write phase then commits every approved debit and produces negative balances alongside duplicate transaction execution.

## Why shallow fixes fail under `-race` and stress tests

1. Holding `RLock()` for the pre-check and `Lock()` for the debit leaves a TOCTOU gap between `RUnlock()` and `Lock()`. Even though Go's race detector does not report a memory data race when every access touches a mutex, concurrent callers still double-spend because the invariant does not hold across the unlocked gap.
2. Protecting `balance` with `atomic.Int64` while keeping `seenTx` behind a separate lock breaks cross-field atomicity. A caller can observe an updated balance without its matching `seenTx` entry (or vice versa), and concurrent map access outside a lock panics or fails `-race`.
3. Adding per-account mutexes without strict canonical lock ordering deadlocks whenever goroutine A transfers `acct-a -> acct-b` while goroutine B transfers `acct-b -> acct-a`.

## Verified defensive architecture

`ledger.go` places both `accounts` and `seenTx` under a single unified `sync.Mutex` (`l.mu`) and forbids releasing that mutex between validation and state mutation.

- `Withdraw` and `Transfer` check static input validity (`txID != ""`, `amount > 0`, `srcID != dstID`) first, then hold `l.mu.Lock()` across the entire state transition via `defer l.mu.Unlock()`.
- Inside that single critical section, the code verifies `txID` absence in `l.seenTx`, verifies account existence and `bal >= amount`, updates all affected balances, and records `l.seenTx[txID]` before unlocking.
- Failed operations (such as `ErrInsufficientFunds`) return without inserting `txID` into `l.seenTx`, while `Snapshot` reads all accounts under the same mutex so concurrent readers never observe partial mid-transfer totals.

## Verification

Run the Go race detector suite with test caching disabled.

```sh
go test -v -race -count=1 ./...
```

The 4 test functions in `ledger_test.go` exercise validation errors, 16-goroutine overdraft races, 16-goroutine duplicate `txID` races, and 16-goroutine bidirectional transfers checking total supply conservation and non-negative balances.
