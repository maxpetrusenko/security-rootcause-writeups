package ledger

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestWithdrawAndValidationErrors(t *testing.T) {
	l := NewLedger()
	if err := l.CreateAccount("alice", 500); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	if err := l.Withdraw("alice", "", 100); !errors.Is(err, ErrInvalidTxID) {
		t.Fatalf("expected ErrInvalidTxID, got %v", err)
	}
	if err := l.Withdraw("alice", "tx-neg", -10); !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("expected ErrInvalidAmount, got %v", err)
	}
	if err := l.Withdraw("missing", "tx-miss", 10); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("expected ErrAccountNotFound, got %v", err)
	}
	if err := l.Withdraw("alice", "tx-over", 600); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected ErrInsufficientFunds, got %v", err)
	}

	if err := l.Withdraw("alice", "tx-1", 200); err != nil {
		t.Fatalf("Withdraw failed: %v", err)
	}
	// Rejected overdraft tx-over must not mark tx-over as consumed.
	if err := l.Deposit("alice", "tx-over", 50); err != nil {
		t.Fatalf("Deposit after failed overdraft failed: %v", err)
	}

	bal, err := l.Balance("alice")
	if err != nil {
		t.Fatalf("Balance failed: %v", err)
	}
	if bal != 350 {
		t.Fatalf("expected balance 350, got %d", bal)
	}
}

func TestConcurrentWithdraw16GoroutinesNonNegative(t *testing.T) {
	const workers = 16
	const initialBalance int64 = 1000
	const debitAmount int64 = 100

	l := NewLedger()
	if err := l.CreateAccount("treasury", initialBalance); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var succeeded atomic.Int64
	var rejected atomic.Int64

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start

			txID := fmt.Sprintf("withdraw-%02d", id)
			err := l.Withdraw("treasury", txID, debitAmount)
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrInsufficientFunds) {
				rejected.Add(1)
			} else {
				t.Errorf("unexpected error from worker %d: %v", id, err)
				return
			}

			bal, balErr := l.Balance("treasury")
			if balErr != nil {
				t.Errorf("Balance failed: %v", balErr)
				return
			}
			if bal < 0 {
				t.Errorf("observed negative balance: %d", bal)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != 10 || rejected.Load() != 6 {
		t.Fatalf("expected 10 succeeded and 6 rejected, got %d and %d", succeeded.Load(), rejected.Load())
	}

	finalBal, err := l.Balance("treasury")
	if err != nil {
		t.Fatalf("final Balance failed: %v", err)
	}
	if finalBal != 0 {
		t.Fatalf("expected final balance 0, got %d", finalBal)
	}
}

func TestConcurrentDuplicateTxID16Goroutines(t *testing.T) {
	const workers = 16
	const initialBalance int64 = 1000
	const debitAmount int64 = 250

	l := NewLedger()
	if err := l.CreateAccount("merchant", initialBalance); err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var succeeded atomic.Int64
	var duplicates atomic.Int64

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start

			err := l.Withdraw("merchant", "tx-idempotent-001", debitAmount)
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrDuplicateTx) {
				duplicates.Add(1)
			} else {
				t.Errorf("unexpected error in worker %d: %v", id, err)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 execution for duplicate txID, got %d", succeeded.Load())
	}
	if duplicates.Load() != workers-1 {
		t.Fatalf("expected %d duplicate rejections, got %d", workers-1, duplicates.Load())
	}

	bal, err := l.Balance("merchant")
	if err != nil {
		t.Fatalf("Balance failed: %v", err)
	}
	if bal != initialBalance-debitAmount {
		t.Fatalf("expected balance %d, got %d", initialBalance-debitAmount, bal)
	}
}

func TestConcurrentBidirectionalTransfers16GoroutinesSupplyInvariant(t *testing.T) {
	const workers = 16
	const rounds = 25
	const initialA int64 = 2000
	const initialB int64 = 2000
	const expectedTotal = initialA + initialB

	l := NewLedger()
	if err := l.CreateAccount("acct-a", initialA); err != nil {
		t.Fatalf("CreateAccount A failed: %v", err)
	}
	if err := l.CreateAccount("acct-b", initialB); err != nil {
		t.Fatalf("CreateAccount B failed: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			<-start

			for r := 0; r < rounds; r++ {
				src, dst := "acct-a", "acct-b"
				if workerID%2 == 1 {
					src, dst = "acct-b", "acct-a"
				}
				// Even workers share txID pairs to stress duplicate rejection concurrently.
				txID := fmt.Sprintf("xfer-pair-%d-%d", workerID/2, r)
				err := l.Transfer(src, dst, txID, 150)
				if err != nil && !errors.Is(err, ErrDuplicateTx) && !errors.Is(err, ErrInsufficientFunds) {
					t.Errorf("unexpected Transfer error: %v", err)
					return
				}

				snap, total := l.Snapshot()
				if total != expectedTotal {
					t.Errorf("supply mismatch: got %d want %d", total, expectedTotal)
					return
				}
				if snap["acct-a"] < 0 || snap["acct-b"] < 0 {
					t.Errorf("negative balance in snapshot: %+v", snap)
					return
				}
			}
		}(w)
	}

	close(start)
	wg.Wait()

	snap, total := l.Snapshot()
	if total != expectedTotal {
		t.Fatalf("final supply mismatch: got %d want %d", total, expectedTotal)
	}
	if snap["acct-a"] < 0 || snap["acct-b"] < 0 {
		t.Fatalf("final negative balance: %+v", snap)
	}
}
