package ledger

import (
	"errors"
	"sync"
)

var (
	ErrInvalidAmount     = errors.New("amount must be positive")
	ErrInvalidTxID       = errors.New("txID must not be empty")
	ErrAccountNotFound   = errors.New("account not found")
	ErrAccountExists     = errors.New("account already exists")
	ErrSameAccount       = errors.New("source and destination must differ")
	ErrDuplicateTx       = errors.New("duplicate transaction id")
	ErrInsufficientFunds = errors.New("insufficient balance")
)

// Ledger keeps account balances and processed transaction IDs behind one unified mutex
// so idempotency checks, balance checks, and state updates execute in one critical section.
type Ledger struct {
	mu       sync.Mutex
	accounts map[string]int64
	seenTx   map[string]struct{}
}

// NewLedger returns an initialized concurrent ledger.
func NewLedger() *Ledger {
	return &Ledger{
		accounts: make(map[string]int64),
		seenTx:   make(map[string]struct{}),
	}
}

// CreateAccount creates an account with a non-negative opening balance.
func (l *Ledger) CreateAccount(accountID string, initialBalance int64) error {
	if accountID == "" || initialBalance < 0 {
		return ErrInvalidAmount
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, exists := l.accounts[accountID]; exists {
		return ErrAccountExists
	}
	l.accounts[accountID] = initialBalance
	return nil
}

// Deposit credits accountID once per unique txID.
func (l *Ledger) Deposit(accountID, txID string, amount int64) error {
	if txID == "" {
		return ErrInvalidTxID
	}
	if amount <= 0 {
		return ErrInvalidAmount
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, seen := l.seenTx[txID]; seen {
		return ErrDuplicateTx
	}
	bal, ok := l.accounts[accountID]
	if !ok {
		return ErrAccountNotFound
	}

	l.accounts[accountID] = bal + amount
	l.seenTx[txID] = struct{}{}
	return nil
}

// Withdraw debits accountID atomically inside the same lock acquisition that checks
// idempotency and available balance.
func (l *Ledger) Withdraw(accountID, txID string, amount int64) error {
	if txID == "" {
		return ErrInvalidTxID
	}
	if amount <= 0 {
		return ErrInvalidAmount
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, seen := l.seenTx[txID]; seen {
		return ErrDuplicateTx
	}
	bal, ok := l.accounts[accountID]
	if !ok {
		return ErrAccountNotFound
	}
	if bal < amount {
		return ErrInsufficientFunds
	}

	l.accounts[accountID] = bal - amount
	l.seenTx[txID] = struct{}{}
	return nil
}

// Transfer moves funds from srcID to dstID and records txID under a single lock hold.
func (l *Ledger) Transfer(srcID, dstID, txID string, amount int64) error {
	if txID == "" {
		return ErrInvalidTxID
	}
	if amount <= 0 {
		return ErrInvalidAmount
	}
	if srcID == dstID {
		return ErrSameAccount
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, seen := l.seenTx[txID]; seen {
		return ErrDuplicateTx
	}
	srcBal, srcOK := l.accounts[srcID]
	if !srcOK {
		return ErrAccountNotFound
	}
	dstBal, dstOK := l.accounts[dstID]
	if !dstOK {
		return ErrAccountNotFound
	}
	if srcBal < amount {
		return ErrInsufficientFunds
	}

	l.accounts[srcID] = srcBal - amount
	l.accounts[dstID] = dstBal + amount
	l.seenTx[txID] = struct{}{}
	return nil
}

// Balance returns the current balance of accountID.
func (l *Ledger) Balance(accountID string) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	bal, ok := l.accounts[accountID]
	if !ok {
		return 0, ErrAccountNotFound
	}
	return bal, nil
}

// Snapshot returns a consistent copy of all account balances and total supply.
func (l *Ledger) Snapshot() (map[string]int64, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	copyMap := make(map[string]int64, len(l.accounts))
	var total int64
	for id, bal := range l.accounts {
		copyMap[id] = bal
		total += bal
	}
	return copyMap, total
}
