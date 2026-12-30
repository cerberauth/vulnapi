package scan

import "sync"

// Default request budgets of the intrusive checks.
const (
	DefaultIntrusiveBudget          = 2000
	DefaultIntrusiveOperationBudget = 200
)

// RequestBudget caps the requests sent per operation and by the whole scan.
type RequestBudget struct {
	mu           sync.Mutex
	perOperation int
	left         int
	used         map[string]int
}

// NewRequestBudget returns a budget of total requests, perOperation of them at
// most on one operation. Zero or less means the default.
func NewRequestBudget(total int, perOperation int) *RequestBudget {
	if total <= 0 {
		total = DefaultIntrusiveBudget
	}
	if perOperation <= 0 {
		perOperation = DefaultIntrusiveOperationBudget
	}
	return &RequestBudget{left: total, perOperation: perOperation, used: map[string]int{}}
}

// Take reserves one request on operationID, and reports whether it can be
// sent.
func (b *RequestBudget) Take(operationID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.left <= 0 || b.used[operationID] >= b.perOperation {
		return false
	}
	b.left--
	b.used[operationID]++
	return true
}
