package scan_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
)

func TestRequestBudget(t *testing.T) {
	budget := scan.NewRequestBudget(3, 2)

	assert.True(t, budget.Take("a"))
	assert.True(t, budget.Take("a"))
	assert.False(t, budget.Take("a"), "operation budget")
	assert.True(t, budget.Take("b"))
	assert.False(t, budget.Take("c"), "scan budget")

	assert.True(t, scan.NewRequestBudget(0, 0).Take("a"), "defaults")
}
