package sql_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
)

func TestCheck(t *testing.T) {
	injectiontest.Detects(t, "injection.sql", injectiontest.Request{Path: "/users?name=alice"})
}
