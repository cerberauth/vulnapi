package command_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
)

func TestCheck(t *testing.T) {
	injectiontest.Detects(t, "injection.command", injectiontest.Request{Path: "/ping?host=example.com"})
}
