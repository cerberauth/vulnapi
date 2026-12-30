package injectiontest_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
)

func TestDetects(t *testing.T) {
	injectiontest.Detects(t, "injection.crlf", injectiontest.Request{Path: "/locale?lang=fr"})
}
