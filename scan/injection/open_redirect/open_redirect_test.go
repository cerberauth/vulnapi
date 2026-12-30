package openredirect_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
)

func TestCheck(t *testing.T) {
	injectiontest.Detects(t, "injection.open_redirect", injectiontest.Request{Path: "/login?next=/home"})
}
