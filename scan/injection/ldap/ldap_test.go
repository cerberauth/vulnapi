package ldap_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
)

func TestCheck(t *testing.T) {
	injectiontest.Detects(t, "injection.ldap", injectiontest.Request{Path: "/search?q=alice"})
}
