package xxe_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
)

func TestCheck(t *testing.T) {
	injectiontest.Detects(t, "injection.xxe", injectiontest.Request{Method: "POST", Path: "/contact", Body: "<contact><name>bob</name><message>hi</message></contact>"})
}
