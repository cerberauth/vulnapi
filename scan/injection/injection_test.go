package injection_test

import (
	"net/http"
	"sync"
	"testing"

	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/injection/injectiontest"
	"github.com/cerberauth/vulnapi/test/stub"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ok(http.ResponseWriter, *http.Request) {}

func TestNothingIsSentUnlessAllowed(t *testing.T) {
	for name, tt := range map[string]struct {
		request injectiontest.Request
		options scan.ScanOptions
	}{
		"flag off":      {injectiontest.Request{Path: "/?q=a"}, scan.ScanOptions{AllowUnsafeMethods: true}},
		"unsafe method": {injectiontest.Request{Method: http.MethodPost, Path: "/?q=a"}, scan.ScanOptions{AllowIntrusive: true}},
		"no point":      {injectiontest.Request{Path: "/"}, scan.ScanOptions{AllowIntrusive: true}},
	} {
		t.Run(name, func(t *testing.T) {
			result := injectiontest.Run(t, "injection", ok, tt.request, tt.options)

			assert.Zero(t, result.Requests)
			assert.Zero(t, result.Coverage.Run)
			assert.Equal(t, 7, result.Coverage.Skipped)
		})
	}
}

func TestBudget(t *testing.T) {
	for name, options := range map[string]scan.ScanOptions{
		"per operation": {AllowIntrusive: true, IntrusiveOperationBudget: 3},
		"per scan":      {AllowIntrusive: true, IntrusiveBudget: 3},
	} {
		t.Run(name, func(t *testing.T) {
			result := injectiontest.Run(t, "injection.crlf", ok, injectiontest.Request{Path: "/?a=1&b=2&c=3&d=4"}, options)

			assert.Equal(t, int32(3), result.Requests, "the baseline and two points")
			assert.Equal(t, 1, result.Coverage.Skipped, "the truncated check is not reported as clean")
			assert.Zero(t, result.Coverage.Run)
		})
	}
}

// a database whose errors are hidden is only found through the conditions
func TestSQL_InAString(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") {
		case "alice", "alice' AND '1'='1":
			_, _ = w.Write([]byte(`["alice"]`))
		default:
			_, _ = w.Write([]byte("[]"))
		}
	}

	result := injectiontest.Run(t, "injection.sql", handler, injectiontest.Request{Path: "/?name=alice"}, scan.ScanOptions{AllowIntrusive: true})

	require.NotNil(t, result.Finding)
	assert.Equal(t, "alice' AND '1'='2", result.Finding.Extra["payload"])
}

func TestSQL_NeverWidensTheStatement(t *testing.T) {
	for _, value := range []string{"alice", "1"} {
		var mu sync.Mutex
		var values []string
		handler := func(_ http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			values = append(values, r.URL.Query().Get("q"))
		}

		injectiontest.Run(t, "injection.sql", handler, injectiontest.Request{Method: http.MethodDelete, Path: "/?q=" + value}, scan.ScanOptions{AllowIntrusive: true, AllowUnsafeMethods: true})

		assert.Greater(t, len(values), 2)
		for _, v := range values {
			assert.NotRegexp(t, `(?i)\bor\b|\|\||--|#|;`, v, "a DELETE would remove every row")
		}
	}
}

func TestSQL_AfterANumber(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1 AND 1=2" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		_, _ = w.Write([]byte(`[{"id":1}]`))
	}

	result := injectiontest.Run(t, "injection.sql", handler, injectiontest.Request{Path: "/?id=1"}, scan.ScanOptions{AllowIntrusive: true})

	assert.NotNil(t, result.Finding)
}

func TestSignatureAlreadyInTheBaseline(t *testing.T) {
	handler := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("LDAP: Bad search filter uid=0 gid=0"))
	}
	for _, id := range []string{"injection.ldap", "injection.command"} {
		result := injectiontest.Run(t, id, handler, injectiontest.Request{Path: "/?q=a"}, scan.ScanOptions{AllowIntrusive: true})

		assert.Nil(t, result.Finding, id)
		assert.Equal(t, int32(1), result.Requests, id)
	}
}

func TestHandlersCoverEveryCheck(t *testing.T) {
	assert.Len(t, stub.Handlers(true), 7)
}
