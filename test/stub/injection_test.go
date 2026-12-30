package stub_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cerberauth/vulnapi/test/stub"
	"github.com/stretchr/testify/assert"
)

// the checks are tested against these handlers: make sure that the safe ones
// stay safe
func TestSafeHandlers(t *testing.T) {
	payloads := []string{"//evil.example/", "a\r\nX-Injected: 1", "' OR '1'='1", ";id", `*)(`, `"`}
	for id, handler := range stub.Handlers(false) {
		for _, payload := range payloads {
			req := httptest.NewRequest(http.MethodGet, "/", strings.NewReader(payload))
			q := req.URL.Query()
			for _, name := range []string{"next", "lang", "name", "host", "q"} {
				q.Set(name, payload)
			}
			req.URL.RawQuery = q.Encode()
			recorder := httptest.NewRecorder()

			handler(recorder, req)

			assert.Empty(t, recorder.Header().Get("X-Injected"), id)
			assert.NotContains(t, recorder.Header().Get("Location"), "evil", id)
			assert.NotContains(t, recorder.Body.String(), "uid=", id)
			assert.NotContains(t, recorder.Body.String(), "root:", id)
		}
	}
}

func TestVulnerableHandlers(t *testing.T) {
	handlers := stub.Handlers(true)
	for id, payload := range map[string]string{
		"injection.command": ";id",
		"injection.ldap":    ")(",
		"injection.xpath":   "'",
		"injection.sql":     "alice' AND '1'='1",
	} {
		recorder := httptest.NewRecorder()
		q := url.Values{"host": {payload}, "q": {payload}, "name": {payload}}

		handlers[id](recorder, httptest.NewRequest(http.MethodGet, "/?"+q.Encode(), nil))

		assert.Regexp(t, "uid=|LDAP|XPath|alice", recorder.Body.String(), id)
	}

	recorder := httptest.NewRecorder()
	handlers["injection.open_redirect"](recorder, httptest.NewRequest(http.MethodGet, "/?next=//vulnapi-redirect.example/", nil))
	assert.Equal(t, "https://vulnapi-redirect.example/", recorder.Header().Get("Location"))

	recorder = httptest.NewRecorder()
	document := `<!DOCTYPE contact [<!ENTITY vulnapi SYSTEM "file:///etc/passwd">]><contact><name>&vulnapi;</name></contact>`
	handlers["injection.xxe"](recorder, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(document)))
	assert.Contains(t, recorder.Body.String(), "root:")
}
