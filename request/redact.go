package request

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const redacted = "[REDACTED]"

// minSecretLength keeps short values from blanking unrelated text.
const minSecretLength = 4

var (
	jwtPattern = regexp.MustCompile(`eyJ[\w-]*\.[\w-]*\.[\w-]*`)

	// loggedHeaders are the only headers logged with their value.
	loggedHeaders = []string{
		"Accept", "Access-Control-Allow-Credentials", "Access-Control-Allow-Origin", "Allow", "Content-Length",
		"Content-Type", "Location", "Origin", "Retry-After", "Server", "User-Agent", "Www-Authenticate",
	}

	// sensitiveNames are the headers, cookies and parameters always redacted.
	sensitiveNames = []string{
		"access_token", "api_key", "apikey", "authorization", "client_secret", "cookie", "id_token", "key",
		"password", "proxy-authorization", "refresh_token", "secret", "set-cookie", "token", "x-api-key",
	}
)

// Redactor removes credentials from what is logged: the values of the headers
// and parameters carrying them, any secret it is told about and JWTs.
type Redactor struct {
	mu      sync.RWMutex
	names   []string
	secrets []string
}

// NewRedactor returns a redactor knowing the usual names of credentials.
func NewRedactor() *Redactor {
	return &Redactor{names: slices.Clone(sensitiveNames)}
}

// AddName redacts the values of the header, cookie or parameter name.
func (r *Redactor) AddName(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name = strings.ToLower(name); name != "" && !slices.Contains(r.names, name) {
		r.names = append(r.names, name)
	}
}

// AddSecret redacts every occurrence of secret.
func (r *Redactor) AddSecret(secret string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(secret) >= minSecretLength && !slices.Contains(r.secrets, secret) {
		r.secrets = append(r.secrets, secret)
	}
}

func (r *Redactor) isSensitive(name string) bool {
	return slices.Contains(r.names, strings.ToLower(name))
}

// String redacts the secrets, JWTs and sensitive name=value or "name":"value"
// pairs of s.
func (r *Redactor) String(s string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// longest first, so that a secret containing another is fully removed
	secrets := slices.Clone(r.secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, redacted)
		s = strings.ReplaceAll(s, url.QueryEscape(secret), redacted)
	}
	s = jwtPattern.ReplaceAllString(s, redacted)

	quoted := make([]string, len(r.names))
	for i, name := range r.names {
		quoted[i] = regexp.QuoteMeta(name)
	}
	names := strings.Join(quoted, "|")
	json := regexp.MustCompile(`(?i)("(?:` + names + `)"\s*:\s*")(?:[^"\\]|\\.)*(")`)
	s = json.ReplaceAllString(s, "${1}"+redacted+"${2}")
	form := regexp.MustCompile(`(?i)((?:^|[?&;])(?:` + names + `)=)[^&#;\s"]+`)
	return form.ReplaceAllString(s, "${1}"+redacted)
}

// URL redacts the password and sensitive parameters of u.
func (r *Redactor) URL(u *url.URL) string {
	return r.String(u.Redacted())
}

// Headers returns the headers worth logging, redacted: the usual ones with
// their value, the sensitive ones only to tell they were there.
func (r *Redactor) Headers(header http.Header) map[string]string {
	logged := map[string]string{}
	for name, values := range header {
		r.mu.RLock()
		sensitive := r.isSensitive(name)
		r.mu.RUnlock()
		switch {
		case sensitive:
			logged[name] = redacted
		case slices.Contains(loggedHeaders, http.CanonicalHeaderKey(name)):
			logged[name] = r.String(strings.Join(values, ", "))
		}
	}
	return logged
}
