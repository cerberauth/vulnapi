package scenario

import (
	"net/http"
	"testing"
)

// FuzzDetectSecurityScheme checks that no header or cookie given to scan curl
// breaks the detection of its credential.
func FuzzDetectSecurityScheme(f *testing.F) {
	for _, value := range []string{
		"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
		"Bearer ", "bearer token", "Basic dXNlcjpwYXNz", "Basic !!!", "Basic ", "Token abc", "eyJ.eyJ.", "",
	} {
		f.Add("Authorization", value, "session")
		f.Add("X-Api-Key", value, "")
		f.Add("", value, "token")
	}

	f.Fuzz(func(t *testing.T, header string, value string, cookie string) {
		headers := http.Header{}
		headers.Set(header, value)
		var cookies []*http.Cookie
		if cookie != "" {
			cookies = []*http.Cookie{{Name: cookie, Value: value}}
		}

		scheme, err := detectSecurityScheme(headers, cookies)
		if err == nil && scheme != nil {
			scheme.GetHeaders()
			scheme.GetCookies()
			scheme.GetQueryParams()
		}
	})
}
