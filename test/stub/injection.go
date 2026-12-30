// Package stub holds the vulnerable and safe handlers the injection checks are
// tested against.
package stub

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Handlers returns, by check ID, a handler vulnerable to the injection the
// check detects, or its safe counterpart.
func Handlers(vulnerable bool) map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"injection.open_redirect": openRedirect(vulnerable),
		"injection.crlf":          crlf(vulnerable),
		"injection.sql":           sql(vulnerable),
		"injection.command":       command(vulnerable),
		"injection.xxe":           xxe(vulnerable),
		"injection.ldap":          parserError(vulnerable, ")(", "LDAP: Bad search filter"),
		"injection.xpath":         parserError(vulnerable, "'", "XPath error: expression has an invalid token"),
	}
}

// redirectHost is the host the open redirect check asks to be sent to.
const redirectHost = "vulnapi-redirect.example"

// openRedirect follows ?next= to another host only when vulnerable. The target
// is a constant, so that the handler is not an open redirect itself.
func openRedirect(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := "/"
		if vulnerable && strings.Contains(r.URL.Query().Get("next"), redirectHost) {
			target = "https://" + redirectHost + "/"
		}
		http.Redirect(w, r, target, http.StatusFound)
	}
}

// crlf writes ?lang= into a header, byte for byte when vulnerable.
func crlf(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := r.URL.Query().Get("lang")
		if !vulnerable {
			w.Header().Set("X-Language", lang)
			return
		}
		// net/http would remove the line breaks: write on the connection
		conn, buffer, err := http.NewResponseController(w).Hijack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		fmt.Fprintf(buffer, "HTTP/1.1 200 OK\r\nX-Language: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", lang)
		_ = buffer.Flush()
	}
}

var users = []string{"alice", "bob"}

// sql looks ?name= up, concatenated into a statement when vulnerable.
func sql(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		found := []string{}
		switch {
		case vulnerable && strings.HasSuffix(name, "' AND '1'='2"):
			name = ""
		case vulnerable && strings.HasSuffix(name, "' AND '1'='1"):
			name = strings.TrimSuffix(name, "' AND '1'='1")
		case vulnerable && strings.Count(name, "'")%2 == 1:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"SQL logic error: unrecognized token: (1)"}`)
			return
		}
		for _, user := range users {
			if user == name {
				found = append(found, user)
			}
		}
		_ = json.NewEncoder(w).Encode(found)
	}
}

// command pings ?host=, through a shell when vulnerable.
func command(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		fmt.Fprintf(w, "PING %s\n", host) //nolint:gosec // test handler
		if vulnerable && strings.ContainsAny(host, ";|$") {
			_, _ = io.WriteString(w, "uid=1000(app) gid=1000(app)\n")
		}
	}
}

// xxe answers with the content of the file an external entity names when
// vulnerable, and refuses a DOCTYPE when safe. The content is a constant, so
// that the handler echoes nothing of the request.
func xxe(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		document := string(body)
		switch {
		case !strings.Contains(document, "<!DOCTYPE"):
			_, _ = io.WriteString(w, "<received/>")
		case !vulnerable:
			w.WriteHeader(http.StatusBadRequest)
		case strings.Contains(document, `SYSTEM "file:///etc/passwd"`) && strings.Contains(document, "&vulnapi;"):
			_, _ = io.WriteString(w, "<received>root:x:0:0:root:/root:/bin/sh</received>")
		}
	}
}

// parserError answers the error of a parser when ?q= breaks its syntax.
func parserError(vulnerable bool, breaking string, message string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if vulnerable && strings.Contains(q, breaking) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, message)
			return
		}
		// a safe API may still echo what it was given
		fmt.Fprintf(w, "no result for %s", q) //nolint:gosec // test handler
	}
}
