package server

import (
	"bytes"
	"net/url"
	"strings"
)

const redacted = "[REDACTED]"

// redact removes credential from what is sent to a client. Jobs choose where
// the credential goes, and the target may echo it, so the evidence redaction
// of reports cannot be relied on: clients use credentials without seeing them.
func redact(content []byte, credential string) []byte {
	if credential == "" {
		return content
	}
	_, token, ok := strings.Cut(credential, " ")
	if !ok {
		token = credential
	}
	for _, secret := range []string{credential, token, url.QueryEscape(token), url.PathEscape(token)} {
		content = bytes.ReplaceAll(content, []byte(secret), []byte(redacted))
	}
	return content
}
