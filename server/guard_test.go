package server

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAllowedTargets(t *testing.T) {
	targets := []string{"api.example.com", "staging.example.com:8443", "*.test.example.com", "*oops.com"}
	for target, expected := range map[string]bool{
		"https://api.example.com/v1":         true,
		"http://API.example.com:8080":        true,
		"https://staging.example.com:8443":   true,
		"https://staging.example.com":        false,
		"https://a.test.example.com":         true,
		"https://test.example.com":           false,
		"https://api.example.com.evil.net":   false,
		"https://evil-api.example.com":       false,
		"https://eviloops.com":               false,
		"file://api.example.com/etc/passwd":  false,
		"https://api.example.com@evil.net/x": false,
	} {
		u, err := url.Parse(target)
		assert.NoError(t, err)
		assert.Equal(t, expected, allowed(targets, u), target)
	}
}
