package scenario

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCommonHostnamesIgnoreWildcardRecords(t *testing.T) {
	wildcard := []net.IP{net.ParseIP("192.0.2.1")}
	lookup := func(host string) ([]net.IP, error) {
		if host == "api.example.com" {
			return []net.IP{net.ParseIP("192.0.2.2")}, nil
		}
		return wildcard, nil
	}

	assert.Equal(t, []string{"api.example.com"}, searchByCommonHostnames("example.com", lookup))
}

func TestCommonHostnamesWithoutWildcardRecord(t *testing.T) {
	lookup := func(host string) ([]net.IP, error) {
		if strings.HasPrefix(host, "vulnapi-") || !strings.HasPrefix(host, "www.") {
			return nil, errors.New("no such host")
		}
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	}

	assert.Equal(t, []string{"www.example.com"}, searchByCommonHostnames("example.com", lookup))
}
