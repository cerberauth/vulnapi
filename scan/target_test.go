package scan

import (
	"net/http"
	"testing"

	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/stretchr/testify/assert"
)

func TestReportTarget(t *testing.T) {
	tests := map[string]struct {
		urls []string
		want string
	}{
		"single operation":   {[]string{"http://api.example.com/v1/users"}, "http://api.example.com/v1/users"},
		"common base":        {[]string{"http://api.example.com/v1/users", "http://api.example.com/v1/books/1"}, "http://api.example.com/v1"},
		"no common path":     {[]string{"http://api.example.com/users", "http://api.example.com/books"}, "http://api.example.com"},
		"several hosts":      {[]string{"http://a.example.com/v1", "https://b.example.com/v1", "http://a.example.com/v2"}, "http://a.example.com, https://b.example.com"},
		"root and sub paths": {[]string{"http://api.example.com/", "http://api.example.com/v1"}, "http://api.example.com"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var operations operation.Operations
			for _, url := range tt.urls {
				operations = append(operations, operation.MustNewOperation(http.MethodGet, url, nil, nil))
			}

			assert.Equal(t, tt.want, reportTarget(operations))
		})
	}
}
