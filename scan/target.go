package scan

import (
	"slices"
	"strings"

	"github.com/cerberauth/vulnapi/internal/operation"
)

// reportTarget names what the operations belong to: the base URL of the API
// when they share a scheme and host, otherwise the list of the distinct
// scheme://host values.
func reportTarget(operations operation.Operations) string {
	var hosts []string
	var base []string
	for i, op := range operations {
		host := op.URL.Scheme + "://" + op.URL.Host
		if !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}

		segments := strings.Split(op.URL.EscapedPath(), "/")
		if i == 0 {
			base = segments
			continue
		}
		n := 0
		for n < len(base) && n < len(segments) && base[n] == segments[n] {
			n++
		}
		base = base[:n]
	}

	if len(hosts) > 1 {
		return strings.Join(hosts, ", ")
	}
	return hosts[0] + strings.Join(base, "/")
}
