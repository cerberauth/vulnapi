# Contributing to VulnAPI

## Set up

You need the Go version declared in `go.mod`, [golangci-lint](https://golangci-lint.run/welcome/install/) and, to scan the vulnerable targets, Docker.

```bash
git clone https://github.com/cerberauth/vulnapi.git
cd vulnapi
go build ./...
go test -race ./...
golangci-lint run ./...
go run . scan curl http://localhost:8080
```

### Targets to scan

```bash
# the VAmPI vulnerable API
docker run --rm -p 5000:5000 erev0s/vampi:latest

# one challenge of https://github.com/cerberauth/vulns-challenges, vulnerable or not
docker run --rm -p 8080:8080 ghcr.io/cerberauth/api-vulns-challenges/<challenge>:latest serve --vulnerable=true
```

## How a check is built

A check lives in its own directory, `scan/<category>/<name>/`:

- `check.yaml` describes it: `id` (`<category>.<name>`), `name`, `description`, `depends_on`, the `findings` it can report and its `cost` in requests.
- The Go file builds the check from that definition and returns a `finding.Finding` when the target is vulnerable.
- The test runs it against a vulnerable and a fixed response.

The findings are defined apart, one file each in `findings/`, with their classification (`cvss_vector`, `cvss_score`, `cwe_id`, `owasp`), a `description` and the `link` of their documentation page.

Requests shared by several checks are made once, by a fetch check marked `Internal`, which the others depend on: `misconfiguration.http_headers_fetch` keeps the response every header check reads. Helpers in `internal/checkutil` give a check its operation and the result of its dependencies.

The `Registrations` variable of the package declares the check to the scans, with the kinds of scans running it (`Targets`), the authentication it needs (`Auth`) and its former IDs (`Aliases`). `go generate ./scan/checks` lists the packages which have one, so nothing else has to know about the check.

Checks on JWT, TLS, CORS, caching and HTTP behaviour live in [jwtop](https://github.com/cerberauth/jwtop), [proxyaudit](https://github.com/cerberauth/proxyaudit) and [cache-detective](https://github.com/cerberauth/cache-detective), and vulnapi adapts them: fix or add those there.

## Walk-through: a header check

This adds a check reporting responses without `Cross-Origin-Resource-Policy`.

### 1. Define the finding

`findings/missing-cross-origin-resource-policy.yaml`:

```yaml
id: "missing-cross-origin-resource-policy"
name: "Cross-Origin-Resource-Policy Header Missing"
description: "Responses set no Cross-Origin-Resource-Policy, so pages of other origins can embed them."
link: "https://www.cerberauth.com/docs/security-testing/vulnerabilities/cwe-693-protection-mechanism-failure/"
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
cvss_score: 0.0
cwe_id: "CWE-693"
owasp: "API8:2023"
tags: ["security-headers"]
```

### 2. Define the check

`scan/misconfiguration/http_headers_corp_missing/check.yaml`:

```yaml
id: "misconfiguration.http_headers_corp_missing"
name: "Cross-Origin-Resource-Policy Header is not set"
description: "Responses carry no Cross-Origin-Resource-Policy."
tags: []
depends_on: ["misconfiguration.http_headers_fetch"]
findings: ["missing-cross-origin-resource-policy"]
cost:
  requests: 0
  weight: light
```

### 3. Write it

`scan/misconfiguration/http_headers_corp_missing/http_headers_corp_missing.go`:

```go
package httpheaderscorpmissing

import (
	"context"
	_ "embed"
	"errors"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
)

const header = "Cross-Origin-Resource-Policy"

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_corp_missing", checkYAML)

var Check = hxcheckdef.NewResourceCheck(Def, func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
	data, ok := checkutil.Dependency[*httpheadersfetch.FetchResult](store, httpheadersfetch.Check.ID, resource.ID)
	if !ok || data.Attempt == nil {
		return harnessx.Result{Err: errors.New("http_headers_corp_missing: missing fetch result from dependency")}, nil
	}

	if data.Attempt.Response.GetHeader().Get(header) != "" {
		return harnessx.Result{}, nil
	}
	return harnessx.Result{Data: &finding.Finding{Parameter: header, Attempt: data.Attempt}}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
```

### 4. Test it

`scan/misconfiguration/http_headers_corp_missing/http_headers_corp_missing_test.go`:

```go
package httpheaderscorpmissing_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
	httpheaderscorpmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_corp_missing"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	for name, tt := range map[string]struct {
		policy     string
		vulnerable bool
	}{
		"without policy": {"", true},
		"with policy":    {"same-origin", false},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tt.policy != "" {
					w.Header().Set("Cross-Origin-Resource-Policy", tt.policy)
				}
			}))
			defer server.Close()
			op := operation.MustNewOperation(http.MethodGet, server.URL, nil, nil)
			s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, nil)
			require.NoError(t, err)
			s.AddCheck(httpheadersfetch.Check).AddCheck(httpheaderscorpmissing.Check)

			report, errs, err := s.Execute(context.Background(), nil)

			require.NoError(t, err)
			require.Empty(t, errs)
			var found bool
			for _, finding := range report.Findings {
				found = found || (finding.ID == "misconfiguration.http_headers_corp_missing" && finding.Status == "active")
			}
			assert.Equal(t, tt.vulnerable, found)
		})
	}
}
```

### 5. Register and document it

1. Run `go generate ./scan/checks`. Discovery checks use `scan.KindDiscovery` as their `Targets`.
2. Check it is listed: `go run . checks`.
3. Update the golden file of that list: `go test ./cmd -update`.
4. Add the vulnerable and fixed cases to `.github/workflows/scans.yml` when a challenge covers the check.
5. Describe the finding in [cerberauth/docs](https://github.com/cerberauth/docs), in every language, and point its `link` to that page.

## What a change must meet

- **No false positive.** A finding must rest on a response which a secure API would not give. Compare with a baseline rather than trusting a status code, and test the fixed case as well as the vulnerable one.
- **A request budget.** Declare the cost in `check.yaml`, reuse fetch checks, and bound loops over dictionaries or parameters.
- **Intrusive and unsafe behaviour is opt-in.** Sending crafted input needs `--allow-intrusive`, and methods the operation does not declare need `--allow-unsafe-methods`.
- **Stable output.** Keep flag names and check IDs; when an ID must change, keep the former one in the `Aliases` of its registration. Packages other than the commands log through the scan logger and never print.
- **Tests and lint pass**: `go test -race ./...` and `golangci-lint run ./...`. Golden files are regenerated with `go test ./cmd/... ./test/e2e -update`; review their diff.

One pull request per issue, with a one-line [conventional](https://www.conventionalcommits.org/) commit message.
