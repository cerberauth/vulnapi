package replay_test

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	objectReplay   = "broken_authorization.object_replay"
	functionReplay = "broken_authorization.function_replay"
)

// api serves orders: 1 belongs to alice, 4 is shared with bob, 5 is public.
// When protected, only those allowed to read one get it.
func api(t *testing.T, protected bool) (string, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := map[string]string{"Bearer alice-token": "alice", "Bearer bob=token": "bob"}[r.Header.Get("Authorization")]
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI()+" "+user)
		mu.Unlock()

		id := strings.TrimPrefix(r.URL.Path, "/orders/")
		if user == "" && id != "5" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/broken":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case r.URL.Path == "/me":
			fmt.Fprintf(w, `{"user":%q,"email":"%s@example.com","plan":"free"}`, user, user)
			return
		case r.URL.Path == "/admin/users":
			if protected && user != "alice" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"users":["alice","bob"]}`)
			return
		case r.URL.Path == "/products":
			_, _ = io.WriteString(w, `{"products":["book"]}`)
			return
		case protected && user != "alice" && id != "5" && !(id == "4" && user == "bob"):
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"id":%q,"item":"book","timestamp":%d}`, id, len(requests))
	}))
	t.Cleanup(server.Close)
	return server.URL, &requests
}

type testCase struct {
	method, path, template string
	objectIDs              map[string]string
	role                   string // of alice, admin by default
	identities             []scan.Identity
	allowUnsafe            bool
}

func bob() []scan.Identity {
	return []scan.Identity{{Name: "bob", Role: "user", Values: map[string]string{scan.AllSchemes: "bob=token"}}}
}

func run(t *testing.T, url string, tt testCase) (map[string]reportx.Finding, reportx.Coverage) {
	t.Helper()
	method := tt.method
	if method == "" {
		method = http.MethodGet
	}
	op := operation.MustNewOperation(method, url+tt.path, nil, nil)
	if tt.template != "" {
		op.WithOpenapiOperation(tt.template, &openapi3.Operation{})
	}
	token := "alice-token"
	op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("bearerAuth", &token)})

	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{
		IncludeScans:       []string{"broken_authorization"},
		PrimaryIdentity:    scan.Identity{Name: "alice", Role: cmp.Or(tt.role, "admin")},
		Identities:         tt.identities,
		ObjectIDs:          tt.objectIDs,
		AllowUnsafeMethods: tt.allowUnsafe,
	})
	require.NoError(t, err)

	report, errs, err := scenario.WithAllCommonScans(s).Execute(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, errs)

	found := map[string]reportx.Finding{}
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			found[f.ID] = f
		}
	}
	return found, report.Coverage
}

func TestObjectReplay(t *testing.T) {
	for _, tt := range []struct {
		name       string
		path       string
		objectIDs  map[string]string
		protected  bool
		confidence reportx.Confidence
	}{
		{name: "owned object, unprotected", path: "/orders/1", confidence: reportx.ConfidenceTentative},
		{name: "owned object, protected", path: "/orders/1", protected: true},
		{name: "object marked as owned", path: "/orders/9", objectIDs: map[string]string{"id": "1"}, confidence: reportx.ConfidenceFirm},
		{name: "object marked as owned, protected", path: "/orders/9", objectIDs: map[string]string{"id": "1"}, protected: true},
		{name: "shared object", path: "/orders/4", protected: true, confidence: reportx.ConfidenceTentative},
		{name: "public object", path: "/orders/5"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url, requests := api(t, tt.protected)

			found, _ := run(t, url, testCase{path: tt.path, template: "/orders/{id}", objectIDs: tt.objectIDs, identities: bob()})

			assert.NotContains(t, found, functionReplay)
			f, ok := found[objectReplay]
			require.Equal(t, tt.confidence != "", ok)
			assert.LessOrEqual(t, len(*requests), 3)
			if ok {
				assert.Equal(t, tt.confidence, f.Confidence)
				assert.Equal(t, "bob", f.Extra["identity"])
				assert.NotNil(t, f.Evidence)
				assert.InDelta(t, 7.1, f.CVSS40Score, 0.001)
			}
		})
	}
}

func TestFunctionReplay(t *testing.T) {
	url, _ := api(t, false)
	found, _ := run(t, url, testCase{path: "/admin/users", identities: bob()})
	require.Contains(t, found, functionReplay)
	assert.Equal(t, reportx.ConfidenceTentative, found[functionReplay].Confidence)
	assert.NotContains(t, found, objectReplay)

	protected, _ := api(t, true)
	found, _ = run(t, protected, testCase{path: "/admin/users", identities: bob()})
	assert.Empty(t, found)
}

func TestFunctionReplay_SharedFunction(t *testing.T) {
	url, _ := api(t, true)

	found, _ := run(t, url, testCase{path: "/products", identities: bob()})

	require.Contains(t, found, functionReplay)
	assert.Equal(t, reportx.ConfidenceTentative, found[functionReplay].Confidence, "both may be allowed to call it")
}

func TestFunctionReplay_MorePrivilegedIdentity(t *testing.T) {
	admin := scan.Identity{Name: "root", Role: "Admin", Values: map[string]string{scan.AllSchemes: "bob=token"}}
	url, requests := api(t, true)

	found, coverage := run(t, url, testCase{path: "/products", role: "user", identities: []scan.Identity{admin}})
	assert.Empty(t, found)
	assert.Equal(t, 2, coverage.Skipped)
	assert.Empty(t, *requests)

	// the other identities are still replayed
	found, _ = run(t, url, testCase{path: "/products", role: "manager", identities: append([]scan.Identity{admin}, bob()...)})
	require.Contains(t, found, functionReplay)
	assert.Equal(t, "bob", found[functionReplay].Extra["identity"])

	// an object may belong to another tenant than the administrator's
	open, _ := api(t, false)
	found, _ = run(t, open, testCase{path: "/orders/1", role: "user", identities: []scan.Identity{admin}})
	assert.Contains(t, found, objectReplay)
}

func TestReplay_EachIdentityOwnData(t *testing.T) {
	url, _ := api(t, false)

	found, _ := run(t, url, testCase{path: "/me", identities: bob()})

	assert.Empty(t, found)
}

func TestReplay_Skipped(t *testing.T) {
	for name, tt := range map[string]testCase{
		"one identity":             {path: "/admin/users"},
		"unsafe method":            {method: http.MethodPost, path: "/admin/users", identities: bob()},
		"no credential for scheme": {path: "/admin/users", identities: []scan.Identity{{Name: "bob", Values: map[string]string{"other": "x"}}}},
		"failed first request":     {path: "/broken", identities: bob()},
	} {
		t.Run(name, func(t *testing.T) {
			url, _ := api(t, true)

			found, coverage := run(t, url, tt)

			assert.Empty(t, found)
			assert.Equal(t, 2, coverage.Skipped)
		})
	}
}

func TestReplay_UnsafeMethodAllowed(t *testing.T) {
	url, _ := api(t, false)

	found, _ := run(t, url, testCase{method: http.MethodPost, path: "/admin/users", identities: bob(), allowUnsafe: true})

	assert.Contains(t, found, functionReplay)
}
