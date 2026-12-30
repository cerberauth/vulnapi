package scenario

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/jwtop/jwt/exploit"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const kidSQLSigningSecret = "a-long-and-random-secret-value"

// newKidSQLServer verifies HMAC tokens with the key named by their kid header.
// When vulnerable, the kid reaches the key lookup as SQL, so the injection
// payload selects the attacker's key.
func newKidSQLServer(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := jwtlib.Parse(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), func(token *jwtlib.Token) (any, error) {
			switch kid := token.Header["kid"]; {
			case kid == "default":
				return []byte(kidSQLSigningSecret), nil
			case vulnerable && kid == exploit.BuildKidSQLPayload("keys"):
				return []byte("secret"), nil
			}
			return nil, jwtlib.ErrTokenUnverifiable
		}, jwtlib.WithValidMethods([]string{"HS256"}))
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestWithAllCommonScans_KidSQLInjectionDetectedOnEveryRun(t *testing.T) {
	token := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, jwtlib.MapClaims{"sub": "user"})
	token.Header["kid"] = "default"
	tokenString, err := token.SignedString([]byte(kidSQLSigningSecret))
	require.NoError(t, err)

	for name, vulnerable := range map[string]bool{"vulnerable": true, "fixed": false} {
		t.Run(name, func(t *testing.T) {
			server := newKidSQLServer(t, vulnerable)

			for run := range 5 {
				op := operation.MustNewOperation(http.MethodGet, server.URL, nil, nil).GenerateID()
				op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("bearerAuth", &tokenString)})
				s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{IncludeScans: []string{"jwt.*"}})
				require.NoError(t, err)
				WithAllCommonScans(s)

				report, errs, err := s.Execute(t.Context(), nil)
				require.NoError(t, err)
				require.Empty(t, errs)
				require.Empty(t, report.Errors)

				var active []string
				for _, f := range report.Findings {
					if f.Status == reportx.StatusActive {
						active = append(active, f.ID)
					}
				}
				if vulnerable {
					assert.Contains(t, active, "jwt.kid_sql_injection", "run %d", run)
				} else {
					assert.NotContains(t, active, "jwt.kid_sql_injection", "run %d", run)
				}
			}
		})
	}
}
