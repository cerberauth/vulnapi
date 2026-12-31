package scan

import (
	"testing"

	"github.com/cerberauth/vulnapi/config"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func identity(role, env string) config.Identity {
	return config.Identity{Role: role, Schemes: map[string]config.Credential{"bearerAuth": {SecretRef: config.SecretRef{Env: env}}}}
}

func TestApplyIdentities(t *testing.T) {
	t.Setenv("TOKEN_ADMIN", "admin-token")
	t.Setenv("TOKEN_USER", "user-token")
	doc := &openapi.OpenAPI{Doc: &openapi3.T{}}
	cfg := &config.Config{Identities: map[string]config.Identity{
		"default": identity("admin", "TOKEN_ADMIN"),
		"member":  identity("user", "TOKEN_USER"),
	}}
	options := &scan.ScanOptions{}

	err := applyIdentities(t.Context(), cfg, doc, request.NewClient(request.NewClientOptions{}), options)

	require.NoError(t, err)
	assert.Equal(t, scan.Identity{Name: "default", Role: "admin"}, options.PrimaryIdentity)
	assert.Equal(t, []scan.Identity{{Name: "member", Role: "user", Values: map[string]string{"bearerAuth": "user-token"}}}, options.Identities)
}

func TestApplyIdentities_Errors(t *testing.T) {
	doc := &openapi.OpenAPI{Doc: &openapi3.T{}}
	cfg := &config.Config{Identities: map[string]config.Identity{
		"default": identity("", "UNSET_VARIABLE"),
		"member":  identity("", "UNSET_VARIABLE"),
	}}

	assert.Error(t, applyIdentities(t.Context(), cfg, doc, request.NewClient(request.NewClientOptions{}), &scan.ScanOptions{}))
	assert.NoError(t, applyIdentities(t.Context(), nil, doc, request.NewClient(request.NewClientOptions{}), &scan.ScanOptions{}))
}

func TestSecuritySchemeNames(t *testing.T) {
	doc := &openapi.OpenAPI{Doc: &openapi3.T{Components: &openapi3.Components{
		SecuritySchemes: openapi3.SecuritySchemes{"b": nil, "a": nil},
	}}}

	assert.Equal(t, []string{"a", "b"}, securitySchemeNames(doc))
	assert.Empty(t, securitySchemeNames(&openapi.OpenAPI{Doc: &openapi3.T{}}))
}
