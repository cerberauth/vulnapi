package openapi_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const serversDocument = `openapi: "3.0.3"
info: {title: test, version: "1"}
servers:
  - url: https://{region}.example.com/v1
    variables:
      region: {default: eu}
  - url: https://staging.example.com
paths:
  /users/{id}:
    post:
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: verbose, in: query, schema: {type: boolean}}
        - {name: X-Trace, in: header, schema: {type: string}}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                a: {type: string}
                b: {type: string, format: email}
                c: {type: integer}
                d: {type: string, format: uuid}
      responses:
        "200": {description: ok}
`

func build(t *testing.T, document string, configure func(*openapi.OpenAPI)) (string, []byte, []string) {
	t.Helper()
	doc, err := openapi.LoadFromData(context.Background(), []byte(document))
	require.NoError(t, err)
	configure(doc)
	operations, err := doc.Operations(context.Background(), nil, auth.SecuritySchemesMap{})
	require.NoError(t, err)
	require.Len(t, operations, 1)

	var optional []string
	for _, p := range operations[0].OptionalParameters {
		optional = append(optional, p.Name)
	}
	url := operations[0].URL
	if header := operations[0].Header.Get("X-Trace"); header != "" {
		optional = append(optional, "sent X-Trace")
	}
	return url.String(), operations[0].Body, optional
}

func TestSameSeedBuildsTheSameRequests(t *testing.T) {
	seeded := func(seed uint64) func(*openapi.OpenAPI) {
		return func(doc *openapi.OpenAPI) { doc.SetSeed(seed) }
	}

	url, body, _ := build(t, serversDocument, seeded(42))
	for range 5 {
		sameURL, sameBody, _ := build(t, serversDocument, seeded(42))
		assert.Equal(t, url, sameURL)
		assert.Equal(t, string(body), string(sameBody))
	}

	_, otherBody, _ := build(t, serversDocument, seeded(43))
	assert.NotEqual(t, string(body), string(otherBody))

	doc, err := openapi.LoadFromData(context.Background(), []byte(serversDocument))
	require.NoError(t, err)
	assert.NotZero(t, doc.Seed())
	assert.Equal(t, doc.Seed(), doc.Seed())
}

func TestIncludeOptionalParams(t *testing.T) {
	url, _, optional := build(t, serversDocument, func(*openapi.OpenAPI) {})
	assert.NotContains(t, url, "verbose=")
	assert.Equal(t, []string{"verbose", "X-Trace"}, optional)

	url, _, optional = build(t, serversDocument, func(doc *openapi.OpenAPI) { doc.IncludeOptionalParams = true })
	assert.Contains(t, url, "verbose=")
	assert.Equal(t, []string{"sent X-Trace"}, optional)
}

func TestServerSelection(t *testing.T) {
	url, _, _ := build(t, serversDocument, func(*openapi.OpenAPI) {})
	assert.Contains(t, url, "https://eu.example.com/v1/users/")

	url, _, _ = build(t, serversDocument, func(doc *openapi.OpenAPI) {
		require.NoError(t, doc.SetServerIndex(1))
		assert.Equal(t, []string{"https://eu.example.com/v1", "https://staging.example.com"}, doc.Servers())
		assert.ErrorContains(t, doc.SetServerIndex(2), "out of range")
	})
	assert.Contains(t, url, "https://staging.example.com/users/")
}

func TestValidateSpec(t *testing.T) {
	doc, err := openapi.LoadFromData(context.Background(), []byte(serversDocument))
	require.NoError(t, err)
	assert.NoError(t, doc.ValidateSpec(context.Background()))

	doc, err = openapi.LoadFromData(context.Background(), []byte(`openapi: "3.0.3"
paths: {}
`))
	require.NoError(t, err)
	assert.Error(t, doc.ValidateSpec(context.Background()))
}

func TestExternalRefs(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "schema.yaml"), []byte("type: string\n"), 0o600))
	document := filepath.Join(dir, "openapi.yaml")
	require.NoError(t, os.WriteFile(document, []byte(`openapi: "3.0.3"
info: {title: test, version: "1"}
paths: {}
components:
  schemas:
    Name: {$ref: "./schema.yaml"}
`), 0o600))

	_, err := openapi.LoadOpenAPI(context.Background(), document)
	assert.Error(t, err)

	_, err = openapi.LoadOpenAPI(context.Background(), document, openapi.WithExternalRefs())
	assert.NoError(t, err)
}
