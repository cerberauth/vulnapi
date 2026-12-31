package openapi_test

import (
	"context"
	"testing"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/getkin/kin-openapi/openapi3"
)

// FuzzSchemaValues checks that generating a body from any schema terminates,
// including schemas containing themselves, as Node refers to the fuzzed one.
func FuzzSchemaValues(f *testing.F) {
	for _, schema := range []string{
		`{"type": "string", "format": "email"}`,
		`{"type": "integer", "enum": [1, 2]}`,
		`{"type": "array", "items": {"$ref": "#/components/schemas/Node"}}`,
		`{"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}, "other": {"$ref": "#/components/schemas/Node"}}}`,
		`{"allOf": [{"$ref": "#/components/schemas/Node"}]}`,
		`{"oneOf": [{"$ref": "#/components/schemas/Node"}], "anyOf": [{"$ref": "#/components/schemas/Node"}]}`,
		`{"type": "object", "allOf": [{"type": "object", "properties": {"a": {"$ref": "#/components/schemas/Node"}}}], "xml": {"name": "<!DOCTYPE>"}}`,
	} {
		f.Add(schema, "application/xml")
		f.Add(schema, "multipart/form-data")
	}
	f.Add(`{"type": "object"}`, "application/x-www-form-urlencoded")

	f.Fuzz(func(t *testing.T, schema string, mediaType string) {
		switch mediaType {
		case "application/json", "application/xml", "multipart/form-data", "application/x-www-form-urlencoded", "text/plain":
		default:
			t.Skip()
		}
		doc, err := openapi.LoadFromData(context.Background(), []byte(`{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "servers": [{"url": "http://localhost"}],
"components": {"schemas": {"Node": `+schema+`}},
"paths": {"/": {"post": {"requestBody": {"content": {"`+mediaType+`": {"schema": {"$ref": "#/components/schemas/Node"}}}}, "responses": {"200": {"description": "ok"}}}}}}`))
		if err != nil {
			t.Skip()
		}
		doc.SetSeed(1)
		_, _ = doc.Operations(context.Background(), nil, auth.SecuritySchemesMap{})
	})
}

// FuzzPathTemplates checks that any path template builds operations or fails.
func FuzzPathTemplates(f *testing.F) {
	for _, path := range []string{"/users/{id}", "/a/{id}/{id}", "/{+id}", "/{id*}", "/{", "/}{", "/%zz", "/a b/{id}?x=1#y"} {
		f.Add(path, "value")
	}

	f.Fuzz(func(t *testing.T, path string, example string) {
		doc, err := openapi.LoadFromData(context.Background(), []byte(`{openapi: "3.0.3", info: {title: t, version: "1"}, servers: [{url: "http://localhost"}], paths: {}}`))
		if err != nil {
			t.Fatal(err)
		}
		item := newPathItem(example)
		doc.Doc.Paths.Set(path, item)
		_, _ = doc.Operations(context.Background(), nil, auth.SecuritySchemesMap{})
	})
}

func newPathItem(example string) *openapi3.PathItem {
	parameter := openapi3.NewPathParameter("id").WithSchema(openapi3.NewStringSchema())
	parameter.Schema.Value.Example = example
	return &openapi3.PathItem{Get: &openapi3.Operation{
		Parameters: openapi3.Parameters{{Value: parameter}},
		Responses:  openapi3.NewResponses(),
	}}
}
