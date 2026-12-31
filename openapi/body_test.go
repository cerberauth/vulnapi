package openapi_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"testing"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func operationsOf(t *testing.T, content string, preferred string) (operation.Operations, []openapi.SkippedOperation) {
	t.Helper()
	doc, err := openapi.LoadFromData(context.Background(), []byte(`openapi: "3.0.3"
info: {title: test, version: "1"}
servers: [{url: "http://localhost"}]
paths:
  /things:
    post:
      requestBody:
        content:
`+content+`
      responses:
        "200": {description: ok}
`))
	require.NoError(t, err)
	doc.PreferredMediaType = preferred
	doc.SetSeed(1)
	operations, err := doc.Operations(context.Background(), nil, auth.SecuritySchemesMap{})
	require.NoError(t, err)
	return operations, doc.SkippedOperations()
}

func TestXMLBody(t *testing.T) {
	operations, _ := operationsOf(t, `          application/xml:
            schema:
              type: object
              xml: {name: book, prefix: b, namespace: "urn:books"}
              properties:
                id: {type: integer, example: 7, xml: {attribute: true}}
                title: {type: string, example: "a <b> & \"c\""}
                tags:
                  type: array
                  xml: {wrapped: true}
                  items: {type: string, example: go, xml: {name: tag}}
                authors:
                  type: array
                  items: {type: string, example: ann}
                "not a name": {type: string, example: x}`, "")

	require.Len(t, operations, 1)
	body := string(operations[0].Body)
	assert.Equal(t, "application/xml", operations[0].Header.Get("Content-Type"))
	assert.Equal(t, `<b:book xmlns:b="urn:books" id="7"><authors>ann</authors><not_a_name>x</not_a_name><tags><tag>go</tag></tags><title>a &lt;b&gt; &amp; &#34;c&#34;</title></b:book>`, body)
	assert.NotContains(t, body, "<!")

	decoder := xml.NewDecoder(bytes.NewReader(operations[0].Body))
	for {
		if _, err := decoder.Token(); err != nil {
			require.ErrorIs(t, err, io.EOF)
			break
		}
	}
}

func TestXMLBodyWithArrayRoot(t *testing.T) {
	operations, _ := operationsOf(t, `          text/xml:
            schema:
              title: Ids
              type: array
              items: {type: integer, example: 1}`, "")

	assert.Equal(t, "<Ids><item>1</item></Ids>", string(operations[0].Body))
}

func TestMultipartBody(t *testing.T) {
	content := `          multipart/form-data:
            schema:
              type: object
              properties:
                file: {type: string, format: binary}
                meta: {type: object, properties: {a: {type: string, example: b}}}
                names: {type: array, items: {type: string, example: ann}}
                note: {type: string, example: hello}
            encoding:
              note: {contentType: "text/markdown, text/plain"}`
	operations, _ := operationsOf(t, content, "")

	mediaType, params, err := mime.ParseMediaType(operations[0].Header.Get("Content-Type"))
	require.NoError(t, err)
	assert.Equal(t, "multipart/form-data", mediaType)

	type part struct{ filename, contentType, data string }
	parts := map[string]part{}
	reader := multipart.NewReader(bytes.NewReader(operations[0].Body), params["boundary"])
	for {
		p, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		data, err := io.ReadAll(p)
		require.NoError(t, err)
		parts[p.FormName()] = part{p.FileName(), p.Header.Get("Content-Type"), string(data)}
	}
	assert.Equal(t, map[string]part{
		"file":  {"vulnapi.bin", "application/octet-stream", "vulnapi"},
		"meta":  {"", "application/json", `{"a":"b"}`},
		"names": {"", "", "ann"},
		"note":  {"", "text/markdown", "hello"},
	}, parts)

	again, _ := operationsOf(t, content, "")
	assert.Equal(t, string(operations[0].Body), string(again[0].Body))
}

func TestFormBodyEncodingStyles(t *testing.T) {
	operations, _ := operationsOf(t, `          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                exploded: {type: array, items: {type: string}, example: [a, b]}
                joined: {type: array, items: {type: string}, example: [a, b]}
                deep: {type: object, example: {k: v}}
                flat: {type: object, example: {k: v}}
            encoding:
              joined: {style: form, explode: false}
              deep: {style: deepObject, explode: true}`, "")

	values, err := url.ParseQuery(string(operations[0].Body))
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"exploded": {"a", "b"},
		"joined":   {"a,b"},
		"deep[k]":  {"v"},
		"flat":     {`{"k":"v"}`},
	}, values)
}

func TestPreferredMediaType(t *testing.T) {
	content := `          application/json:
            schema: {type: string, example: a}
          application/xml:
            schema: {type: string, example: a}`

	operations, _ := operationsOf(t, content, "")
	assert.Equal(t, "application/json", operations[0].Header.Get("Content-Type"))

	operations, _ = operationsOf(t, content, "application/xml")
	assert.Equal(t, "application/xml", operations[0].Header.Get("Content-Type"))

	operations, _ = operationsOf(t, content, "application/octet-stream")
	assert.Equal(t, "application/json", operations[0].Header.Get("Content-Type"))
}

func TestOperationsWithUnsupportedBodiesAreSkipped(t *testing.T) {
	doc, err := openapi.LoadFromData(context.Background(), []byte(`openapi: "3.0.3"
info: {title: test, version: "1"}
servers: [{url: "http://localhost"}]
paths:
  /binary:
    post:
      requestBody:
        content:
          application/octet-stream:
            schema: {type: string, format: binary}
      responses:
        "200": {description: ok}
  /json:
    post:
      requestBody:
        content:
          application/json: {}
      responses:
        "200": {description: ok}
`))
	require.NoError(t, err)

	operations, err := doc.Operations(context.Background(), nil, auth.SecuritySchemesMap{})

	require.NoError(t, err)
	require.Len(t, operations, 1)
	assert.Equal(t, "/json", operations[0].URL.Path)
	assert.Equal(t, []openapi.SkippedOperation{{Method: "POST", Path: "/binary", Reason: "no supported body media type: application/octet-stream"}}, doc.SkippedOperations())
}

func TestBodiesOfSchemasContainingThemselves(t *testing.T) {
	doc, err := openapi.LoadFromData(context.Background(), []byte(`openapi: "3.0.3"
info: {title: test, version: "1"}
servers: [{url: "http://localhost"}]
components:
  schemas:
    Node:
      type: object
      allOf: [{$ref: "#/components/schemas/Node"}]
      properties:
        name: {type: string}
        child: {$ref: "#/components/schemas/Node"}
paths:
  /nodes:
    post:
      requestBody:
        content:
          application/xml:
            schema: {$ref: "#/components/schemas/Node"}
      responses:
        "200": {description: ok}
`))
	require.NoError(t, err)
	doc.SetSeed(1)

	operations, err := doc.Operations(context.Background(), nil, auth.SecuritySchemesMap{})

	require.NoError(t, err)
	require.Len(t, operations, 1)
	assert.Contains(t, string(operations[0].Body), "<name>")
}
