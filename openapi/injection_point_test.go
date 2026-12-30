package openapi_test

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func send(t *testing.T, op *operation.Operation, point openapi.InjectionPoint, value string) (*http.Request, string) {
	t.Helper()
	injected, err := point.Inject(op, value)
	require.NoError(t, err)
	req, err := injected.NewHTTPRequest(t.Context())
	require.NoError(t, err)
	body, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	return req, string(body)
}

func names(points []openapi.InjectionPoint) []string {
	var out []string
	for _, p := range points {
		out = append(out, string(p.In)+":"+p.Name+"="+p.Value)
	}
	return out
}

func TestInjectionPoints(t *testing.T) {
	client := request.NewClient(request.NewClientOptions{
		Header:  http.Header{"X-Client": {"c"}, "Authorization": {"Bearer t"}, "User-Agent": {"ua"}},
		Cookies: []*http.Cookie{{Name: "session", Value: "s"}},
	})
	op := operation.MustNewOperation(http.MethodPost, "http://localhost/api/users/42?b=2&a=1", bytes.NewBufferString(`{"name":"n","tags":["x"],"age":3,"ok":true,"none":null}`), client)
	op.WithOpenapiOperation("/users/{id}", &openapi3.Operation{})
	op.Header.Set("X-Api-Key", "secret")
	op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAPIKeySecurityScheme("X-Api-Key", auth.InHeader, nil)})
	op.OptionalParameters = []operation.Parameter{{In: "query", Name: "next", Value: "/"}}

	points := openapi.InjectionPoints(op)

	assert.Equal(t, []string{
		"path:id=42", "query:a=1", "query:b=2", "header:X-Client=c", "cookie:session=s", "query:next=/",
		"body:age=3", "body:name=n", "body:ok=true", "body:tags.0=x",
	}, names(points))

	req, _ := send(t, op, points[0], "a/b c")
	assert.Equal(t, "/api/users/a%2Fb%20c", req.URL.EscapedPath())
	req, _ = send(t, op, points[1], "x&y")
	assert.Equal(t, "x&y", req.URL.Query().Get("a"))
	req, _ = send(t, op, points[3], "injected")
	assert.Equal(t, "injected", req.Header.Get("X-Client"))
	req, _ = send(t, op, points[4], "injected")
	require.Len(t, req.Cookies(), 1)
	assert.Equal(t, "injected", req.Cookies()[0].Value)
	req, _ = send(t, op, points[5], "v")
	assert.Equal(t, "v", req.URL.Query().Get("next"))
	_, body := send(t, op, points[9], "<v>")
	assert.JSONEq(t, `{"name":"n","tags":["<v>"],"age":3,"ok":true,"none":null}`, body)

	assert.Equal(t, "/api/users/42", op.URL.Path, "the operation is not modified")
	assert.Len(t, client.Cookies, 1)
}

func TestInjectionPoints_Bodies(t *testing.T) {
	form := operation.MustNewOperation(http.MethodPost, "http://localhost/users/550e8400-e29b-41d4-a716-446655440000", bytes.NewBufferString("name=a&x=1"), nil)
	points := openapi.InjectionPoints(form)
	assert.Equal(t, []string{"path:segment 2=550e8400-e29b-41d4-a716-446655440000", "body:name=a", "body:x=1"}, names(points))
	_, body := send(t, form, points[1], "b c")
	assert.Equal(t, "name=b+c&x=1", body)

	xml := operation.MustNewOperation(http.MethodPost, "http://localhost/", bytes.NewBufferString("<a>b</a>"), nil)
	points = openapi.InjectionPoints(xml)
	require.Len(t, points, 1)
	assert.Equal(t, openapi.XMLLocation, points[0].In)
	_, body = send(t, xml, points[0], "<c/>")
	assert.Equal(t, "<c/>", body)

	text := operation.MustNewOperation(http.MethodPost, "http://localhost/", bytes.NewBufferString("plain"), nil)
	assert.Empty(t, openapi.InjectionPoints(text))
}
