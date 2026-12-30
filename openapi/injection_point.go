package openapi

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
)

// Location is the part of a request holding an injection point.
type Location string

const (
	PathLocation   Location = "path"
	QueryLocation  Location = "query"
	HeaderLocation Location = "header"
	CookieLocation Location = "cookie"
	// BodyLocation is a leaf of a JSON body or a field of a form body.
	BodyLocation Location = "body"
	// XMLLocation is a whole XML body.
	XMLLocation Location = "xml"
)

// InjectionPoint is a value of a request a check can replace.
type InjectionPoint struct {
	In Location
	// Name is the parameter name, or the dotted path of a JSON body leaf.
	Name string
	// Value is what the operation sends there.
	Value string

	segment int
}

// identifierSegment matches the path segments that look like a parameter value
// when no OpenAPI template says which ones are.
var identifierSegment = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

// headers that carry the protocol or the credentials of the request.
var fixedHeaders = []string{"Accept", "Authorization", "Content-Length", "Content-Type", "Cookie", "Host", "User-Agent"}

// InjectionPoints lists the points of op, in a stable order. Credentials are
// left out.
func InjectionPoints(op *operation.Operation) []InjectionPoint {
	var points []InjectionPoint
	points = append(points, pathPoints(op)...)

	query := op.URL.Query()
	for _, name := range slices.Sorted(maps.Keys(query)) {
		points = append(points, InjectionPoint{In: QueryLocation, Name: name, Value: query.Get(name)})
	}

	headers, cookies := http.Header{}, map[string]string{}
	if op.Client != nil {
		maps.Copy(headers, op.Client.Header)
		for _, c := range op.Client.Cookies {
			cookies[c.Name] = c.Value
		}
	}
	maps.Copy(headers, op.Header)
	for _, c := range op.Cookies {
		cookies[c.Name] = c.Value
	}
	credentialHeaders, credentialCookies := credentialNames(op)
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		canonical := http.CanonicalHeaderKey(name)
		if slices.Contains(fixedHeaders, canonical) || slices.Contains(credentialHeaders, canonical) {
			continue
		}
		points = append(points, InjectionPoint{In: HeaderLocation, Name: name, Value: strings.Join(headers[name], ", ")})
	}
	for _, name := range slices.Sorted(maps.Keys(cookies)) {
		if !slices.Contains(credentialCookies, name) {
			points = append(points, InjectionPoint{In: CookieLocation, Name: name, Value: cookies[name]})
		}
	}

	for _, p := range op.OptionalParameters {
		points = append(points, InjectionPoint{In: Location(p.In), Name: p.Name, Value: p.Value})
	}

	return append(points, bodyPoints(op.Body)...)
}

func credentialNames(op *operation.Operation) (headers []string, cookies []string) {
	for _, scheme := range op.GetSecuritySchemes() {
		if scheme.GetIn() == nil {
			continue
		}
		switch *scheme.GetIn() {
		case auth.InHeader:
			headers = append(headers, http.CanonicalHeaderKey(scheme.GetName()))
		case auth.InCookie:
			cookies = append(cookies, scheme.GetName())
		}
	}
	return headers, cookies
}

func pathPoints(op *operation.Operation) []InjectionPoint {
	segments := strings.Split(op.URL.Path, "/")
	var points []InjectionPoint

	if docPath := op.GetOpenAPIDocPath(); docPath != nil {
		// the URL may prefix the template with a base path: align their ends
		template := strings.Split(*docPath, "/")
		offset := len(segments) - len(template)
		for i, part := range template {
			if strings.HasPrefix(part, "{") && i+offset >= 0 {
				points = append(points, InjectionPoint{In: PathLocation, Name: strings.Trim(part, "{}"), Value: segments[i+offset], segment: i + offset})
			}
		}
		return points
	}

	for i, segment := range segments {
		if identifierSegment.MatchString(segment) {
			points = append(points, InjectionPoint{In: PathLocation, Name: "segment " + strconv.Itoa(i), Value: segment, segment: i})
		}
	}
	return points
}

func decodeJSON(body []byte) (any, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	return value, true
}

func bodyPoints(body []byte) []InjectionPoint {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '<' {
		return []InjectionPoint{{In: XMLLocation, Name: "body", Value: string(body)}}
	}
	if value, ok := decodeJSON(body); ok {
		var points []InjectionPoint
		walk(value, nil, func(path []string, leaf string) {
			points = append(points, InjectionPoint{In: BodyLocation, Name: strings.Join(path, "."), Value: leaf})
		})
		return points
	}
	form, err := url.ParseQuery(string(trimmed))
	if err != nil || !bytes.Contains(trimmed, []byte("=")) {
		return nil
	}
	var points []InjectionPoint
	for _, name := range slices.Sorted(maps.Keys(form)) {
		points = append(points, InjectionPoint{In: BodyLocation, Name: name, Value: form.Get(name)})
	}
	return points
}

func walk(value any, path []string, leaf func(path []string, value string)) {
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			walk(v[key], append(path, key), leaf)
		}
	case []any:
		for i, child := range v {
			walk(child, append(path, strconv.Itoa(i)), leaf)
		}
	case string:
		leaf(path, v)
	case json.Number:
		leaf(path, v.String())
	case bool:
		leaf(path, strconv.FormatBool(v))
	}
}

func replaceLeaf(value any, path []string, leaf string) any {
	if len(path) == 0 {
		return leaf
	}
	switch v := value.(type) {
	case map[string]any:
		v[path[0]] = replaceLeaf(v[path[0]], path[1:], leaf)
	case []any:
		if i, err := strconv.Atoi(path[0]); err == nil && i < len(v) {
			v[i] = replaceLeaf(v[i], path[1:], leaf)
		}
	}
	return value
}

// Inject returns a copy of op sending value at point.
func (point InjectionPoint) Inject(op *operation.Operation, value string) (*operation.Operation, error) {
	injected, err := op.Clone()
	if err != nil {
		return nil, err
	}

	switch point.In {
	case PathLocation:
		segments := strings.Split(injected.URL.EscapedPath(), "/")
		if point.segment < len(segments) {
			segments[point.segment] = url.PathEscape(value)
		}
		raw := strings.Join(segments, "/")
		if injected.URL.Path, err = url.PathUnescape(raw); err != nil {
			return nil, err
		}
		injected.URL.RawPath = raw
	case QueryLocation:
		query := injected.URL.Query()
		query.Set(point.Name, value)
		injected.URL.RawQuery = query.Encode()
	case HeaderLocation:
		if injected.Header == nil {
			injected.Header = http.Header{}
		}
		injected.Header.Set(point.Name, value)
	case CookieLocation:
		// the client cookie of the same name would be sent first
		if injected.Client != nil {
			client := *injected.Client
			client.Cookies = withoutCookie(client.Cookies, point.Name)
			injected.Client = &client
		}
		injected.Cookies = append(withoutCookie(injected.Cookies, point.Name), &http.Cookie{Name: point.Name, Value: value}) //nolint:gosec // sent by the scanner, not set on a client
	case XMLLocation:
		injected.Body = []byte(value)
	case BodyLocation:
		if document, ok := decodeJSON(injected.Body); ok {
			var buffer bytes.Buffer
			encoder := json.NewEncoder(&buffer)
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(replaceLeaf(document, strings.Split(point.Name, "."), value)); err != nil {
				return nil, err
			}
			injected.Body = bytes.TrimSpace(buffer.Bytes())
			break
		}
		form, err := url.ParseQuery(string(bytes.TrimSpace(injected.Body)))
		if err != nil {
			return nil, err
		}
		form.Set(point.Name, value)
		injected.Body = []byte(form.Encode())
	}

	return injected, nil
}

func withoutCookie(cookies []*http.Cookie, name string) []*http.Cookie {
	return slices.DeleteFunc(slices.Clone(cookies), func(c *http.Cookie) bool { return c.Name == name })
}
