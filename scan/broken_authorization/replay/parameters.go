package replay

import (
	"regexp"
	"strings"

	"github.com/cerberauth/vulnapi/internal/operation"
)

// identifierSegment matches the path segments that look like an identifier
// when no OpenAPI template says which ones are parameters.
var identifierSegment = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

// pathParameters returns, by index in the URL path segments, the name of each
// path parameter of the OpenAPI template of op.
func pathParameters(op *operation.Operation, segments []string) map[int]string {
	docPath := op.GetOpenAPIDocPath()
	if docPath == nil {
		return nil
	}

	// the URL may prefix the template with a base path: align their ends
	template := strings.Split(*docPath, "/")
	offset := len(segments) - len(template)
	parameters := map[int]string{}
	for i, part := range template {
		if strings.HasPrefix(part, "{") && i+offset >= 0 {
			parameters[i+offset] = strings.Trim(part, "{}")
		}
	}
	return parameters
}

// HasObjectParameter reports whether op designates an object with a path or
// query parameter.
func HasObjectParameter(op *operation.Operation) bool {
	if op.URL.RawQuery != "" {
		return true
	}
	segments := strings.Split(op.URL.Path, "/")
	if op.GetOpenAPIDocPath() != nil {
		return len(pathParameters(op, segments)) > 0
	}
	for _, segment := range segments {
		if identifierSegment.MatchString(segment) {
			return true
		}
	}
	return false
}

// withObjectIDs sets the parameters of op named in ids to their value, and
// returns the names of those it set.
func withObjectIDs(op *operation.Operation, ids map[string]string) []string {
	var set []string

	segments := strings.Split(op.URL.Path, "/")
	for i, name := range pathParameters(op, segments) {
		if id, ok := ids[name]; ok {
			segments[i] = id
			set = append(set, name)
		}
	}
	op.URL.Path, op.URL.RawPath = strings.Join(segments, "/"), ""

	query := op.URL.Query()
	for name, id := range ids {
		if query.Has(name) {
			query.Set(name, id)
			op.URL.RawQuery = query.Encode()
			set = append(set, name)
		}
	}

	return set
}
