package httpverboseerrors

import (
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/cerberauth/vulnapi/internal/operation"
)

// invalidValue is sent where the API expects a number or an identifier.
const invalidValue = "vulnapi-invalid"

// identifierSegment matches the path segments that look like a parameter value
// when no OpenAPI template says which ones are.
var identifierSegment = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

type probe struct {
	// parameter names what is malformed
	parameter string
	operation *operation.Operation
}

// malformedRequests returns the requests sent to op: at most one with an
// invalid JSON body and one with a wrongly typed parameter.
func malformedRequests(op *operation.Operation) ([]probe, error) {
	var probes []probe

	if hasBody(op) {
		malformed, err := op.Clone()
		if err != nil {
			return nil, err
		}
		malformed.Body = []byte(`{"vulnapi":`)
		if malformed.Header == nil {
			malformed.Header = http.Header{}
		}
		malformed.Header.Set("Content-Type", "application/json")
		probes = append(probes, probe{parameter: "body", operation: malformed})
	}

	malformed, err := op.Clone()
	if err != nil {
		return nil, err
	}
	if parameter := malformParameter(malformed); parameter != "" {
		probes = append(probes, probe{parameter: parameter, operation: malformed})
	}

	return probes, nil
}

func hasBody(op *operation.Operation) bool {
	return len(op.Body) > 0 || op.Method == http.MethodPost || op.Method == http.MethodPut || op.Method == http.MethodPatch
}

// malformParameter sets invalidValue to the last path parameter of op, or
// else to its first query parameter, and returns the parameter's name.
func malformParameter(op *operation.Operation) string {
	segments := strings.Split(op.URL.Path, "/")
	if i, name := pathParameter(op, segments); i >= 0 {
		segments[i] = invalidValue
		op.URL.Path, op.URL.RawPath = strings.Join(segments, "/"), ""
		return name
	}

	query := op.URL.Query()
	if len(query) == 0 {
		return ""
	}
	name := slices.Sorted(maps.Keys(query))[0]
	query.Set(name, invalidValue)
	op.URL.RawQuery = query.Encode()
	return name
}

func pathParameter(op *operation.Operation, segments []string) (int, string) {
	if docPath := op.GetOpenAPIDocPath(); docPath != nil {
		// the URL may prefix the template with a base path: align their ends
		template := strings.Split(*docPath, "/")
		offset := len(segments) - len(template)
		for i := len(template) - 1; i >= 0 && i+offset >= 0; i-- {
			if strings.HasPrefix(template[i], "{") {
				return i + offset, strings.Trim(template[i], "{}")
			}
		}
		return -1, ""
	}

	for i := len(segments) - 1; i >= 0; i-- {
		if identifierSegment.MatchString(segments[i]) {
			return i, "path"
		}
	}
	return -1, ""
}
