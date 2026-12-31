package openapi

import (
	"log/slog"
	"math/rand/v2"
	"net/url"

	"github.com/getkin/kin-openapi/openapi3"
)

type OpenAPI struct {
	baseUrl *url.URL
	// docURL is the URL the document was loaded from, if any.
	docURL *url.URL

	Doc *openapi3.T

	// PreferredMediaType is the request body media type used when an operation
	// offers it.
	PreferredMediaType string

	skipped []SkippedOperation

	// IncludeOptionalParams also sends the parameters which are not required.
	IncludeOptionalParams bool

	seed uint64

	// Logger receives the warnings about the document, discarded when nil.
	Logger *slog.Logger
}

func NewOpenAPI(doc *openapi3.T) *OpenAPI {
	return &OpenAPI{Doc: doc}
}

// SetSeed seeds the generation of the example values, 0 picking a random seed.
func (openapi *OpenAPI) SetSeed(seed uint64) *OpenAPI {
	openapi.seed = seed
	return openapi
}

// Seed returns the seed of the example values, chosen at random the first time
// when none was set.
func (openapi *OpenAPI) Seed() uint64 {
	for openapi.seed == 0 {
		openapi.seed = uint64(rand.Uint32()) //nolint:gosec // reproducibility, not secrecy
	}
	return openapi.seed
}

// SkippedOperation is an operation of the document which cannot be scanned.
type SkippedOperation struct {
	Method string
	Path   string
	Reason string
}

// SkippedOperations lists the operations the last call to Operations left out.
func (openapi *OpenAPI) SkippedOperations() []SkippedOperation {
	return openapi.skipped
}
