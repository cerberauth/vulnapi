package openapi

import (
	"log/slog"
	"net/url"

	"github.com/getkin/kin-openapi/openapi3"
)

type OpenAPI struct {
	baseUrl *url.URL
	// docURL is the URL the document was loaded from, if any.
	docURL *url.URL

	Doc *openapi3.T

	// Logger receives the warnings about the document, discarded when nil.
	Logger *slog.Logger
}

func NewOpenAPI(doc *openapi3.T) *OpenAPI {
	return &OpenAPI{Doc: doc}
}
