package openapi

import (
	"context"
	"errors"
	"net/url"

	"github.com/cerberauth/x/fsx"
	"github.com/getkin/kin-openapi/openapi3"
)

// LoadOption configures how a document is loaded.
type LoadOption func(*openapi3.Loader)

// WithExternalRefs resolves $ref pointing to other files or URLs. A document
// can then make the scanner read local files: only allow it for trusted ones.
func WithExternalRefs() LoadOption {
	return func(loader *openapi3.Loader) { loader.IsExternalRefsAllowed = true }
}

func newLoader(ctx context.Context, options ...LoadOption) *openapi3.Loader {
	loader := &openapi3.Loader{
		Context: ctx,

		IsExternalRefsAllowed: false,
	}
	for _, option := range options {
		option(loader)
	}

	return loader
}

func LoadFromData(ctx context.Context, data []byte, options ...LoadOption) (*OpenAPI, error) {
	doc, err := newLoader(ctx, options...).LoadFromData(data)
	if err != nil {
		return nil, err
	}

	return NewOpenAPI(doc), nil
}

func LoadOpenAPI(ctx context.Context, urlOrPath string, options ...LoadOption) (*OpenAPI, error) {
	if urlOrPath == "" {
		return nil, errors.New("url or path must not be empty")
	}

	if uri, urlerr := url.Parse(urlOrPath); urlerr == nil && uri.Hostname() != "" {
		doc, err := newLoader(ctx, options...).LoadFromURI(uri)
		if err != nil {
			return nil, err
		}

		openapi := NewOpenAPI(doc)
		docURL := *uri
		openapi.docURL = &docURL
		if openapi.BaseUrl() == nil {
			baseUri := uri
			baseUri.Path = "/"
			baseUri.RawQuery = ""
			openapi.SetBaseUrl(baseUri)
		}

		return openapi, nil
	}

	data, err := fsx.ReadFile(urlOrPath)
	if err != nil {
		return nil, err
	}

	doc, err := newLoader(ctx, options...).LoadFromDataWithPath(data, &url.URL{Path: urlOrPath})
	if err != nil {
		return nil, err
	}

	return NewOpenAPI(doc), nil
}
