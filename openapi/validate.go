package openapi

import (
	"context"
	"fmt"
)

func (openapi *OpenAPI) Validate(ctx context.Context) error {
	if openapi.BaseUrl() == nil {
		return fmt.Errorf("no valid base url has been found in OpenAPI file")
	}

	return nil
}

// ValidateSpec reports where the document does not follow the OpenAPI
// specification. Such documents can usually still be scanned.
func (openapi *OpenAPI) ValidateSpec(ctx context.Context) error {
	return openapi.Doc.Validate(ctx)
}
