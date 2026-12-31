package scenario

import (
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/scan"
)

// NewCatalogEngine returns a harnessx engine with every check of registry.
// Checks that only fetch data for others report no finding and are registered
// as internal, so the catalog hides them.
func NewCatalogEngine(registry *scan.Registry) (*harnessx.Engine, error) {
	engine := harnessx.New()
	for _, registration := range registry.All() {
		if err := engine.Register(registration.Check); err != nil {
			return nil, err
		}
	}
	return engine, nil
}
