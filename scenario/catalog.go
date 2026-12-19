package scenario

import (
	"slices"

	"github.com/cerberauth/harnessx"
)

// NewCatalogEngine returns a harnessx engine with every check a scan or a
// discovery can run registered once. Checks that only fetch data for others
// report no finding and are registered as internal, so the catalog hides them.
func NewCatalogEngine() (*harnessx.Engine, error) {
	var checks []harnessx.Check
	seen := map[harnessx.CheckID]bool{}
	for _, check := range slices.Concat(CommonChecks(), GraphQLChecks(), DiscoverAPIChecks()) {
		if !seen[check.ID] {
			seen[check.ID] = true
			check.Internal = check.Internal || len(check.Findings) == 0
			checks = append(checks, check)
		}
	}
	engine := harnessx.New()
	if err := engine.Register(checks...); err != nil {
		return nil, err
	}
	return engine, nil
}
