// Package findings holds the finding types vulnapi's checks report, one
// definition file per finding, merged with the jwtop and proxyaudit findings
// of the checks it reuses.
package findings

import (
	"embed"

	"github.com/cerberauth/harnessx/checkdef"
	jwtopfindings "github.com/cerberauth/jwtop/findings"
	proxyauditfindings "github.com/cerberauth/proxyaudit/findings"
)

//go:embed *.yaml
var files embed.FS

// Catalog is the vulnapi finding catalog, jwtop's and proxyaudit's included.
var Catalog = checkdef.MustLoadCatalog("findings", files, "*.yaml").MustMerge("findings", jwtopfindings.Catalog, proxyauditfindings.Catalog)
