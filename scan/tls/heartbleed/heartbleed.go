package heartbleed

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	paheartbleed "github.com/cerberauth/proxyaudit/proxy/checks/tls/heartbleed"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("heartbleed", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, paheartbleed.Check.ID, paheartbleed.CodeHeartbleed)
