// Package findings holds the finding types vulnapi's checks report, one
// definition file per finding, merged with the jwtop and proxyaudit findings
// of the checks it reuses.
package findings

import (
	"embed"
	"slices"

	"github.com/cerberauth/harnessx/checkdef"
	jwtopfindings "github.com/cerberauth/jwtop/findings"
	proxyauditfindings "github.com/cerberauth/proxyaudit/findings"
)

//go:embed *.yaml
var files embed.FS

const noImpactVector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"

// informational lists the proxyaudit findings vulnapi scores 0.0: its checks
// only observe a hardening gap or a possible exposure, which must not reach
// the default --severity-threshold on its own.
var informational = []string{
	"config-file-exposure",
	"cookie-missing-httponly",
	"cookie-missing-secure",
	"cookie-weak-samesite",
	"cors-wildcard-origin",
	"http-method-override-accepted",
	"missing-content-security-policy",
	"missing-x-content-type-options",
	"server-banner-disclosure",
}

// Catalog is the vulnapi finding catalog, jwtop's and proxyaudit's included.
var Catalog = checkdef.MustLoadCatalog("findings", files, "*.yaml").
	MustMerge("findings", jwtopfindings.Catalog, withoutScore(proxyauditfindings.Catalog, informational))

// withoutScore returns c with the findings of ids scored 0.0.
func withoutScore(c *checkdef.Catalog, ids []string) *checkdef.Catalog {
	defs := c.All()
	for i := range defs {
		if slices.Contains(ids, defs[i].ID) {
			defs[i].CVSSVector, defs[i].CVSSScore = noImpactVector, 0
		}
	}
	rescored, err := checkdef.NewCatalog(defs...)
	if err != nil {
		panic("findings: failed to rescore findings: " + err.Error())
	}
	return rescored
}
