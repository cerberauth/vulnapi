// Package kidpathtraversal runs jwtop's kid_path_traversal crack check
// as a vulnapi check.
package kidpathtraversal

import (
	kidpathtraversal "github.com/cerberauth/jwtop/jwt/crack/checks/kid_path_traversal"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = kidpathtraversal.Def

var Check = checkbase.Check(kidpathtraversal.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "jwt.kid_injection", "kid_path_traversal", "kidinjection (path)")
}
