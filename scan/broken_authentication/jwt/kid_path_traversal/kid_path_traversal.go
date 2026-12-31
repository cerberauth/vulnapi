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

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "jwt.kid_injection", "kid_path_traversal", "kidinjection (path)")}
