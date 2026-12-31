// Package x5cinjection runs jwtop's x5c_injection crack check as a
// vulnapi check.
package x5cinjection

import (
	x5cinjection "github.com/cerberauth/jwtop/jwt/crack/checks/x5c_injection"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = x5cinjection.Def

var Check = checkbase.Check(x5cinjection.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "x5cinjection")}
