// Package weaksecret runs jwtop's weak_secret crack check as a vulnapi
// check.
package weaksecret

import (
	weaksecret "github.com/cerberauth/jwtop/jwt/crack/checks/weak_secret"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = weaksecret.Def

var Check = checkbase.Check(weaksecret.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "weak_secret", "secret")}
