// Package psychicsignature runs jwtop's psychic_signature crack check as
// a vulnapi check.
package psychicsignature

import (
	psychicsignature "github.com/cerberauth/jwtop/jwt/crack/checks/psychic_signature"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = psychicsignature.Def

var Check = checkbase.Check(psychicsignature.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "psychicsig")}
