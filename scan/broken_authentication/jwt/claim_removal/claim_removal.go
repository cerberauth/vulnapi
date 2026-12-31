package claimremoval

import (
	claimremoval "github.com/cerberauth/jwtop/jwt/crack/checks/claim_removal"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = claimremoval.Def

var Check = checkbase.Check(claimremoval.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID)}
