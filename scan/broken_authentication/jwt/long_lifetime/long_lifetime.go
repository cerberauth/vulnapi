package longlifetime

import (
	longlifetime "github.com/cerberauth/jwtop/jwt/crack/checks/long_lifetime"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = longlifetime.Def

var Check = checkbase.Check(longlifetime.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID)}
