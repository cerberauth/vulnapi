package expiredaccepted

import (
	expiredaccepted "github.com/cerberauth/jwtop/jwt/crack/checks/expired_accepted"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = expiredaccepted.Def

var Check = checkbase.Check(expiredaccepted.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID)}
