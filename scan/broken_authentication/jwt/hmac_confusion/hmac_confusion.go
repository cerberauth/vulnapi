// Package hmacconfusion runs jwtop's hmac_confusion crack check as a
// vulnapi check.
package hmacconfusion

import (
	hmacconfusion "github.com/cerberauth/jwtop/jwt/crack/checks/hmac_confusion"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = hmacconfusion.Def

var Check = checkbase.Check(hmacconfusion.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "jwt.algorithm_confusion", "hmacconfusion")}
