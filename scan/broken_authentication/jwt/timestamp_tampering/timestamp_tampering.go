// Package timestamptampering runs jwtop's timestamp_tampering crack check
// as a vulnapi check.
package timestamptampering

import (
	timestamptampering "github.com/cerberauth/jwtop/jwt/crack/checks/timestamp_tampering"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = timestamptampering.Def

// Check re-signs the token with an expired exp claim. It needs the HMAC
// secret, either cracked by the weak_secret check or supplied with
// --jwt-secret.
var Check = checkbase.Check(timestamptampering.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "timestamptampering")}
