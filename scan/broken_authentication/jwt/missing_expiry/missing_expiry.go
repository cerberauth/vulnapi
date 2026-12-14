package missingexpiry

import (
	missingexpiry "github.com/cerberauth/jwtop/jwt/crack/checks/missing_expiry"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = missingexpiry.Def

var Check = checkbase.Check(missingexpiry.Check.ID)
