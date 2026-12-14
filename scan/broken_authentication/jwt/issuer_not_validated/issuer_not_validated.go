package issuernotvalidated

import (
	issuernotvalidated "github.com/cerberauth/jwtop/jwt/crack/checks/issuer_not_validated"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = issuernotvalidated.Def

var Check = checkbase.Check(issuernotvalidated.Check.ID)
