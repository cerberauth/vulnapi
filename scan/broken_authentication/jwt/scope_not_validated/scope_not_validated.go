package scopenotvalidated

import (
	scopenotvalidated "github.com/cerberauth/jwtop/jwt/crack/checks/scope_not_validated"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = scopenotvalidated.Def

var Check = checkbase.Check(scopenotvalidated.Check.ID)
