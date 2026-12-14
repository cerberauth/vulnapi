// Package jwkinjection runs jwtop's jwk_injection crack check as a
// vulnapi check.
package jwkinjection

import (
	jwkinjection "github.com/cerberauth/jwtop/jwt/crack/checks/jwk_injection"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = jwkinjection.Def

var Check = checkbase.Check(jwkinjection.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "jwkinjection")
}
