// Package x5uinjection runs jwtop's x5u_injection crack check as a
// vulnapi check.
package x5uinjection

import (
	x5uinjection "github.com/cerberauth/jwtop/jwt/crack/checks/x5u_injection"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = x5uinjection.Def

var Check = checkbase.Check(x5uinjection.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "x5uinjection")
}
