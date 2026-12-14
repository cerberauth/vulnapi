// Package algnone runs jwtop's alg_none crack check as a vulnapi check.
package algnone

import (
	algnone "github.com/cerberauth/jwtop/jwt/crack/checks/alg_none"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = algnone.Def

var Check = checkbase.Check(algnone.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "algnone")
}
