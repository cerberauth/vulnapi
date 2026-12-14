// Package blanksecret runs jwtop's blank_secret crack check as a vulnapi
// check.
package blanksecret

import (
	blanksecret "github.com/cerberauth/jwtop/jwt/crack/checks/blank_secret"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = blanksecret.Def

var Check = checkbase.Check(blanksecret.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "blank_secret", "blanksecret")
}
