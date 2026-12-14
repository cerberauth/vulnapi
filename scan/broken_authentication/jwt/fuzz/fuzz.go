// Package fuzz runs jwtop's fuzz (claim-mutation) crack check as a
// vulnapi check.
package fuzz

import (
	fuzz "github.com/cerberauth/jwtop/jwt/crack/checks/fuzz"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = fuzz.Def

var Check = checkbase.Check(fuzz.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "jwt.claim_fuzzing", "fuzz")
}
