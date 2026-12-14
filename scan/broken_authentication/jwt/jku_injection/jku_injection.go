// Package jkuinjection runs jwtop's jku_injection crack check as a
// vulnapi check.
package jkuinjection

import (
	jkuinjection "github.com/cerberauth/jwtop/jwt/crack/checks/jku_injection"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = jkuinjection.Def

var Check = checkbase.Check(jkuinjection.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "jkuinjection")
}
