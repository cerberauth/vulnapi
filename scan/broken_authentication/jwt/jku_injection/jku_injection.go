// Package jkuinjection runs jwtop's jku_injection crack check as a
// vulnapi check.
package jkuinjection

import (
	jkuinjection "github.com/cerberauth/jwtop/jwt/crack/checks/jku_injection"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = checkbase.WithLink(jkuinjection.Def, "https://www.cerberauth.com/docs/security-testing/vulnerabilities/cwe-345-insufficient-verification-of-data-authenticity/jwt-jku-injection/?utm_source=vulnapi-report")

var Check = checkbase.Check(jkuinjection.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "jkuinjection")
}
