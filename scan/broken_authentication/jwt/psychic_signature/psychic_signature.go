// Package psychicsignature runs jwtop's psychic_signature crack check as
// a vulnapi check.
package psychicsignature

import (
	psychicsignature "github.com/cerberauth/jwtop/jwt/crack/checks/psychic_signature"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = checkbase.WithLink(psychicsignature.Def, "https://www.cerberauth.com/docs/security-testing/vulnerabilities/cwe-345-insufficient-verification-of-data-authenticity/jwt-psychic-signature/?utm_source=vulnapi-report")

var Check = checkbase.Check(psychicsignature.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "psychicsig")
}
