// Package hmacconfusion runs jwtop's hmac_confusion crack check as a
// vulnapi check.
package hmacconfusion

import (
	hmacconfusion "github.com/cerberauth/jwtop/jwt/crack/checks/hmac_confusion"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = checkbase.WithLink(hmacconfusion.Def, "https://www.cerberauth.com/docs/security-testing/vulnerabilities/cwe-345-insufficient-verification-of-data-authenticity/jwt-algorithm-confusion/?utm_source=vulnapi-report")

var Check = checkbase.Check(hmacconfusion.Check.ID)

func init() {
	scan.RegisterLegacyCheckIDAlias(string(Check.ID), "jwt.algorithm_confusion", "hmacconfusion")
}
