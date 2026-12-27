package claimremoval

import (
	claimremoval "github.com/cerberauth/jwtop/jwt/crack/checks/claim_removal"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = checkbase.WithLink(claimremoval.Def, "https://www.cerberauth.com/docs/security-testing/vulnerabilities/cwe-287-improper-authentication/jwt-claims-not-validated/?utm_source=vulnapi-report")

var Check = checkbase.Check(claimremoval.Check.ID)
