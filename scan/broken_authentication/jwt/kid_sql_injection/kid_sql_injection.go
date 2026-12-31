// Package kidsqlinjection runs jwtop's kid_sql_injection crack check as
// a vulnapi check.
package kidsqlinjection

import (
	kidsqlinjection "github.com/cerberauth/jwtop/jwt/crack/checks/kid_sql_injection"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = kidsqlinjection.Def

// Check iterates the table-name candidates set on the probe context
// (checkbase.KidSQLTableCandidates) itself, stopping at the first one that
// proves vulnerable.
var Check = checkbase.Check(kidsqlinjection.Check.ID)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{checkbase.Registration(Check.ID, "jwt.kid_injection", "kid_sql_injection", "kidinjection (sql)")}
