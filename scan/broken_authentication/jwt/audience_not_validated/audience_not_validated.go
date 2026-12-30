package audiencenotvalidated

import (
	audiencenotvalidated "github.com/cerberauth/jwtop/jwt/crack/checks/audience_not_validated"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
)

var Def = audiencenotvalidated.Def

var Check = checkbase.Check(audiencenotvalidated.Check.ID)
