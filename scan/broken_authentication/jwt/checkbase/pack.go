package checkbase

import (
	"context"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/embed"
	"github.com/cerberauth/jwtop/jwt/crack"
	jwtopcheckbase "github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/cerberauth/vulnapi/scan"
)

// packIDs are the jwtop checks vulnapi runs; their dependencies come along.
// The jku and x5u injections are vulnapi's own, see callbackcheck.
var packIDs = []harnessx.CheckID{
	"jwt.no_verification",
	"jwt.alg_none",
	"jwt.blank_secret",
	"jwt.null_signature",
	"jwt.hmac_confusion",
	"jwt.psychic_signature",
	"jwt.kid_sql_injection",
	"jwt.kid_path_traversal",
	"jwt.jwk_injection",
	"jwt.x5c_injection",
	"jwt.weak_secret",
	"jwt.timestamp_tampering",
	"jwt.fuzz",
	"jwt.missing_expiry",
	"jwt.long_lifetime",
	"jwt.expired_accepted",
	"jwt.audience_not_validated",
	"jwt.issuer_not_validated",
	"jwt.claim_removal",
	"jwt.scope_not_validated",
}

// weakSecretCheckID is the check cracking the secret of the token offline.
const weakSecretCheckID harnessx.CheckID = "jwt.weak_secret"

var checks = func() []harnessx.Check {
	pack, err := embed.Select(crack.Checks(), packIDs...)
	if err != nil {
		panic(err)
	}
	checks := embed.MustChecks(pack, embed.Options{
		Scope:     harnessx.ScopePerResource,
		ContextID: ProbeCtxCheckID,
		Skip:      SkipUnlessJWT(),
		Context: func(_ context.Context, target harnessx.Target, resource *harnessx.Resource) (any, error) {
			options := scan.GetTargetOptions(target)
			return buildProbeCtx(*resource, options.JWT, options.DryRun)
		},
	})
	for i, check := range checks {
		switch check.ID {
		case ProbeCtxCheckID, jwtopcheckbase.CheckIDBaseline:
			checks[i].Internal = true
		case weakSecretCheckID:
			checks[i] = crackOncePerToken(check)
		}
	}
	return checks
}()

// crackOncePerToken reuses the result of check between the operations of a scan
// sending the same token.
func crackOncePerToken(check harnessx.Check) harnessx.Check {
	run := check.RunResource
	check.RunResource = func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		probeCtxResult, _ := store.GetForResource(ProbeCtxCheckID, resource.ID)
		pctx, ok := harnessx.DataAs[*jwtopcheckbase.ProbeCtx](probeCtxResult)
		if !ok {
			return run(ctx, target, resource, store)
		}
		result, secret, err := scan.GetTargetOptions(target).CrackCache.Crack(pctx.TokenString, func() (harnessx.Result, string, error) {
			result, err := run(ctx, target, resource, store)
			return result, pctx.CrackedHMACSecret, err
		})
		// the checks depending on this one re-sign tokens with the secret
		if secret != "" {
			pctx.CrackedHMACSecret = secret
		}
		return result, err
	}
	return check
}

// Checks returns the embedded jwtop checks, with the internal context and
// baseline checks first.
func Checks() []harnessx.Check {
	return append([]harnessx.Check(nil), checks...)
}

// Check returns the embedded jwtop check with id.
func Check(id harnessx.CheckID) harnessx.Check {
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	panic("jwt: no embedded check " + string(id))
}

// ProbeCtxCheck builds the pack context of each JWT-bearing resource.
var ProbeCtxCheck = Check(ProbeCtxCheckID)

// BaselineCheck captures the baseline response of each JWT-bearing resource.
var BaselineCheck = Check(jwtopcheckbase.CheckIDBaseline)
