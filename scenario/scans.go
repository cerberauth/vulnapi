package scenario

import (
	"github.com/cerberauth/vulnapi/scan"
	authenticationbypass "github.com/cerberauth/vulnapi/scan/broken_authentication/authentication_bypass"
	jwtalgnone "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/alg_none"
	jwtaudiencenotvalidated "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/audience_not_validated"
	jwtblanksecret "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/blank_secret"
	jwtcheckbase "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
	jwtclaimremoval "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/claim_removal"
	jwtexpiredaccepted "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/expired_accepted"
	jwtfuzz "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/fuzz"
	jwthmacconfusion "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/hmac_confusion"
	jwtissuernotvalidated "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/issuer_not_validated"
	jwtjkuinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/jku_injection"
	jwtjwkinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/jwk_injection"
	jwtkidpathtraversal "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/kid_path_traversal"
	jwtkidsqlinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/kid_sql_injection"
	jwtlonglifetime "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/long_lifetime"
	jwtmissingexpiry "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/missing_expiry"
	jwtnoverification "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/no_verification"
	jwtnullsignature "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/null_signature"
	jwtpsychicsignature "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/psychic_signature"
	jwtscopenotvalidated "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/scope_not_validated"
	jwttimestamptampering "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/timestamp_tampering"
	jwtweaksecret "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/weak_secret"
	jwtx5cinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/x5c_injection"
	jwtx5uinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/x5u_injection"
	acceptunauthenticated "github.com/cerberauth/vulnapi/scan/discover/accept_unauthenticated"
	fingerprint "github.com/cerberauth/vulnapi/scan/discover/fingerprint"
	httpcookiesfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_fetch"
	httpcookiesnothttponly "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_not_http_only"
	httpcookiesnotsecure "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_not_secure"
	httpcookiessamesitenone "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_same_site_none"
	httpcookieswithoutexpires "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_without_expires"
	httpcookieswithoutsamesite "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_without_same_site"
	httpheaderscontentoptionsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_content_options_missing"
	httpheaderscorsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_missing"
	httpheaderscorsoriginreflection "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_origin_reflection"
	httpheaderscorswildcard "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_wildcard"
	httpheaderscspframeancestorsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_csp_frame_ancestors_missing"
	httpheaderscspmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_csp_missing"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	httpheadersframeoptionsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_frame_options_missing"
	httpheadershstsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_hsts_missing"
	httpmethodoverride "github.com/cerberauth/vulnapi/scan/misconfiguration/http_method_override"
	httpmethodoverrideauthbypass "github.com/cerberauth/vulnapi/scan/misconfiguration/http_method_override_auth_bypass"
	httptrace "github.com/cerberauth/vulnapi/scan/misconfiguration/http_trace"
	httptrack "github.com/cerberauth/vulnapi/scan/misconfiguration/http_track"
	tlscertificateexpired "github.com/cerberauth/vulnapi/scan/tls/certificate_expired"
	tlscertificatehostnamemismatch "github.com/cerberauth/vulnapi/scan/tls/certificate_hostname_mismatch"
	tlscertificateuntrusted "github.com/cerberauth/vulnapi/scan/tls/certificate_untrusted"
	tlscipherweak "github.com/cerberauth/vulnapi/scan/tls/cipher_weak"
	tlsdrown "github.com/cerberauth/vulnapi/scan/tls/drown"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
	tlsforwardsecrecymissing "github.com/cerberauth/vulnapi/scan/tls/forward_secrecy_missing"
	tlsheartbleed "github.com/cerberauth/vulnapi/scan/tls/heartbleed"
	tlshttpaccepted "github.com/cerberauth/vulnapi/scan/tls/http_accepted"
	tlsprotocoldeprecated "github.com/cerberauth/vulnapi/scan/tls/protocol_deprecated"
	tlsrobot "github.com/cerberauth/vulnapi/scan/tls/robot"
)

func WithAllCommonScans(s *scan.Scan) *scan.Scan {
	s.AddCheck(fingerprint.Check)

	s.AddCheck(acceptunauthenticated.Check)
	s.AddCheck(authenticationbypass.Check)

	s.AddCheck(tlsfetch.Check)
	s.AddCheck(tlshttpaccepted.Check)
	s.AddCheck(tlscertificateuntrusted.Check)
	s.AddCheck(tlscertificateexpired.Check)
	s.AddCheck(tlscertificatehostnamemismatch.Check)
	s.AddCheck(tlsprotocoldeprecated.Check)
	s.AddCheck(tlscipherweak.Check)
	s.AddCheck(tlsforwardsecrecymissing.Check)
	s.AddCheck(tlsheartbleed.Check)
	s.AddCheck(tlsdrown.Check)
	s.AddCheck(tlsrobot.Check)
	s.AddCheck(jwtcheckbase.ProbeCtxCheck)
	s.AddCheck(jwtcheckbase.BaselineCheck)
	s.AddCheck(jwtnoverification.Check)
	s.AddCheck(jwtalgnone.Check)
	s.AddCheck(jwtblanksecret.Check)
	s.AddCheck(jwtnullsignature.Check)
	s.AddCheck(jwthmacconfusion.Check)
	s.AddCheck(jwtpsychicsignature.Check)
	s.AddCheck(jwtkidsqlinjection.Check)
	s.AddCheck(jwtkidpathtraversal.Check)
	s.AddCheck(jwtjwkinjection.Check)
	s.AddCheck(jwtjkuinjection.Check)
	s.AddCheck(jwtx5cinjection.Check)
	s.AddCheck(jwtx5uinjection.Check)
	s.AddCheck(jwtweaksecret.Check)
	s.AddCheck(jwttimestamptampering.Check)
	s.AddCheck(jwtfuzz.Check)
	s.AddCheck(jwtmissingexpiry.Check)
	s.AddCheck(jwtlonglifetime.Check)
	s.AddCheck(jwtexpiredaccepted.Check)
	s.AddCheck(jwtaudiencenotvalidated.Check)
	s.AddCheck(jwtissuernotvalidated.Check)
	s.AddCheck(jwtclaimremoval.Check)
	s.AddCheck(jwtscopenotvalidated.Check)

	s.AddCheck(httpcookiesfetch.Check)
	s.AddCheck(httpcookiesnothttponly.Check)
	s.AddCheck(httpcookiesnotsecure.Check)
	s.AddCheck(httpcookiessamesitenone.Check)
	s.AddCheck(httpcookieswithoutsamesite.Check)
	s.AddCheck(httpcookieswithoutexpires.Check)

	s.AddCheck(httpheadersfetch.Check)
	s.AddCheck(httpheaderscontentoptionsmissing.Check)
	s.AddCheck(httpheaderscorsmissing.Check)
	s.AddCheck(httpheaderscorswildcard.Check)
	s.AddCheck(httpheaderscorsoriginreflection.Check)
	s.AddCheck(httpheaderscspframeancestorsmissing.Check)
	s.AddCheck(httpheaderscspmissing.Check)
	s.AddCheck(httpheadersframeoptionsmissing.Check)
	s.AddCheck(httpheadershstsmissing.Check)

	s.AddCheck(httpmethodoverride.Check)
	s.AddCheck(httpmethodoverrideauthbypass.Check)
	s.AddCheck(httptrace.Check)
	s.AddCheck(httptrack.Check)

	return s
}
