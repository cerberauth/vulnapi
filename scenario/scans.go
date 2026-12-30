package scenario

import (
	"slices"

	"github.com/cerberauth/harnessx"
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
	functionreplay "github.com/cerberauth/vulnapi/scan/broken_authorization/function_replay"
	objectreplay "github.com/cerberauth/vulnapi/scan/broken_authorization/object_replay"
	acceptunauthenticated "github.com/cerberauth/vulnapi/scan/discover/accept_unauthenticated"
	fingerprint "github.com/cerberauth/vulnapi/scan/discover/fingerprint"
	"github.com/cerberauth/vulnapi/scan/injection"
	injectioncommand "github.com/cerberauth/vulnapi/scan/injection/command"
	injectioncrlf "github.com/cerberauth/vulnapi/scan/injection/crlf"
	injectionldap "github.com/cerberauth/vulnapi/scan/injection/ldap"
	injectionopenredirect "github.com/cerberauth/vulnapi/scan/injection/open_redirect"
	injectionsql "github.com/cerberauth/vulnapi/scan/injection/sql"
	injectionxpath "github.com/cerberauth/vulnapi/scan/injection/xpath"
	injectionxxe "github.com/cerberauth/vulnapi/scan/injection/xxe"
	httpcookiesfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_fetch"
	httpcookiesnothttponly "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_not_http_only"
	httpcookiesnotsecure "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_not_secure"
	httpcookiessamesitenone "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_same_site_none"
	httpcookieswithoutexpires "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_without_expires"
	httpcookieswithoutsamesite "github.com/cerberauth/vulnapi/scan/misconfiguration/http_cookies_without_same_site"
	httpdirectorylisting "github.com/cerberauth/vulnapi/scan/misconfiguration/http_directory_listing"
	httpheaderscachecontrolauthenticated "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cache_control_authenticated"
	httpheaderscontentoptionsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_content_options_missing"
	httpheaderscorsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_missing"
	httpheaderscorsnullorigin "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_null_origin"
	httpheaderscorsoriginreflection "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_origin_reflection"
	httpheaderscorsweakoriginmatching "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_weak_origin_matching"
	httpheaderscorswildcard "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_wildcard"
	httpheaderscorswildcardcredentials "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cors_wildcard_credentials"
	httpheaderscspframeancestorsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_csp_frame_ancestors_missing"
	httpheaderscspmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_csp_missing"
	httpheaderscspunsafeinline "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_csp_unsafe_inline"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	httpheadersframeoptionsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_frame_options_missing"
	httpheadershstsmaxagetooshort "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_hsts_max_age_too_short"
	httpheadershstsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_hsts_missing"
	httpheaderspermissionspolicymissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_permissions_policy_missing"
	httpheadersreferrerpolicy "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_referrer_policy"
	httpheadersversiondisclosure "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_version_disclosure"
	httpmethodoverride "github.com/cerberauth/vulnapi/scan/misconfiguration/http_method_override"
	httpmethodoverrideauthbypass "github.com/cerberauth/vulnapi/scan/misconfiguration/http_method_override_auth_bypass"
	httptrace "github.com/cerberauth/vulnapi/scan/misconfiguration/http_trace"
	httptrack "github.com/cerberauth/vulnapi/scan/misconfiguration/http_track"
	httpverboseerrors "github.com/cerberauth/vulnapi/scan/misconfiguration/http_verbose_errors"
	proxycors "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_cors"
	proxyheaders "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_headers"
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

// CommonChecks returns the checks every API scan runs.
func CommonChecks() []harnessx.Check {
	return append([]harnessx.Check{
		fingerprint.Check,

		acceptunauthenticated.Check,
		authenticationbypass.Check,

		objectreplay.Check,
		functionreplay.Check,

		tlsfetch.Check,
		tlshttpaccepted.Check,
		tlscertificateuntrusted.Check,
		tlscertificateexpired.Check,
		tlscertificatehostnamemismatch.Check,
		tlsprotocoldeprecated.Check,
		tlscipherweak.Check,
		tlsforwardsecrecymissing.Check,
		tlsheartbleed.Check,
		tlsdrown.Check,
		tlsrobot.Check,
		jwtcheckbase.ProbeCtxCheck,
		jwtcheckbase.BaselineCheck,
		jwtnoverification.Check,
		jwtalgnone.Check,
		jwtblanksecret.Check,
		jwtnullsignature.Check,
		jwthmacconfusion.Check,
		jwtpsychicsignature.Check,
		jwtkidsqlinjection.Check,
		jwtkidpathtraversal.Check,
		jwtjwkinjection.Check,
		jwtjkuinjection.Check,
		jwtx5cinjection.Check,
		jwtx5uinjection.Check,
		jwtweaksecret.Check,
		jwttimestamptampering.Check,
		jwtfuzz.Check,
		jwtmissingexpiry.Check,
		jwtlonglifetime.Check,
		jwtexpiredaccepted.Check,
		jwtaudiencenotvalidated.Check,
		jwtissuernotvalidated.Check,
		jwtclaimremoval.Check,
		jwtscopenotvalidated.Check,

		httpcookiesfetch.Check,
		httpcookiesnothttponly.Check,
		httpcookiesnotsecure.Check,
		httpcookiessamesitenone.Check,
		httpcookieswithoutsamesite.Check,
		httpcookieswithoutexpires.Check,

		httpheadersfetch.Check,
		httpheaderscontentoptionsmissing.Check,
		httpheaderscorsmissing.Check,
		httpheaderscorswildcard.Check,
		httpheaderscorsoriginreflection.Check,
		httpheaderscorsnullorigin.Check,
		httpheaderscorswildcardcredentials.Check,
		httpheaderscorsweakoriginmatching.Check,
		httpheaderscspframeancestorsmissing.Check,
		httpheaderscspmissing.Check,
		httpheadersframeoptionsmissing.Check,
		httpheadershstsmissing.Check,
		httpheadershstsmaxagetooshort.Check,
		httpheaderscspunsafeinline.Check,
		httpheaderspermissionspolicymissing.Check,
		httpheadersreferrerpolicy.Check,
		httpheaderscachecontrolauthenticated.Check,

		httpmethodoverride.Check,
		httpmethodoverrideauthbypass.Check,
		httptrace.Check,
		httptrack.Check,

		httpheadersversiondisclosure.Check,
		httpverboseerrors.Check,
		httpdirectorylisting.Check,
		injection.BaselineCheck,
		injectioncommand.Check,
		injectioncrlf.Check,
		injectionldap.Check,
		injectionopenredirect.Check,
		injectionsql.Check,
		injectionxpath.Check,
		injectionxxe.Check,
	}, slices.Concat(proxyheaders.Checks(), proxycors.Checks())...)
}

func WithAllCommonScans(s *scan.Scan) *scan.Scan {
	for _, check := range CommonChecks() {
		s.AddCheck(check)
	}
	return s
}
