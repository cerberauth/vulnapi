package httpheaderscorsoriginreflection

import (
	_ "embed"

	"github.com/cerberauth/proxyaudit/proxy/checks/headers/cors"
	"github.com/cerberauth/vulnapi/findings"
	proxycors "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_cors"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_cors_origin_reflection", checkYAML)

var Check = proxycors.NewCheck(Def, cors.CodeReflectionWithCookies, cors.CodeReflection, cors.CodePreflightAnyOrigin)
