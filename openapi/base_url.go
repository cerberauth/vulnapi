package openapi

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// expandServerURL replaces the server variables in server's URL with their
// default values.
func expandServerURL(server *openapi3.Server) string {
	serverURL := server.URL
	for name, variable := range server.Variables {
		if variable == nil {
			continue
		}
		serverURL = strings.ReplaceAll(serverURL, "{"+name+"}", variable.Default)
	}
	return serverURL
}

// serverURL returns the absolute URL of server, or nil when it is unusable.
// Server variables use their default value, and relative server URLs are
// resolved against the URL the document was loaded from.
func (openapi *OpenAPI) serverURL(server *openapi3.Server) *url.URL {
	if server == nil || server.URL == "" {
		return nil
	}

	serverUrl, err := url.Parse(expandServerURL(server))
	if err != nil {
		return nil
	}
	if serverUrl.Host == "" && openapi.docURL != nil {
		serverUrl = openapi.docURL.ResolveReference(serverUrl)
	}
	if serverUrl.Host == "" || serverUrl.Scheme == "" {
		return nil
	}

	if serverUrl.Path == "" {
		serverUrl.Path = "/"
	}
	return serverUrl
}

// BaseUrl returns the URL operations are resolved against: the URL set with
// SetBaseUrl or SetServerIndex, or else the first usable server.
func (openapi *OpenAPI) BaseUrl() *url.URL {
	if openapi.baseUrl != nil {
		return openapi.baseUrl
	}

	for _, server := range openapi.Doc.Servers {
		if serverUrl := openapi.serverURL(server); serverUrl != nil {
			openapi.SetBaseUrl(serverUrl)
			return serverUrl
		}
	}

	return nil
}

// Servers returns the URL of each server of the document.
func (openapi *OpenAPI) Servers() []string {
	var servers []string
	for _, server := range openapi.Doc.Servers {
		if server != nil {
			servers = append(servers, expandServerURL(server))
		}
	}
	return servers
}

// SetServerIndex resolves the operations against the server at index in the
// servers of the document.
func (openapi *OpenAPI) SetServerIndex(index int) error {
	var servers openapi3.Servers
	for _, server := range openapi.Doc.Servers {
		if server != nil {
			servers = append(servers, server)
		}
	}
	if index < 0 || index >= len(servers) {
		return fmt.Errorf("server index %d is out of range: the document has %d server(s)", index, len(servers))
	}
	serverUrl := openapi.serverURL(servers[index])
	if serverUrl == nil {
		return fmt.Errorf("server %d (%q) is not an absolute URL", index, servers[index].URL)
	}
	openapi.SetBaseUrl(serverUrl)
	return nil
}

func (openapi *OpenAPI) SetBaseUrl(baseUrl *url.URL) *OpenAPI {
	openapi.baseUrl = baseUrl
	return openapi
}
