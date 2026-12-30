package discover

import (
	"bytes"
	"net/http"
	"path"
	"regexp"
	"strings"
)

// contentSignature tells whether a response holds what a probed path is
// expected to serve. It is also applied to the response of a missing path: a
// signature matching both is not reported.
type contentSignature = func(status int, header http.Header, body []byte) bool

var (
	envAssignment = regexp.MustCompile(`(?m)^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*=`)
	yamlKey       = regexp.MustCompile(`(?m)^[A-Za-z_][\w.-]*:(\s|$)`)
)

// isPage accepts any successful response, for paths serving an HTML page.
func isPage(status int, _ http.Header, _ []byte) bool {
	return status == http.StatusOK
}

// isDocument rejects the HTML pages applications answer missing paths with.
func isDocument(status int, header http.Header, body []byte) bool {
	start := bytes.ToLower(bytes.TrimSpace(body[:min(len(body), 512)]))
	return isPage(status, header, body) &&
		!bytes.HasPrefix(start, []byte("<!doctype html")) && !bytes.HasPrefix(start, []byte("<html"))
}

// isFile is a document with a content.
func isFile(status int, header http.Header, body []byte) bool {
	return isDocument(status, header, body) && len(bytes.TrimSpace(body)) > 0
}

func startsWith(prefixes ...string) contentSignature {
	return func(status int, header http.Header, body []byte) bool {
		trimmed := bytes.TrimSpace(body)
		for _, prefix := range prefixes {
			if bytes.HasPrefix(trimmed, []byte(prefix)) {
				return isFile(status, header, body)
			}
		}
		return false
	}
}

func matching(pattern *regexp.Regexp) contentSignature {
	return func(status int, header http.Header, body []byte) bool {
		return isFile(status, header, body) && pattern.Match(body)
	}
}

func mentions(words ...string) contentSignature {
	return func(status int, _ http.Header, body []byte) bool {
		lower := bytes.ToLower(body)
		for _, word := range words {
			if bytes.Contains(lower, []byte(word)) {
				return status == http.StatusOK
			}
		}
		return false
	}
}

// fileSignature returns the signature expected of the file at p, from its name.
func fileSignature(p string) contentSignature {
	if p == "" || strings.HasSuffix(p, "/") {
		return isPage
	}

	name := strings.ToLower(path.Base(p))
	switch ext := path.Ext(name); {
	case name == ".ds_store":
		return startsWith("\x00\x00\x00\x01Bud1")
	case strings.HasPrefix(name, ".env"):
		return matching(envAssignment)
	case ext == ".html" || ext == ".htm":
		return isPage
	case ext == ".json":
		return startsWith("{", "[")
	case ext == ".yml" || ext == ".yaml":
		return matching(yamlKey)
	case ext == ".xml":
		return startsWith("<")
	case ext == ".zip" || ext == ".jar" || ext == ".war":
		return startsWith("PK")
	case ext == ".gz" || ext == ".tgz":
		return startsWith("\x1f\x8b")
	default:
		return isFile
	}
}

// secListSignature returns the signature of the path p of the embedded sec
// list listName.
func secListSignature(listName, p string) contentSignature {
	switch listName {
	case "swagger.txt":
		return mentions("swagger", "openapi", "redoc")
	case "graphql.txt":
		return mentions("graphql", "graphiql", "playground", `"data"`, `"errors"`)
	case "healthcheck.txt":
		return isDocument
	case "well-known.txt":
		return isFile
	default:
		return fileSignature(p)
	}
}
