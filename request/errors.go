package request

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"syscall"
)

// ConnectionError tells in one line why a target cannot be reached and what to
// do about it. It unwraps to the underlying error.
type ConnectionError struct {
	Message string
	Err     error
}

func (e *ConnectionError) Error() string { return e.Message }

func (e *ConnectionError) Unwrap() error { return e.Err }

// ExplainConnectionError turns the common failures to connect to target into a
// ConnectionError, and returns any other err unchanged.
func ExplainConnectionError(target *url.URL, err error) error {
	message := connectionProblem(err)
	if message == "" {
		return err
	}
	return &ConnectionError{Message: fmt.Sprintf("%s://%s: %s", target.Scheme, target.Host, message), Err: err}
}

func connectionProblem(err error) string {
	const insecure = " (use -k/--insecure to scan anyway)"

	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var authority x509.UnknownAuthorityError
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.As(err, &hostname):
		return "the certificate is issued for another host name than " + hostname.Host + insecure
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "the certificate is expired or not yet valid" + insecure
	case errors.As(err, &authority):
		return "the certificate is not signed by a trusted authority" + insecure
	case errors.As(err, &invalid), errors.As(err, &verification):
		return "the certificate is not valid" + insecure
	case errors.Is(err, http.ErrSchemeMismatch):
		return "the server answers plain HTTP, use http:// instead of https://"
	case errors.As(err, &record):
		return "the server does not speak TLS on this port, try http://"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused, check that the server runs and listens on this port"
	case errors.As(err, &dns):
		return "the host name cannot be resolved"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "the server did not answer in time, check the address or raise --max-time"
	}
	return ""
}
