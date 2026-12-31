package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	jwtop "github.com/cerberauth/jwtop/jwt"
	"github.com/cerberauth/vulnapi/internal/auth"
	jwtlib "github.com/golang-jwt/jwt/v5"
)

// jwksRefreshInterval bounds how often the keys are fetched again.
const jwksRefreshInterval = time.Minute

// JWTConfig describes the tokens clients authenticate with.
type JWTConfig struct {
	Issuer   string
	Audience string
	// JWKSURL of the issuer, found through OpenID Connect discovery when empty.
	JWKSURL string
}

var errUnauthenticated = errors.New("unauthenticated")

// authenticator returns who sends a request.
type authenticator interface {
	authenticate(r *http.Request) (string, error)
}

func newAuthenticator(ctx context.Context, config Config) (authenticator, error) {
	switch {
	case config.Token != "" && config.JWT != nil:
		return nil, errors.New("use either a static token or JWT validation")
	case config.Token != "":
		return &tokenAuthenticator{sum: sha256.Sum256([]byte(config.Token))}, nil
	case config.JWT != nil:
		return newJWTAuthenticator(ctx, *config.JWT)
	}
	return loopbackAuthenticator{}, nil
}

func bearerToken(r *http.Request) (string, error) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", errUnauthenticated
	}
	return token, nil
}

// loopbackAuthenticator serves local clients only: a page whose domain
// resolves to this machine still sends its own host name.
type loopbackAuthenticator struct{}

func (loopbackAuthenticator) authenticate(r *http.Request) (string, error) {
	if !IsLoopback(r.Host) {
		return "", errUnauthenticated
	}
	return "", nil
}

type tokenAuthenticator struct{ sum [sha256.Size]byte }

func (a *tokenAuthenticator) authenticate(r *http.Request) (string, error) {
	token, err := bearerToken(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(sum[:], a.sum[:]) != 1 {
		return "", errUnauthenticated
	}
	return "", nil
}

type jwtAuthenticator struct {
	config JWTConfig
	parser *jwtlib.Parser

	mu      sync.Mutex
	keys    jwtlib.Keyfunc
	fetched time.Time
}

func newJWTAuthenticator(ctx context.Context, config JWTConfig) (*jwtAuthenticator, error) {
	if config.Issuer == "" || config.Audience == "" {
		return nil, errors.New("JWT validation needs an issuer and an audience")
	}
	if config.JWKSURL == "" {
		discovered, err := auth.DiscoverOpenIDConfiguration(ctx, nil, strings.TrimSuffix(config.Issuer, "/")+"/.well-known/openid-configuration")
		if err != nil {
			return nil, fmt.Errorf("finding the keys of the issuer: %w", err)
		}
		config.JWKSURL = discovered.JWKSURI
	}
	keys, err := jwtop.FetchJWKS(config.JWKSURL)
	if err != nil {
		return nil, err
	}
	return &jwtAuthenticator{
		config:  config,
		keys:    keys,
		fetched: time.Now(),
		parser: jwtlib.NewParser(
			jwtlib.WithIssuer(config.Issuer),
			jwtlib.WithAudience(config.Audience),
			jwtlib.WithExpirationRequired(),
			// asymmetric only: the keys are public
			jwtlib.WithValidMethods([]string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}),
		),
	}, nil
}

// key returns the key of token, fetching the keys again when they have been
// rotated since.
func (a *jwtAuthenticator) key(token *jwtlib.Token) (interface{}, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key, err := a.keys(token)
	if err == nil || time.Since(a.fetched) < jwksRefreshInterval {
		return key, err
	}
	a.fetched = time.Now()
	keys, fetchErr := jwtop.FetchJWKS(a.config.JWKSURL)
	if fetchErr != nil {
		return nil, fetchErr
	}
	a.keys = keys
	return a.keys(token)
}

func (a *jwtAuthenticator) authenticate(r *http.Request) (string, error) {
	token, err := bearerToken(r)
	if err != nil {
		return "", err
	}
	claims := jwtlib.MapClaims{}
	if _, err := a.parser.ParseWithClaims(token, claims, a.key); err != nil {
		return "", errUnauthenticated
	}
	subject, err := claims.GetSubject()
	if err != nil || subject == "" {
		return "", errUnauthenticated
	}
	return subject, nil
}
