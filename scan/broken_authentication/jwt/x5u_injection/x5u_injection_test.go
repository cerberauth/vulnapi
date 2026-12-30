package x5uinjection

import (
	"crypto/x509"
	"encoding/pem"
	"testing"

	jwtpkg "github.com/cerberauth/jwtop/jwt"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2ln" //nolint:gosec // unsigned test token

func TestForge(t *testing.T) {
	key, err := jwtpkg.GenerateKey(jwtlib.SigningMethodRS256)
	require.NoError(t, err)

	forged, document, err := forge(token, jwtlib.SigningMethodRS256, key, "http://callback/cert.pem")

	require.NoError(t, err)
	block, _ := pem.Decode(document)
	require.NotNil(t, block)
	certificate, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	// the served certificate verifies the forged token
	parsed, err := jwtlib.NewParser(jwtlib.WithoutClaimsValidation()).Parse(forged, func(*jwtlib.Token) (any, error) {
		return certificate.PublicKey, nil
	})
	require.NoError(t, err)
	assert.Equal(t, "http://callback/cert.pem", parsed.Header["x5u"])
}

func TestForge_InvalidToken(t *testing.T) {
	key, err := jwtpkg.GenerateKey(jwtlib.SigningMethodRS256)
	require.NoError(t, err)

	_, _, err = forge("not a token", jwtlib.SigningMethodRS256, key, "http://callback/cert.pem")

	assert.Error(t, err)
}
