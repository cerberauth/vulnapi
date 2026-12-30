package jkuinjection

import (
	"crypto/ecdsa"
	"encoding/json"
	"testing"

	jwtpkg "github.com/cerberauth/jwtop/jwt"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2ln" //nolint:gosec // unsigned test token

func TestForge(t *testing.T) {
	for _, method := range []jwtlib.SigningMethod{jwtlib.SigningMethodRS256, jwtlib.SigningMethodES256} {
		t.Run(method.Alg(), func(t *testing.T) {
			key, err := jwtpkg.GenerateKey(method)
			require.NoError(t, err)

			forged, document, err := forge(token, method, key, "http://callback/jwks.json")

			require.NoError(t, err)
			parsed, _, err := jwtlib.NewParser().ParseUnverified(forged, jwtlib.MapClaims{})
			require.NoError(t, err)
			assert.Equal(t, "http://callback/jwks.json", parsed.Header["jku"])

			var set struct{ Keys []map[string]string }
			require.NoError(t, json.Unmarshal(document, &set))
			require.Len(t, set.Keys, 1)
			assert.Equal(t, parsed.Header["kid"], set.Keys[0]["kid"])
			if _, ok := key.(*ecdsa.PrivateKey); ok {
				assert.Equal(t, "EC", set.Keys[0]["kty"])
			} else {
				assert.Equal(t, "RSA", set.Keys[0]["kty"])
			}
		})
	}
}

func TestForge_InvalidToken(t *testing.T) {
	key, err := jwtpkg.GenerateKey(jwtlib.SigningMethodRS256)
	require.NoError(t, err)

	_, _, err = forge("not a token", jwtlib.SigningMethodRS256, key, "http://callback/jwks.json")

	assert.Error(t, err)
}
