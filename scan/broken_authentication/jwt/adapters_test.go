package jwt_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	algnone "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/alg_none"
	blanksecret "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/blank_secret"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/checkbase/checkbasetest"
	"github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/fuzz"
	hmacconfusion "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/hmac_confusion"
	jwkinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/jwk_injection"
	kidpathtraversal "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/kid_path_traversal"
	kidsqlinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/kid_sql_injection"
	noverification "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/no_verification"
	nullsignature "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/null_signature"
	psychicsignature "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/psychic_signature"
	timestamptampering "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/timestamp_tampering"
	weaksecret "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/weak_secret"
	x5cinjection "github.com/cerberauth/vulnapi/scan/broken_authentication/jwt/x5c_injection"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	rsaKey, _   = rsa.GenerateKey(rand.Reader, 2048)
	ecdsaKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
)

func claims() jwtlib.MapClaims {
	return jwtlib.MapClaims{"sub": "1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
}

func sign(t *testing.T, method jwtlib.SigningMethod, key interface{}) string {
	t.Helper()
	token, err := jwtlib.NewWithClaims(method, claims()).SignedString(key)
	require.NoError(t, err)
	return token
}

func publicKeyPEM(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// accepts verifies the token of a request the way a server would.
type accepts func(token string) bool

// verifies accepts the tokens signed by the server, with claims still valid.
func verifies(method jwtlib.SigningMethod, key interface{}, options ...jwtlib.ParserOption) accepts {
	return func(token string) bool {
		_, err := jwtlib.Parse(token, func(*jwtlib.Token) (interface{}, error) { return key, nil }, append(options, jwtlib.WithValidMethods([]string{method.Alg()}))...)
		return err == nil
	}
}

func unverified(token string) (*jwtlib.Token, []string) {
	parsed, parts, err := jwtlib.NewParser().ParseUnverified(token, jwtlib.MapClaims{})
	if err != nil && !errors.Is(err, jwtlib.ErrTokenUnverifiable) {
		return nil, nil
	}
	return parsed, parts
}

// either accepts what the server signed, and what flaw accepts in addition.
func either(correct accepts, flaw accepts) accepts {
	return func(token string) bool { return correct(token) || flaw(token) }
}

// trustsHeaderKey verifies the token with the key its own header carries.
func trustsHeaderKey(key func(header map[string]interface{}) interface{}) accepts {
	return func(token string) bool {
		_, err := jwtlib.Parse(token, func(parsed *jwtlib.Token) (interface{}, error) {
			if k := key(parsed.Header); k != nil {
				return k, nil
			}
			return nil, errors.New("no key")
		})
		return err == nil
	}
}

func embeddedJWK(header map[string]interface{}) interface{} {
	jwk, ok := header["jwk"].(map[string]interface{})
	if !ok {
		return nil
	}
	decode := func(name string) *big.Int {
		value, _ := jwk[name].(string)
		raw, _ := base64.RawURLEncoding.DecodeString(value)
		return new(big.Int).SetBytes(raw)
	}
	return &rsa.PublicKey{N: decode("n"), E: int(decode("e").Int64())}
}

func embeddedCertificate(header map[string]interface{}) interface{} {
	chain, ok := header["x5c"].([]interface{})
	if !ok || len(chain) == 0 {
		return nil
	}
	encoded, _ := chain[0].(string)
	der, _ := base64.StdEncoding.DecodeString(encoded)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	return certificate.PublicKey
}

func kidKey(match func(kid string) bool, key []byte) accepts {
	return trustsHeaderKey(func(header map[string]interface{}) interface{} {
		if kid, _ := header["kid"].(string); match(kid) {
			return key
		}
		return nil
	})
}

// server only answers POST requests, as the operations under test.
func server(t *testing.T, accept accepts) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case r.Method != http.MethodPost:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case !accept(token):
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestAdapters(t *testing.T) {
	secret := []byte(checkbasetest.Secret)
	hs256 := sign(t, jwtlib.SigningMethodHS256, secret)
	rs256 := sign(t, jwtlib.SigningMethodRS256, rsaKey)
	es256 := sign(t, jwtlib.SigningMethodES256, ecdsaKey)
	strictHS := verifies(jwtlib.SigningMethodHS256, secret)
	strictRS := verifies(jwtlib.SigningMethodRS256, &rsaKey.PublicKey)
	strictES := verifies(jwtlib.SigningMethodES256, &ecdsaKey.PublicKey)
	rsaPEM := publicKeyPEM(t, &rsaKey.PublicKey)
	withSecret := checkbase.Options{HMACSecret: checkbasetest.Secret}

	tests := []struct {
		name    string
		check   harnessx.Check
		token   string
		options checkbase.Options
		correct accepts
		flawed  accepts
		// weakToken is sent to the flawed server when the flaw is in the token
		weakToken string
	}{
		{name: "alg_none", check: algnone.Check, token: hs256, correct: strictHS, flawed: either(strictHS, func(token string) bool {
			parsed, parts := unverified(token)
			return parsed != nil && strings.EqualFold(parsed.Header["alg"].(string), "none") && parts[2] == ""
		})},
		{name: "blank_secret", check: blanksecret.Check, token: hs256, correct: strictHS, flawed: either(strictHS, verifies(jwtlib.SigningMethodHS256, []byte("")))},
		{name: "no_verification", check: noverification.Check, token: hs256, correct: strictHS, flawed: func(token string) bool {
			parsed, _ := unverified(token)
			return parsed != nil
		}},
		{name: "null_signature", check: nullsignature.Check, token: hs256, correct: strictHS, flawed: either(strictHS, func(token string) bool {
			parsed, parts := unverified(token)
			return parsed != nil && parts[2] == ""
		})},
		{name: "weak_secret", check: weaksecret.Check, token: hs256, correct: strictHS, flawed: verifies(jwtlib.SigningMethodHS256, []byte("secret")), weakToken: sign(t, jwtlib.SigningMethodHS256, []byte("secret"))},
		{name: "kid_path_traversal", check: kidpathtraversal.Check, token: hs256, correct: strictHS, flawed: either(strictHS, kidKey(func(kid string) bool { return strings.Contains(kid, "dev/null") }, []byte("")))},
		{name: "kid_sql_injection", check: kidsqlinjection.Check, token: hs256, correct: strictHS, flawed: either(strictHS, kidKey(func(kid string) bool { return strings.Contains(kid, "UNION SELECT") }, []byte("secret")))},
		{name: "jwk_injection", check: jwkinjection.Check, token: rs256, correct: strictRS, flawed: either(strictRS, trustsHeaderKey(embeddedJWK))},
		{name: "x5c_injection", check: x5cinjection.Check, token: rs256, correct: strictRS, flawed: either(strictRS, trustsHeaderKey(embeddedCertificate))},
		{name: "hmac_confusion", check: hmacconfusion.Check, token: rs256, options: checkbase.Options{PublicKeyPEM: rsaPEM}, correct: strictRS, flawed: either(strictRS, verifies(jwtlib.SigningMethodHS256, rsaPEM))},
		{name: "psychic_signature", check: psychicsignature.Check, token: es256, correct: strictES, flawed: either(strictES, func(token string) bool {
			parsed, parts := unverified(token)
			if parsed == nil || parsed.Header["alg"] != "ES256" {
				return false
			}
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			return err == nil && len(signature) > 0 && !slices.ContainsFunc(signature, func(b byte) bool { return b != 0 && b != 0x30 && b != 0x06 && b != 0x02 && b != 0x01 })
		})},
		{name: "timestamp_tampering", check: timestamptampering.Check, token: hs256, options: withSecret, correct: strictHS, flawed: verifies(jwtlib.SigningMethodHS256, secret, jwtlib.WithoutClaimsValidation())},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := func(t *testing.T, accept accepts, token string) (bool, string) {
				t.Helper()
				op := checkbasetest.Operation(t, server(t, accept), token)
				found, reason := checkbasetest.Run(t, tt.check, op, tt.options)
				return found != nil, reason
			}

			t.Run("weak server", func(t *testing.T) {
				token := tt.token
				if tt.weakToken != "" {
					token = tt.weakToken
				}
				found, reason := run(t, tt.flawed, token)
				assert.True(t, found, reason)
			})
			t.Run("correct server", func(t *testing.T) {
				found, _ := run(t, tt.correct, tt.token)
				assert.False(t, found)
			})
			t.Run("no JWT", func(t *testing.T) {
				found, reason := run(t, tt.flawed, "not-a-jwt")
				assert.False(t, found)
				assert.NotEmpty(t, reason)
			})
		})
	}
}

func TestFuzzAdapter(t *testing.T) {
	token := sign(t, jwtlib.SigningMethodHS256, []byte(checkbasetest.Secret))
	options := checkbase.Options{HMACSecret: checkbasetest.Secret}

	found, _ := checkbasetest.Run(t, fuzz.Check, checkbasetest.Operation(t, server(t, verifies(jwtlib.SigningMethodHS256, []byte(checkbasetest.Secret))), token), options)

	assert.Nil(t, found)
}
