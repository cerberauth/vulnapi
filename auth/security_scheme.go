package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	jwtop "github.com/cerberauth/jwtop/jwt"
	"github.com/cerberauth/jwtop/jwt/editor"
)

func NewErrTokenFormatShouldBeJWT() error {
	return fmt.Errorf("token format should be jwt")
}

// SecurityScheme is shared between the operations declaring it and between
// their clones: it is not modified once a scan is built. SetValidValue,
// SetTokenFormat and SetCredential are meant for construction only; derive a
// copy with WithValue or WithAttackValue to send something else.
type SecurityScheme struct {
	Type        Type         `json:"type" yaml:"type"`
	Scheme      SchemeName   `json:"scheme" yaml:"scheme"`
	In          *SchemeIn    `json:"in" yaml:"in"`
	TokenFormat *TokenFormat `json:"tokenFormat" yaml:"tokenFormat"`

	Name   string      `json:"name" yaml:"name"`
	Config interface{} `json:"config" yaml:"config"`

	ValidValue  interface{} `json:"-" yaml:"-"`
	attackValue interface{}

	credential *ManagedCredential
}
type SecuritySchemesMap map[string]*SecurityScheme

type InQueryValue = string
type InHeaderValue = string
type InCookieValue = string

func NewSecurityScheme(name string, config interface{}, t Type, scheme SchemeName, in *SchemeIn, tokenFormat *TokenFormat) (*SecurityScheme, error) {
	if in != nil && name == "" {
		return nil, fmt.Errorf("name is required for security scheme with in %s", *in)
	}

	if t == ApiKey && in == nil {
		return nil, fmt.Errorf("in is required for security scheme with type %s", t)
	}

	return &SecurityScheme{
		Name:   name,
		Config: config,

		Type:        t,
		Scheme:      scheme,
		In:          in,
		TokenFormat: tokenFormat,
	}, nil
}

func (securityScheme *SecurityScheme) GetType() Type {
	return securityScheme.Type
}

func (securityScheme *SecurityScheme) GetScheme() SchemeName {
	return securityScheme.Scheme
}

func (securityScheme *SecurityScheme) GetIn() *SchemeIn {
	return securityScheme.In
}

func (securityScheme *SecurityScheme) GetToken() string {
	if !securityScheme.HasValidValue() {
		return ""
	}
	switch securityScheme.GetType() {
	case OAuth2, OpenIdConnect:
		return securityScheme.GetValidValue().(*OAuthValue).GetAccessToken()
	default:
		return securityScheme.GetValidValue().(string)
	}
}

func (securityScheme *SecurityScheme) SetTokenFormat(tokenFormat TokenFormat) error {
	if tokenFormat == JWTTokenFormat && securityScheme.HasValidValue() && !jwtop.IsJWT(securityScheme.GetToken()) {
		return NewErrTokenFormatShouldBeJWT()
	}

	securityScheme.TokenFormat = &tokenFormat
	return nil
}

func (securityScheme *SecurityScheme) GetTokenFormat() *TokenFormat {
	return securityScheme.TokenFormat
}

// IsJWT reports whether securityScheme takes a JWT.
func (securityScheme *SecurityScheme) IsJWT() bool {
	return securityScheme != nil && securityScheme.GetType() != None &&
		securityScheme.GetTokenFormat() != nil && *securityScheme.GetTokenFormat() == JWTTokenFormat
}

func (securityScheme *SecurityScheme) GetName() string {
	return securityScheme.Name
}

func (securityScheme *SecurityScheme) GetConfig() interface{} {
	return securityScheme.Config
}

func (securityScheme *SecurityScheme) validateValue(value interface{}) error {
	if value == nil {
		return fmt.Errorf("value is required")
	}

	switch securityScheme.GetType() {
	case ApiKey:
		if securityScheme.GetIn() == nil {
			return fmt.Errorf("in is required for api key security scheme")
		}

		var ok bool
		switch *securityScheme.GetIn() {
		case InQuery:
			_, ok = value.(InQueryValue)
		case InHeader:
			_, ok = value.(InHeaderValue)
		case InCookie:
			_, ok = value.(InCookieValue)
		}
		if !ok {
			return fmt.Errorf("invalid value for api key security scheme")
		}
		return nil

	case HttpType:
		switch securityScheme.GetScheme() {
		case BasicScheme:
			_, ok := value.(*HTTPBasicCredentials)
			if !ok {
				return fmt.Errorf("invalid value for http basic security scheme")
			}
			return nil
		default:
			val, ok := value.(string)
			if !ok {
				return fmt.Errorf("invalid value for http security scheme")
			}
			if securityScheme.GetTokenFormat() != nil && *securityScheme.GetTokenFormat() == JWTTokenFormat {
				if _, err := editor.NewTokenEditor(val); err != nil {
					return err
				}
			}
			return nil
		}

	case OAuth2, OpenIdConnect:
		_, ok := value.(*OAuthValue)
		if !ok {
			return fmt.Errorf("invalid value for oauth2 security scheme")
		}
		return nil
	}

	return nil
}

func (securityScheme *SecurityScheme) SetValidValue(value interface{}) error {
	if value == nil {
		securityScheme.ValidValue = nil
		return nil
	}

	if err := securityScheme.validateValue(value); err != nil {
		return err
	}

	securityScheme.ValidValue = value
	return nil
}

func (securityScheme *SecurityScheme) GetValidValue() interface{} {
	if securityScheme.credential != nil {
		if value, err := securityScheme.credential.Value(context.Background()); err == nil {
			return securityScheme.credentialValue(value)
		}
	}
	return securityScheme.ValidValue
}

func (securityScheme *SecurityScheme) credentialValue(value string) interface{} {
	switch securityScheme.GetType() {
	case OAuth2, OpenIdConnect:
		return NewOAuthValue(value, nil, nil, nil)
	default:
		return value
	}
}

func (securityScheme *SecurityScheme) SetCredential(ctx context.Context, credential *ManagedCredential) error {
	if securityScheme.GetType() == HttpType && securityScheme.GetScheme() == BasicScheme {
		return fmt.Errorf("security scheme %q does not take a token", securityScheme.GetName())
	}
	value, err := credential.Value(ctx)
	if err != nil {
		return fmt.Errorf("obtaining credentials for security scheme %q: %w", securityScheme.GetName(), err)
	}
	if err := securityScheme.SetValidValue(securityScheme.credentialValue(value)); err != nil {
		return err
	}
	if securityScheme.GetType() != ApiKey || jwtop.IsJWT(value) {
		tokenFormat := NoneTokenFormat
		if jwtop.IsJWT(value) {
			tokenFormat = JWTTokenFormat
		}
		if err := securityScheme.SetTokenFormat(tokenFormat); err != nil {
			return err
		}
	}
	securityScheme.credential = credential
	return nil
}

func (securityScheme *SecurityScheme) HasValidValue() bool {
	return securityScheme.GetValidValue() != nil
}

// WithAttackValue returns a copy of the security scheme sending value instead
// of the valid one. A nil value returns a copy sending the valid one.
func (securityScheme *SecurityScheme) WithAttackValue(value interface{}) *SecurityScheme {
	scheme := *securityScheme
	scheme.attackValue = value
	return &scheme
}

func (securityScheme *SecurityScheme) GetAttackValue() interface{} {
	return securityScheme.attackValue
}

// requestValue returns the value sent in requests: the attack value when
// set, the valid value otherwise.
func (securityScheme *SecurityScheme) requestValue() interface{} {
	if attackValue := securityScheme.GetAttackValue(); attackValue != nil {
		return attackValue
	}
	return securityScheme.GetValidValue()
}

func (securityScheme *SecurityScheme) GetHeaders() http.Header {
	header := http.Header{}
	if securityScheme.GetIn() == nil || *securityScheme.GetIn() != InHeader {
		return header
	}

	attackValue := securityScheme.requestValue()
	if attackValue == nil {
		return header
	}

	switch securityScheme.GetType() {
	case HttpType:
		var val string
		switch securityScheme.GetScheme() {
		case BasicScheme:
			if credentials, ok := attackValue.(*HTTPBasicCredentials); ok {
				val = fmt.Sprintf("%s %s", BasicPrefix, credentials.Encode())
			}
		case BearerScheme:
			val = fmt.Sprintf("%s %s", BearerPrefix, attackValue)
		default:
			val = fmt.Sprintf("%s", attackValue)
		}
		if val != "" {
			header.Set(AuthorizationHeader, val)
		}
	case ApiKey:
		if val := fmt.Sprintf("%s", attackValue); val != "" {
			header.Set(securityScheme.GetName(), val)
		}
	case OAuth2, OpenIdConnect:
		var token string
		switch value := attackValue.(type) {
		case *OAuthValue:
			token = value.GetAccessToken()
		case string:
			token = value
		}
		if token != "" {
			header.Set(AuthorizationHeader, fmt.Sprintf("%s %s", BearerPrefix, token))
		}
	}

	return header
}

func (securityScheme *SecurityScheme) GetCookies() []*http.Cookie {
	cookies := []*http.Cookie{}
	if securityScheme.GetIn() == nil || *securityScheme.GetIn() != InCookie || securityScheme.GetType() != ApiKey {
		return cookies
	}

	if value, ok := securityScheme.requestValue().(string); ok && value != "" {
		// Only name/value are serialized into the outgoing Cookie header; response-only attributes do not apply.
		cookies = append(cookies, &http.Cookie{Name: securityScheme.GetName(), Value: value}) //nolint:gosec // G124: request cookie, not a Set-Cookie
	}
	return cookies
}

func (securityScheme *SecurityScheme) GetQueryParams() url.Values {
	query := url.Values{}
	if securityScheme.GetIn() == nil || *securityScheme.GetIn() != InQuery || securityScheme.GetType() != ApiKey {
		return query
	}

	if value, ok := securityScheme.requestValue().(string); ok && value != "" {
		query.Set(securityScheme.GetName(), value)
	}
	return query
}

// Secrets returns the credentials the scheme puts in a request, to mask them in
// what is reported.
func (securityScheme *SecurityScheme) Secrets() []string {
	if securityScheme == nil {
		return nil
	}
	var secrets []string
	for _, values := range securityScheme.GetHeaders() {
		for _, value := range values {
			secrets = append(secrets, value)
			if _, token, ok := strings.Cut(value, " "); ok {
				secrets = append(secrets, token)
			}
		}
	}
	for _, cookie := range securityScheme.GetCookies() {
		secrets = append(secrets, cookie.Value)
	}
	for _, values := range securityScheme.GetQueryParams() {
		secrets = append(secrets, values...)
	}
	return secrets
}

// WithValue returns a copy of the security scheme sending value: a token, an
// API key, or user:password for HTTP Basic. The scheme itself, shared between
// operations, is not modified.
func (securityScheme *SecurityScheme) WithValue(value string) (*SecurityScheme, error) {
	scheme := *securityScheme
	scheme.ValidValue, scheme.attackValue, scheme.credential = nil, nil, nil

	var typed interface{} = value
	switch {
	case scheme.GetType() == HttpType && scheme.GetScheme() == BasicScheme:
		username, password, ok := strings.Cut(value, ":")
		if !ok {
			return nil, fmt.Errorf("security scheme %q expects a user:password value", scheme.GetName())
		}
		typed = NewHTTPBasicCredentials(username, password)
	case scheme.GetType() == OAuth2 || scheme.GetType() == OpenIdConnect:
		typed = NewOAuthValue(value, nil, nil, nil)
	}

	// another identity's token need not have the format of the first one
	if format := scheme.GetTokenFormat(); format != nil && *format == JWTTokenFormat && !jwtop.IsJWT(value) {
		none := NoneTokenFormat
		scheme.TokenFormat = &none
	}
	if err := scheme.SetValidValue(typed); err != nil {
		return nil, err
	}
	return &scheme, nil
}
