package jwt

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	// ErrInvalidToken is returned when token is invalid
	ErrInvalidToken = errors.New("invalid token")
	// ErrTokenExpired is returned when token is expired
	ErrTokenExpired = errors.New("token expired")
	// ErrInvalidSignature is returned when token signature is invalid
	ErrInvalidSignature = errors.New("invalid token signature")
	// ErrWrongTokenType is returned when token_type is not "access"
	ErrWrongTokenType = errors.New("wrong token type")
	// ErrAudienceNotAllowed is returned when aud does not overlap the allowed audiences
	ErrAudienceNotAllowed = errors.New("token audience not allowed")
	// ErrUnknownKey is returned when the token kid is not in the key source
	ErrUnknownKey = errors.New("unknown signing key")
	// ErrKeySourceUnavailable is returned when no signing keys could be obtained (e.g. JWKS fetch failed with nothing cached)
	ErrKeySourceUnavailable = errors.New("key source unavailable")
)

// Service handles JWT operations
type Service struct {
	secretKey string
	keys      KeySource
	audiences []string
}

// Option configures a Service.
type Option func(*Service)

// WithKeySource enables EdDSA verification using the given key source.
func WithKeySource(ks KeySource) Option {
	return func(s *Service) { s.keys = ks }
}

// WithAllowedAudiences restricts accepted tokens to those whose aud overlaps the list.
func WithAllowedAudiences(aud ...string) Option {
	return func(s *Service) { s.audiences = append([]string(nil), aud...) }
}

// NewService creates a new JWT service
func NewService(secretKey string, opts ...Option) *Service {
	s := &Service{secretKey: secretKey}
	for _, o := range opts {
		o(s)
	}
	return s
}

// ValidateToken validates a JWT token and returns the claims
// This performs local signature verification without calling SSOT
func (s *Service) ValidateToken(tokenString string) (*SSOTClaims, error) {
	return s.ValidateTokenContext(context.Background(), tokenString)
}

// ValidateTokenContext is ValidateToken with a context (used for JWKS fetches).
func (s *Service) ValidateTokenContext(ctx context.Context, tokenString string) (*SSOTClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &SSOTClaims{}, func(token *jwt.Token) (interface{}, error) {
		switch token.Method.Alg() {
		case "HS256":
			if s.secretKey == "" {
				return nil, fmt.Errorf("%w: HS256 secret not configured", ErrInvalidToken)
			}
			return []byte(s.secretKey), nil
		case "EdDSA":
			if s.keys == nil {
				return nil, fmt.Errorf("%w: EdDSA key source not configured", ErrInvalidToken)
			}
			kid, _ := token.Header["kid"].(string)
			if kid == "" {
				return nil, fmt.Errorf("%w: EdDSA token without kid", ErrInvalidToken)
			}
			return s.keys.Ed25519Key(ctx, kid)
		}
		return nil, fmt.Errorf("%w: unexpected signing method %v", ErrInvalidToken, token.Header["alg"])
	}, jwt.WithValidMethods([]string{"HS256", "EdDSA"}))

	if err != nil {
		switch {
		case errors.Is(err, jwt.ErrTokenExpired):
			return nil, ErrTokenExpired
		case errors.Is(err, jwt.ErrSignatureInvalid):
			return nil, ErrInvalidSignature
		case errors.Is(err, ErrUnknownKey):
			return nil, ErrUnknownKey
		case errors.Is(err, ErrKeySourceUnavailable):
			return nil, fmt.Errorf("%w: %v", ErrKeySourceUnavailable, err)
		case errors.Is(err, ErrInvalidToken):
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	claims, ok := token.Claims.(*SSOTClaims)
	if !ok || !token.Valid {
		return nil, ErrInvalidToken
	}

	if claims.ExpiresAt != nil && claims.ExpiresAt.Before(time.Now()) {
		return nil, ErrTokenExpired
	}

	if err := s.CheckClaims(claims); err != nil {
		return nil, err
	}

	return claims, nil
}

// CheckClaims applies the token_type and audience policy to claims whose signature
// was verified elsewhere (or deliberately not verified, see remote mode).
func (s *Service) CheckClaims(claims *SSOTClaims) error {
	if claims.TokenType != "" && claims.TokenType != "access" {
		return ErrWrongTokenType
	}
	if len(s.audiences) > 0 && !audienceAllowed(claims.Audience, s.audiences) {
		return ErrAudienceNotAllowed
	}
	return nil
}

func audienceAllowed(got []string, allowed []string) bool {
	for _, g := range got {
		for _, a := range allowed {
			if g == a {
				return true
			}
		}
	}
	return false
}

// ParseTokenWithoutValidation parses a JWT token without validating the signature
// This is useful for debugging or extracting claims from an expired token
// WARNING: Do not use this for authentication!
func (s *Service) ParseTokenWithoutValidation(tokenString string) (*SSOTClaims, error) {
	token, _, err := jwt.NewParser().ParseUnverified(tokenString, &SSOTClaims{})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	claims, ok := token.Claims.(*SSOTClaims)
	if !ok {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

// HasSecret reports whether an HS256 secret is configured.
func (s *Service) HasSecret() bool { return s.secretKey != "" }
