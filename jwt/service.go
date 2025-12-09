package jwt

import (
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
)

// Service handles JWT operations
type Service struct {
	secretKey string
}

// NewService creates a new JWT service
func NewService(secretKey string) *Service {
	return &Service{
		secretKey: secretKey,
	}
}

// ValidateToken validates a JWT token and returns the claims
// This performs local signature verification without calling SSOT
func (s *Service) ValidateToken(tokenString string) (*SSOTClaims, error) {
	// Parse token
	token, err := jwt.ParseWithClaims(tokenString, &SSOTClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Verify signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.secretKey), nil
	})

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrTokenExpired
		}
		if errors.Is(err, jwt.ErrSignatureInvalid) {
			return nil, ErrInvalidSignature
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	// Extract claims
	claims, ok := token.Claims.(*SSOTClaims)
	if !ok || !token.Valid {
		return nil, ErrInvalidToken
	}

	// Additional validation: check expiration manually
	if claims.ExpiresAt != nil && claims.ExpiresAt.Before(time.Now()) {
		return nil, ErrTokenExpired
	}

	return claims, nil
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

