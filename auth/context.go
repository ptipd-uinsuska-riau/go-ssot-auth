package auth

import (
	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
)

// Context keys for storing user information
const (
	KeyUserID      = "user_id"
	KeyUserNIP     = "user_nip"
	KeyUserEmail   = "user_email"
	KeyUserUnitID  = "user_unit_id"
	KeySessionID   = "session_id"
	KeyToken       = "token"
	KeyClaims      = "claims"
	KeyIsDelegated = "is_delegated"
	KeyDelegatedBy = "delegated_by"
)

// GetUserID returns the user UUID from context
// This is the IDSDM field from JWT claims
func GetUserID(c *gin.Context) (string, bool) {
	userID, exists := c.Get(KeyUserID)
	if !exists {
		return "", false
	}
	return userID.(string), true
}

// GetUserNIP returns the user NIP from context
// This is the ID field from JWT claims
func GetUserNIP(c *gin.Context) (string, bool) {
	userNIP, exists := c.Get(KeyUserNIP)
	if !exists {
		return "", false
	}
	return userNIP.(string), true
}

// GetUserEmail returns the user email from context
func GetUserEmail(c *gin.Context) (string, bool) {
	userEmail, exists := c.Get(KeyUserEmail)
	if !exists {
		return "", false
	}
	return userEmail.(string), true
}

// GetUserUnitID returns the user unit ID from context
func GetUserUnitID(c *gin.Context) (string, bool) {
	userUnitID, exists := c.Get(KeyUserUnitID)
	if !exists {
		return "", false
	}
	return userUnitID.(string), true
}

// GetSessionID returns the session ID from context
func GetSessionID(c *gin.Context) (string, bool) {
	sessionID, exists := c.Get(KeySessionID)
	if !exists {
		return "", false
	}
	return sessionID.(string), true
}

// GetToken returns the JWT token from context
func GetToken(c *gin.Context) (string, bool) {
	token, exists := c.Get(KeyToken)
	if !exists {
		return "", false
	}
	return token.(string), true
}

// GetClaims returns the JWT claims from context
func GetClaims(c *gin.Context) (*jwt.SSOTClaims, bool) {
	claims, exists := c.Get(KeyClaims)
	if !exists {
		return nil, false
	}
	return claims.(*jwt.SSOTClaims), true
}

// MustGetUserID returns the user UUID from context or panics
func MustGetUserID(c *gin.Context) string {
	userID, exists := GetUserID(c)
	if !exists {
		panic("user_id not found in context")
	}
	return userID
}

// MustGetUserNIP returns the user NIP from context or panics
func MustGetUserNIP(c *gin.Context) string {
	userNIP, exists := GetUserNIP(c)
	if !exists {
		panic("user_nip not found in context")
	}
	return userNIP
}

// MustGetSessionID returns the session ID from context or panics
func MustGetSessionID(c *gin.Context) string {
	sessionID, exists := GetSessionID(c)
	if !exists {
		panic("session_id not found in context")
	}
	return sessionID
}


// GetIsDelegated reports whether the token was issued via delegation
func GetIsDelegated(c *gin.Context) bool {
	v, exists := c.Get(KeyIsDelegated)
	if !exists {
		return false
	}
	b, _ := v.(bool)
	return b
}

// GetDelegatedBy returns the delegator identifier for a delegated token
func GetDelegatedBy(c *gin.Context) (string, bool) {
	v, exists := c.Get(KeyDelegatedBy)
	if !exists {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
