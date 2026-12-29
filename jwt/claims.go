package jwt

import "github.com/golang-jwt/jwt/v5"

// SSOTClaims represents SSOT JWT claims format
// This structure matches the JWT token issued by SSOT (SDM-BE)
type SSOTClaims struct {
	ID             string   `json:"id"`              // SDM user ID; despite the historic name of GetUserNIP this is not the NIP
	Email          string   `json:"email"`           // User email
	UnitID         string   `json:"unit_id"`         // Unit ID
	UnitStruktural []string `json:"unit_struktural"` // Structural unit IDs
	IDSDM          string   `json:"id_sdm"`          // User UUID (e.g., "01987e74-ada6-7891-a0dd-296ae3bd22d1")
	SessionID      string   `json:"session_id"`      // Session ID (e.g., "sess_813f53dd_1764756854")
	TokenType      string   `json:"token_type"`      // Token type (usually "access")
	UnitTurunan    []string `json:"unit_turunan"`    // Descendant unit IDs
	IsDelegated    bool     `json:"is_delegated"`    // True when token is issued via delegation
	DelegatedBy    string   `json:"delegated_by"`    // Delegator identifier
	jwt.RegisteredClaims
}

// GetUserID returns the user UUID (IDSDM)
// This should be used for SSOT API calls (permission check, etc.)
func (c *SSOTClaims) GetUserID() string {
	return c.IDSDM
}

// GetUserNIP returns the "id" claim. The name is historic: tokens issued by SDM do not carry the
// NIP. Use ssotauth.SSOTAuth.GetUserProfile to obtain it.
func (c *SSOTClaims) GetUserNIP() string {
	return c.ID
}

// GetUserEmail returns the user email
func (c *SSOTClaims) GetUserEmail() string {
	return c.Email
}

// GetUserUnitID returns the user's unit ID
func (c *SSOTClaims) GetUserUnitID() string {
	return c.UnitID
}

// GetSessionID returns the session ID
// This should be used for SSOT API calls (permission check, etc.)
func (c *SSOTClaims) GetSessionID() string {
	return c.SessionID
}
