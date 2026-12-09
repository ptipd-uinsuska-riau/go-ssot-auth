package ssotauth

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/permission"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
)

// Config holds the configuration for SSOT authentication
type Config struct {
	// BaseURL is the base URL of SSOT API (e.g., "https://be-sdm.uin-suska.ac.id")
	BaseURL string

	// SecretKey is the JWT secret key used to verify token signatures
	SecretKey string

	// AppID is the application ID registered in SSOT
	AppID string

	// Timeout is the HTTP client timeout for SSOT API calls
	// Default: 30 seconds
	Timeout time.Duration

	// VerifyMode selects how tokens are verified. Default: VerifyLocal (v1.1 behaviour).
	VerifyMode VerifyMode

	// AllowedAudiences restricts accepted tokens to those whose aud overlaps this list (empty = any).
	AllowedAudiences []string

	// JWKSURL is where EdDSA public keys are fetched from. EdDSA is accepted only
	// when this is set or VerifyMode == VerifyRemote.
	// Default (VerifyRemote only): BaseURL + "/.well-known/jwks.json"
	JWKSURL string

	// ValidateCacheTTL is the max cache time of successful remote validations (VerifyRemote only).
	// Default: 60 seconds
	ValidateCacheTTL time.Duration

	// PermissionCacheTTL is the cache time for permission checks. Default: 0 (disabled)
	PermissionCacheTTL time.Duration

	// HTTPClient is used for SSOT and JWKS calls. Default: client with Timeout.
	HTTPClient *http.Client
}

// VerifyMode selects the token verification strategy.
type VerifyMode int

const (
	// VerifyLocal verifies tokens locally only (zero value, v1.1 behaviour).
	VerifyLocal VerifyMode = iota
	// VerifyRemote additionally validates tokens against SSOT validate-token (cached).
	VerifyRemote
)

// SSOTAuth is the main struct that provides authentication and authorization
type SSOTAuth struct {
	config         Config
	jwtService     *jwt.Service
	ssotClient     *ssot.Client
	authMiddleware *auth.Middleware
	permMiddleware *permission.Middleware
}

// New creates a new SSOTAuth instance
func New(config Config) *SSOTAuth {
	// Set default timeout if not specified
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}

	// Initialize services
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: config.Timeout}
	}
	// Kunci EdDSA/JWKS hanya dipasang bila JWKSURL diisi eksplisit atau VerifyRemote;
	// Config gaya v1.1 (VerifyLocal tanpa JWKSURL) tetap HS256-saja.
	if config.JWKSURL == "" && config.VerifyMode == VerifyRemote {
		config.JWKSURL = config.BaseURL + "/.well-known/jwks.json"
	}
	if config.ValidateCacheTTL == 0 {
		config.ValidateCacheTTL = 60 * time.Second
	}
	jwtOpts := []jwt.Option{jwt.WithAllowedAudiences(config.AllowedAudiences...)}
	if config.JWKSURL != "" {
		jwtOpts = append(jwtOpts, jwt.WithKeySource(jwt.NewJWKS(config.JWKSURL, config.HTTPClient, 0)))
	}
	jwtService := jwt.NewService(config.SecretKey, jwtOpts...)
	ssotClient := ssot.NewClientWithHTTP(config.BaseURL, config.AppID, config.HTTPClient)
	mwOpts := auth.MiddlewareOptions{}
	if config.VerifyMode == VerifyRemote {
		mwOpts.Remote = ssotClient
		mwOpts.CacheTTL = config.ValidateCacheTTL
	}
	authMiddleware := auth.NewMiddlewareWithOptions(jwtService, mwOpts)
	permMiddleware := permission.NewMiddlewareWithCache(ssotClient, config.PermissionCacheTTL)

	return &SSOTAuth{
		config:         config,
		jwtService:     jwtService,
		ssotClient:     ssotClient,
		authMiddleware: authMiddleware,
		permMiddleware: permMiddleware,
	}
}

// AuthMiddleware returns the authentication middleware
// This middleware validates JWT token locally and sets user info in context
func (s *SSOTAuth) AuthMiddleware() gin.HandlerFunc {
	return s.authMiddleware.Authenticate()
}

// RequirePermission returns a middleware that checks if user has the required permission
func (s *SSOTAuth) RequirePermission(permission string) gin.HandlerFunc {
	return s.permMiddleware.RequirePermission(permission)
}

// RequireAnyPermission returns a middleware that checks if user has any of the required permissions
func (s *SSOTAuth) RequireAnyPermission(permissions ...string) gin.HandlerFunc {
	return s.permMiddleware.RequireAnyPermission(permissions...)
}

// RequireRole returns a middleware that checks if user has the required role
func (s *SSOTAuth) RequireRole(role string) gin.HandlerFunc {
	return s.permMiddleware.RequireRole(role)
}

// CheckPermission checks if a user has a specific permission
// This is useful for programmatic permission checking outside of middleware
// The token parameter is optional - if provided, it will be forwarded to SSOT
func (s *SSOTAuth) CheckPermission(userID, sessionID, permission string, token ...string) (bool, error) {
	t := ""
	if len(token) > 0 {
		t = token[0]
	}
	return s.ssotClient.CheckPermission(userID, sessionID, permission, t)
}

// CheckRole checks if a user has a specific role
// This is useful for programmatic role checking outside of middleware
// The token parameter is optional - if provided, it will be forwarded to SSOT
func (s *SSOTAuth) CheckRole(userID, sessionID, role string, token ...string) (bool, error) {
	t := ""
	if len(token) > 0 {
		t = token[0]
	}
	return s.ssotClient.CheckRole(userID, sessionID, role, t)
}

// ValidateToken validates a JWT token and returns the claims
// This is useful for validating tokens outside of middleware
func (s *SSOTAuth) ValidateToken(tokenString string) (*jwt.SSOTClaims, error) {
	return s.jwtService.ValidateToken(tokenString)
}

// Helper functions exported for convenience

// GetIsDelegated reports whether the token was issued via delegation
func GetIsDelegated(c *gin.Context) bool {
	return auth.GetIsDelegated(c)
}

// GetDelegatedBy returns the delegator identifier for a delegated token
func GetDelegatedBy(c *gin.Context) (string, bool) {
	return auth.GetDelegatedBy(c)
}

// GetUserID returns the user UUID from context
func GetUserID(c *gin.Context) (string, bool) {
	return auth.GetUserID(c)
}

// GetUserNIP returns the user NIP from context
func GetUserNIP(c *gin.Context) (string, bool) {
	return auth.GetUserNIP(c)
}

// GetUserEmail returns the user email from context
func GetUserEmail(c *gin.Context) (string, bool) {
	return auth.GetUserEmail(c)
}

// GetUserUnitID returns the user unit ID from context
func GetUserUnitID(c *gin.Context) (string, bool) {
	return auth.GetUserUnitID(c)
}

// GetSessionID returns the session ID from context
func GetSessionID(c *gin.Context) (string, bool) {
	return auth.GetSessionID(c)
}

// GetToken returns the JWT token from context
func GetToken(c *gin.Context) (string, bool) {
	return auth.GetToken(c)
}

// GetClaims returns the JWT claims from context
func GetClaims(c *gin.Context) (*jwt.SSOTClaims, bool) {
	return auth.GetClaims(c)
}

// MustGetUserID returns the user UUID from context or panics
func MustGetUserID(c *gin.Context) string {
	return auth.MustGetUserID(c)
}

// MustGetUserNIP returns the user NIP from context or panics
func MustGetUserNIP(c *gin.Context) string {
	return auth.MustGetUserNIP(c)
}

// MustGetSessionID returns the session ID from context or panics
func MustGetSessionID(c *gin.Context) string {
	return auth.MustGetSessionID(c)
}
