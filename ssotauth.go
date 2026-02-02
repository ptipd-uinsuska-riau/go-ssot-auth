package ssotauth

import (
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
}

// SSOTAuth is the main struct that provides authentication and authorization
type SSOTAuth struct {
	config           Config
	jwtService       *jwt.Service
	ssotClient       *ssot.Client
	authMiddleware   *auth.Middleware
	permMiddleware   *permission.Middleware
}

// New creates a new SSOTAuth instance
func New(config Config) *SSOTAuth {
	// Set default timeout if not specified
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}

	// Initialize services
	jwtService := jwt.NewService(config.SecretKey)
	ssotClient := ssot.NewClient(config.BaseURL, config.AppID, config.Timeout)
	authMiddleware := auth.NewMiddleware(jwtService)
	permMiddleware := permission.NewMiddleware(ssotClient)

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

