package ssotauth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/permission"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/unit"
)

// Config holds the configuration for SSOT authentication
type Config struct {
	// BaseURL is the base URL of SSOT API (e.g., "https://be-sdm.uin-suska.ac.id")
	BaseURL string

	// SecretKey is the HS256 key SDM signs with. Required by VerifyLocal for HS256 tokens. With
	// VerifyRemote leave it empty or set the real key: any other value refuses every HS256 token.
	// VerifySDM ignores it.
	SecretKey string

	// AppID is the application ID registered in SSOT
	AppID string

	// Timeout is the HTTP client timeout for SSOT API calls
	// Default: 30 seconds
	Timeout time.Duration

	// VerifyMode selects how tokens are verified. Default: VerifyLocal (v1.1 behaviour).
	VerifyMode VerifyMode

	// AllowedAudiences restricts accepted tokens to those whose aud overlaps this list (empty = any).
	// Set it to the AppID, otherwise a token issued for another SDM application is accepted too.
	AllowedAudiences []string

	// JWKSURL is where EdDSA public keys are fetched from. EdDSA is accepted only
	// when this is set or VerifyMode == VerifyRemote.
	// Default (VerifyRemote only): BaseURL + "/.well-known/jwks.json"
	JWKSURL string

	// ValidateCacheTTL is the max cache time of successful remote validations (VerifyRemote and
	// VerifySDM), capped by the token expiry. 0 = default, negative = no cache.
	// Default: 60 seconds
	ValidateCacheTTL time.Duration

	// PermissionCacheTTL is the cache time for permission and role checks. Default: 0 (disabled)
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
	// VerifySDM leaves the whole verdict to SDM (GET /v1/auth/validate-token, cached): signature,
	// expiry and revocation. No key is needed; SecretKey and JWKSURL are ignored, and it does not
	// matter whether SDM signs with HS256 or EdDSA. Claims are read only after SDM approved the
	// token. SDM saying no is 401; SDM not answering properly is 503, never a pass.
	// Recommended for new applications.
	VerifySDM
)

// Validate reports configuration mistakes that New cannot: New returns no error, and a wrong
// setting only shows up as every request being refused. Call it at boot.
func (c Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.AppID) == "" {
		errs = append(errs, errors.New("ssotauth: AppID is required"))
	}
	if c.VerifyMode == VerifySDM && len(c.AllowedAudiences) == 0 {
		errs = append(errs, errors.New("ssotauth: VerifySDM needs AllowedAudiences (normally the AppID); "+
			"without it tokens issued for other applications are accepted"))
	}
	for _, a := range c.AllowedAudiences {
		if strings.TrimSpace(a) == "" {
			errs = append(errs, errors.New("ssotauth: AllowedAudiences contains an empty value"))
			break
		}
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		errs = append(errs, errors.New("ssotauth: BaseURL must be an absolute http(s) URL"))
		u = nil
	}
	switch c.VerifyMode {
	case VerifyLocal:
		if c.SecretKey == "" && c.JWKSURL == "" {
			errs = append(errs, errors.New("ssotauth: VerifyLocal needs SecretKey or JWKSURL"))
		}
	case VerifyRemote, VerifySDM:
		// The answer of SDM decides who gets in, so it must not be forgeable on the network.
		if u != nil && u.Scheme != "https" && !isLoopback(u.Hostname()) {
			errs = append(errs, errors.New("ssotauth: BaseURL must be https unless it is a loopback address"))
		}
	default:
		errs = append(errs, fmt.Errorf("ssotauth: unknown VerifyMode %d", c.VerifyMode))
	}
	return errors.Join(errs...)
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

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

	if config.VerifyMode == VerifySDM {
		config.BaseURL = strings.TrimRight(config.BaseURL, "/")
		config.SecretKey = ""
		config.JWKSURL = ""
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
	if config.VerifyMode == VerifyRemote || config.VerifyMode == VerifySDM {
		mwOpts.Remote = ssotClient
		mwOpts.RemoteOnly = config.VerifyMode == VerifySDM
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
// This middleware verifies the token according to VerifyMode and sets user info in context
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

// RequireAllPermissions returns a middleware that requires every listed permission
func (s *SSOTAuth) RequireAllPermissions(permissions ...string) gin.HandlerFunc {
	return s.permMiddleware.RequireAllPermissions(permissions...)
}

// PermissionByMethod names the permission required per HTTP method
type PermissionByMethod = permission.ByMethod

// RequirePermissionByMethod returns a middleware that picks the permission from the HTTP method.
// Methods without a permission are denied.
func (s *SSOTAuth) RequirePermissionByMethod(p PermissionByMethod) gin.HandlerFunc {
	return s.permMiddleware.RequirePermissionByMethod(p)
}

// InjectUnitScope returns a middleware that stores the user's unit scope: everything for holders of
// one of allPermissions, otherwise the user's unit and its descendants. Read it with GetUnitScope,
// or with unit.ScopeFromContext where only a context.Context is available.
func (s *SSOTAuth) InjectUnitScope(h *unit.Hierarchy, allPermissions ...string) gin.HandlerFunc {
	return s.permMiddleware.InjectUnitScope(h, allPermissions...)
}

// HasPermission checks a permission of the authenticated user inside a handler. Unlike
// CheckPermission it takes identity and token from the context and uses the permission cache.
// Treat an error as a refusal.
func (s *SSOTAuth) HasPermission(c *gin.Context, permission string) (bool, error) {
	return s.permMiddleware.Has(c, permission)
}

// CheckPermissionContext is CheckPermission with a context and the permission cache.
// Treat an error as a refusal.
func (s *SSOTAuth) CheckPermissionContext(ctx context.Context, userID, sessionID, permission, token string) (bool, error) {
	return s.permMiddleware.Check(ctx, userID, sessionID, permission, token)
}

// GetUserRoles returns the role names of the token's owner in this application (cached for
// PermissionCacheTTL). See ssot.Client.GetUserRoles for what SDM does and does not list.
func (s *SSOTAuth) GetUserRoles(ctx context.Context, token string) ([]string, error) {
	return s.permMiddleware.Roles(ctx, token)
}

// GetUserProfile returns the profile, including NIP, of the token's owner. Not cached.
// See ssot.Client.GetUserProfile for how a missing profile shows up.
func (s *SSOTAuth) GetUserProfile(ctx context.Context, token string) (*ssot.UserProfile, error) {
	return s.ssotClient.GetUserProfile(ctx, token)
}

// VerifyToken runs the same verification as AuthMiddleware for the configured VerifyMode, for use
// outside the Gin chain (e.g. WebSocket). Any error means the token must not be accepted;
// ssot.ErrTokenRevoked and the jwt.Err* errors except jwt.ErrKeySourceUnavailable are verdicts on
// the token, everything else means SDM could not be asked.
func (s *SSOTAuth) VerifyToken(ctx context.Context, token string) (*jwt.SSOTClaims, error) {
	return s.authMiddleware.Verify(ctx, token)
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
// This is useful for validating tokens outside of middleware. It verifies locally only, except in
// VerifySDM mode where it equals VerifyToken; prefer VerifyToken.
func (s *SSOTAuth) ValidateToken(tokenString string) (*jwt.SSOTClaims, error) {
	if s.config.VerifyMode == VerifySDM {
		return s.VerifyToken(context.Background(), tokenString)
	}
	return s.jwtService.ValidateToken(tokenString)
}

// Helper functions exported for convenience

// GetUnitScope returns the scope stored by InjectUnitScope. Without that middleware ok is false and
// the scope allows nothing.
func GetUnitScope(c *gin.Context) (unit.Scope, bool) {
	return unit.ScopeFromContext(c.Request.Context())
}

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
