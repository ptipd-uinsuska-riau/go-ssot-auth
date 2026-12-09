package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/internal/ttlcache"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
)

var (
	// ErrMissingToken is returned when Authorization header is missing
	ErrMissingToken = errors.New("missing authorization token")
	// ErrInvalidAuthHeader is returned when Authorization header format is invalid
	ErrInvalidAuthHeader = errors.New("invalid authorization header format")
)

const validateCacheSize = 10000

// MiddlewareOptions configures optional behaviour of Middleware.
type MiddlewareOptions struct {
	// Remote, when set, enables remote mode: tokens must also pass SSOT validate-token.
	Remote *ssot.Client
	// CacheTTL is the maximum time a successful remote validation is cached (<=0 disables).
	CacheTTL time.Duration
}

// Middleware handles JWT authentication
type Middleware struct {
	jwtService *jwt.Service
	remote     *ssot.Client
	cacheTTLv  time.Duration
	cache      *ttlcache.Cache[string, *jwt.SSOTClaims]
	now        func() time.Time
}

// NewMiddleware creates a new auth middleware (local verification only)
func NewMiddleware(jwtService *jwt.Service) *Middleware {
	return NewMiddlewareWithOptions(jwtService, MiddlewareOptions{})
}

// NewMiddlewareWithOptions creates an auth middleware with options (e.g. remote mode).
func NewMiddlewareWithOptions(jwtService *jwt.Service, opts MiddlewareOptions) *Middleware {
	m := &Middleware{jwtService: jwtService, remote: opts.Remote, cacheTTLv: opts.CacheTTL, now: time.Now}
	if opts.Remote != nil && opts.CacheTTL > 0 {
		m.cache = ttlcache.New[string, *jwt.SSOTClaims](validateCacheSize)
	}
	return m
}

// cacheTTL returns min(CacheTTL, exp-now); no exp claim means CacheTTL.
func (m *Middleware) cacheTTL(claims *jwt.SSOTClaims) time.Duration {
	ttl := m.cacheTTLv
	if claims.ExpiresAt != nil {
		if left := claims.ExpiresAt.Sub(m.now()); left < ttl {
			ttl = left
		}
	}
	return ttl
}

func abortJSON(c *gin.Context, status int, code, msg string) {
	c.JSON(status, gin.H{"status": 0, "error_code": code, "error_msg": msg})
	c.Abort()
}

// abortTokenError maps jwt validation errors to responses.
func abortTokenError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, jwt.ErrKeySourceUnavailable):
		abortJSON(c, http.StatusServiceUnavailable, "AUTH_SSOT_UNAVAILABLE", "Layanan SSOT tidak tersedia. Silakan coba lagi nanti.")
	case errors.Is(err, jwt.ErrTokenExpired):
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_EXPIRED", "Token autentikasi telah kadaluarsa. Silakan login kembali.")
	case errors.Is(err, jwt.ErrInvalidSignature):
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_INVALID_SIGNATURE", "Signature token tidak valid. Token mungkin telah dimodifikasi.")
	case errors.Is(err, jwt.ErrWrongTokenType):
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_WRONG_TYPE", "Jenis token tidak valid. Gunakan access token.")
	case errors.Is(err, jwt.ErrAudienceNotAllowed):
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_AUDIENCE", "Token tidak ditujukan untuk aplikasi ini.")
	default:
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_INVALID", "Token autentikasi tidak valid. Silakan login kembali.")
	}
}

func abortUnavailable(c *gin.Context) {
	abortJSON(c, http.StatusServiceUnavailable, "AUTH_SSOT_UNAVAILABLE", "Layanan SSOT tidak tersedia. Silakan coba lagi nanti.")
}

// needsRemoteOnly reports whether the token is HS256 but no secret is configured,
// so the signature can only be verified by SSOT.
func (m *Middleware) needsRemoteOnly(token string) bool {
	if m.jwtService.HasSecret() {
		return false
	}
	t, _, err := gojwt.NewParser().ParseUnverified(token, &jwt.SSOTClaims{})
	return err == nil && t.Method.Alg() == "HS256"
}

// Authenticate is a Gin middleware that validates JWT token.
// By default it verifies the signature locally; in remote mode the token must
// additionally pass SSOT validate-token (results are cached).
// User information is extracted from JWT claims and stored in context.
func (m *Middleware) Authenticate() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_MISSING", "Token autentikasi tidak ditemukan. Silakan login terlebih dahulu.")
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			abortJSON(c, http.StatusUnauthorized, "AUTH_HEADER_INVALID", "Format header Authorization tidak valid. Gunakan format: Bearer <token>")
			return
		}
		token := parts[1]
		ctx := c.Request.Context()

		var claims *jwt.SSOTClaims
		var err error
		remoteOnly := m.remote != nil && m.needsRemoteOnly(token)
		if remoteOnly {
			claims, err = m.jwtService.ParseTokenWithoutValidation(token)
			if err == nil {
				if err = m.jwtService.CheckClaims(claims); err == nil &&
					claims.ExpiresAt != nil && !claims.ExpiresAt.After(m.now()) {
					err = jwt.ErrTokenExpired
				}
			}
		} else {
			claims, err = m.jwtService.ValidateTokenContext(ctx, token)
		}
		if err != nil {
			abortTokenError(c, err)
			return
		}

		if m.remote != nil {
			var ok bool
			if claims, ok = m.verifyRemote(c, token, claims); !ok {
				return
			}
		}

		c.Set(KeyUserID, claims.IDSDM) // Use IDSDM (UUID) as user_id for SSOT permission check
		c.Set(KeyUserEmail, claims.Email)
		c.Set(KeyUserNIP, claims.ID) // Use ID (NIP) as user_nip
		c.Set(KeyUserUnitID, claims.UnitID)
		c.Set(KeySessionID, claims.SessionID)
		c.Set(KeyToken, token)
		c.Set(KeyClaims, claims)
		c.Set(KeyIsDelegated, claims.IsDelegated)
		if claims.IsDelegated {
			c.Set(KeyDelegatedBy, claims.DelegatedBy)
		}

		c.Next()
	}
}

// verifyRemote checks the token against the cache / SSOT. On failure it writes the
// response (or just aborts) and returns ok=false.
func (m *Middleware) verifyRemote(c *gin.Context, token string, claims *jwt.SSOTClaims) (*jwt.SSOTClaims, bool) {
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	if m.cache != nil {
		if cached, hit := m.cache.Get(key); hit {
			return cached, true
		}
	}

	ctx := c.Request.Context()
	res, err := m.remote.ValidateToken(ctx, token)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			// client went away; nobody to answer
			c.AbortWithStatus(499)
		case errors.Is(err, ssot.ErrTokenRevoked):
			abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_REVOKED", "Token autentikasi telah dicabut atau kadaluarsa. Silakan login kembali.")
		case errors.Is(err, ssot.ErrRejected):
			abortTokenError(c, jwt.ErrInvalidToken)
		default:
			abortUnavailable(c)
		}
		return nil, false
	}
	if res.IDSDM == "" {
		abortUnavailable(c)
		return nil, false
	}
	if res.IDSDM != claims.IDSDM {
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_INVALID", "Token autentikasi tidak valid. Silakan login kembali.")
		return nil, false
	}
	if res.TokenType != "" && res.TokenType != "access" {
		abortTokenError(c, jwt.ErrWrongTokenType)
		return nil, false
	}

	if m.cache != nil {
		m.cache.Set(key, claims, m.cacheTTL(claims))
	}
	return claims, true
}
