package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
	// RemoteOnly makes SSOT the only judge of a token: no local signature check, and claims are
	// read only after SSOT approved the token. Requires Remote; without it every token is refused.
	RemoteOnly bool
}

// Middleware handles JWT authentication
type Middleware struct {
	jwtService *jwt.Service
	remote     *ssot.Client
	remoteOnly bool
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
	m := &Middleware{jwtService: jwtService, remote: opts.Remote, remoteOnly: opts.RemoteOnly, cacheTTLv: opts.CacheTTL, now: time.Now}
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
// additionally pass SSOT validate-token (results are cached); in remote-only mode
// SSOT alone decides.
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

		claims, err := m.Verify(ctx, token)
		if err != nil {
			abortVerifyError(c, err)
			return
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

// abortVerifyError maps an error from Verify to a response.
func abortVerifyError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, jwt.ErrInvalidToken), errors.Is(err, jwt.ErrTokenExpired),
		errors.Is(err, jwt.ErrInvalidSignature), errors.Is(err, jwt.ErrWrongTokenType),
		errors.Is(err, jwt.ErrAudienceNotAllowed), errors.Is(err, jwt.ErrUnknownKey),
		errors.Is(err, jwt.ErrKeySourceUnavailable):
		abortTokenError(c, err)
	case c.Request.Context().Err() != nil:
		// client went away; nobody to answer
		c.AbortWithStatus(499)
	case errors.Is(err, ssot.ErrTokenRevoked):
		abortJSON(c, http.StatusUnauthorized, "AUTH_TOKEN_REVOKED", "Token autentikasi telah dicabut atau kadaluarsa. Silakan login kembali.")
	default:
		// anything not known to be a verdict on the token fails closed as 503
		abortUnavailable(c)
	}
}

// Verify runs the full verification of the configured mode and returns the claims. Use it outside
// the Gin chain (e.g. WebSocket). A refused token yields a jwt.Err* or ssot.ErrTokenRevoked error;
// any other error means no verdict could be obtained, and the token must not be accepted.
func (m *Middleware) Verify(ctx context.Context, token string) (*jwt.SSOTClaims, error) {
	if m.remoteOnly {
		return m.verifyRemoteOnly(ctx, token)
	}

	var claims *jwt.SSOTClaims
	var err error
	if m.remote != nil && m.needsRemoteOnly(token) {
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
		return nil, err
	}
	if m.remote == nil {
		return claims, nil
	}

	key := cacheKey(token)
	if cached, hit := m.cached(key); hit {
		return cached, nil
	}
	res, err := m.remote.ValidateToken(ctx, token)
	if err != nil {
		if errors.Is(err, ssot.ErrRejected) {
			return nil, fmt.Errorf("%w: %v", jwt.ErrInvalidToken, err)
		}
		return nil, err
	}
	if err := matchRemote(res, claims); err != nil {
		return nil, err
	}
	m.store(key, claims)
	return claims, nil
}

// verifyRemoteOnly asks SSOT first; the token's claims are not looked at until SSOT has approved it.
// Only a 401 (HTTP status or envelope rc) is a verdict on the token. Everything else, including
// other 4xx (WAF, wrong route), is ssot.ErrUnavailable: still refused, but not a reason to log out.
func (m *Middleware) verifyRemoteOnly(ctx context.Context, token string) (*jwt.SSOTClaims, error) {
	if m.remote == nil {
		return nil, fmt.Errorf("%w: no SSOT client configured", ssot.ErrUnavailable)
	}
	key := cacheKey(token)
	if cached, hit := m.cached(key); hit {
		return cached, nil
	}
	res, err := m.remote.ValidateToken(ctx, token)
	switch {
	case err == nil:
	case errors.Is(err, ssot.ErrTokenRevoked), errors.Is(err, ssot.ErrEnvelopeUnauthorized):
		return nil, ssot.ErrTokenRevoked
	case errors.Is(err, ssot.ErrUnavailable):
		return nil, err
	default:
		return nil, fmt.Errorf("%w: %v", ssot.ErrUnavailable, err)
	}

	claims, err := m.jwtService.ParseTokenWithoutValidation(token)
	if err != nil {
		return nil, err
	}
	if err := matchRemote(res, claims); err != nil {
		return nil, err
	}
	if err := m.jwtService.CheckClaims(claims); err != nil {
		return nil, err
	}
	if claims.ExpiresAt == nil {
		return nil, fmt.Errorf("%w: missing exp", jwt.ErrInvalidToken)
	}
	if !claims.ExpiresAt.After(m.now()) {
		return nil, jwt.ErrTokenExpired
	}
	m.store(key, claims)
	return claims, nil
}

// matchRemote checks that the SSOT answer describes the same access token.
func matchRemote(res *ssot.ValidateTokenResult, claims *jwt.SSOTClaims) error {
	if res.IDSDM == "" {
		return fmt.Errorf("%w: validate-token answered without id_sdm", ssot.ErrUnavailable)
	}
	if res.IDSDM != claims.IDSDM {
		return fmt.Errorf("%w: id_sdm mismatch", jwt.ErrInvalidToken)
	}
	if res.TokenType != "" && res.TokenType != "access" {
		return jwt.ErrWrongTokenType
	}
	return nil
}

// cacheKey is the SHA-256 fingerprint of the token; the token itself is never stored.
func cacheKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (m *Middleware) cached(key string) (*jwt.SSOTClaims, bool) {
	if m.cache == nil {
		return nil, false
	}
	claims, hit := m.cache.Get(key)
	if !hit {
		return nil, false
	}
	return cloneClaims(claims), true
}

func (m *Middleware) store(key string, claims *jwt.SSOTClaims) {
	if m.cache != nil {
		m.cache.Set(key, cloneClaims(claims), m.cacheTTL(claims))
	}
}

// cloneClaims keeps a handler that modifies its claims from changing those of other requests.
func cloneClaims(c *jwt.SSOTClaims) *jwt.SSOTClaims {
	cp := *c
	cp.UnitStruktural = slices.Clone(c.UnitStruktural)
	cp.UnitTurunan = slices.Clone(c.UnitTurunan)
	cp.Audience = slices.Clone(c.Audience)
	cp.ExpiresAt = cloneDate(c.ExpiresAt)
	cp.IssuedAt = cloneDate(c.IssuedAt)
	cp.NotBefore = cloneDate(c.NotBefore)
	return &cp
}

func cloneDate(d *gojwt.NumericDate) *gojwt.NumericDate {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}
