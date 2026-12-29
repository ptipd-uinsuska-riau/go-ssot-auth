package permission

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/internal/ttlcache"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
)

const (
	cacheMaxEntries    = 10000
	statusClientClosed = 499
)

// Middleware handles permission checking
type Middleware struct {
	ssotClient *ssot.Client
	ttl        time.Duration
	cache      *ttlcache.Cache[string, bool]
	roles      *ttlcache.Cache[string, []string]
}

// NewMiddleware creates a new permission middleware without caching.
func NewMiddleware(ssotClient *ssot.Client) *Middleware {
	return NewMiddlewareWithCache(ssotClient, 0)
}

// NewMiddlewareWithCache creates a permission middleware that caches
// definitive SSOT answers (granted or denied) for ttl. ttl <= 0 disables
// caching. Errors are never cached.
func NewMiddlewareWithCache(ssotClient *ssot.Client, ttl time.Duration) *Middleware {
	m := &Middleware{ssotClient: ssotClient, ttl: ttl}
	if ttl > 0 {
		m.cache = ttlcache.New[string, bool](cacheMaxEntries)
		m.roles = ttlcache.New[string, []string](cacheMaxEntries)
	}
	return m
}

// identity reads the authenticated identity; on failure it writes the
// response and returns ok=false.
func identity(c *gin.Context) (userID, sessionID, token string, ok bool) {
	userID, exists := auth.GetUserID(c)
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"status":     0,
			"error_code": "AUTH_REQUIRED",
			"error_msg":  "Autentikasi diperlukan. Silakan login terlebih dahulu.",
		})
		c.Abort()
		return "", "", "", false
	}
	sessionID, exists = auth.GetSessionID(c)
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"status":     0,
			"error_code": "SESSION_REQUIRED",
			"error_msg":  "Session ID tidak ditemukan. Silakan login kembali.",
		})
		c.Abort()
		return "", "", "", false
	}
	token, _ = auth.GetToken(c)
	return userID, sessionID, token, true
}

// check answers a permission (isRole=false) or role check, using the cache
// when enabled. The cache key never contains the token.
func (m *Middleware) check(ctx context.Context, userID, sessionID, name, token string, isRole bool) (bool, error) {
	prefix := "|perm:"
	if isRole {
		prefix = "|role:"
	}
	key := userID + "|" + sessionID + prefix + name
	if m.cache != nil {
		if v, ok := m.cache.Get(key); ok {
			return v, nil
		}
	}
	var (
		allowed bool
		err     error
	)
	if isRole {
		allowed, err = m.ssotClient.CheckRoleContext(ctx, userID, sessionID, name, token)
	} else {
		allowed, err = m.ssotClient.CheckPermissionContext(ctx, userID, sessionID, name, token)
	}
	if err != nil {
		return false, err
	}
	if m.cache != nil {
		m.cache.Set(key, allowed, m.ttl)
	}
	return allowed, nil
}

// abortCheckFailed handles a failed SSOT check: 499 when the client went
// away, 401 AUTH_TOKEN_REVOKED when SSOT rejected the token, otherwise 503
// without leaking the internal error.
func abortCheckFailed(c *gin.Context, err error) {
	if c.Request.Context().Err() != nil {
		c.AbortWithStatus(statusClientClosed)
		return
	}
	if errors.Is(err, ssot.ErrTokenRevoked) {
		c.JSON(http.StatusUnauthorized, gin.H{
			"status":     0,
			"error_code": "AUTH_TOKEN_REVOKED",
			"error_msg":  "Token autentikasi telah dicabut atau kadaluarsa. Silakan login kembali.",
		})
		c.Abort()
		return
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{
		"status":     0,
		"error_code": "PERMISSION_CHECK_FAILED",
		"error_msg":  "Gagal memeriksa izin. Silakan coba lagi.",
	})
	c.Abort()
}

// RequirePermission returns a middleware that checks if user has the required permission
func (m *Middleware) RequirePermission(permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, sessionID, token, ok := identity(c)
		if !ok {
			return
		}

		hasPermission, err := m.check(c.Request.Context(), userID, sessionID, permission, token, false)
		if err != nil {
			abortCheckFailed(c, err)
			return
		}

		if !hasPermission {
			c.JSON(http.StatusForbidden, gin.H{
				"status":     0,
				"error_code": "PERMISSION_DENIED",
				"error_msg":  "Anda tidak memiliki izin '" + permission + "' untuk mengakses resource ini.",
				"details": gin.H{
					"required_permission": permission,
				},
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// RequireAnyPermission returns a middleware that checks if user has any of the required permissions.
// If none is granted and every check failed, it answers 503; otherwise 403.
func (m *Middleware) RequireAnyPermission(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, sessionID, token, ok := identity(c)
		if !ok {
			return
		}

		failures := 0
		var lastErr error
		for _, permission := range permissions {
			hasPermission, err := m.check(c.Request.Context(), userID, sessionID, permission, token, false)
			if err != nil {
				if c.Request.Context().Err() != nil {
					break
				}
				if errors.Is(err, ssot.ErrTokenRevoked) {
					abortCheckFailed(c, err)
					return
				}
				failures++
				lastErr = err
				continue
			}
			if hasPermission {
				c.Next()
				return
			}
		}

		if c.Request.Context().Err() != nil || (failures > 0 && failures == len(permissions)) {
			abortCheckFailed(c, lastErr)
			return
		}

		c.JSON(http.StatusForbidden, gin.H{
			"status":     0,
			"error_code": "PERMISSION_DENIED",
			"error_msg":  "Anda tidak memiliki izin yang diperlukan untuk mengakses resource ini.",
			"details": gin.H{
				"required_permissions": permissions,
			},
		})
		c.Abort()
	}
}

// RequireRole returns a middleware that checks if user has the required role
func (m *Middleware) RequireRole(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, sessionID, token, ok := identity(c)
		if !ok {
			return
		}

		hasRole, err := m.check(c.Request.Context(), userID, sessionID, role, token, true)
		if err != nil {
			abortCheckFailed(c, err)
			return
		}

		if !hasRole {
			c.JSON(http.StatusForbidden, gin.H{
				"status":     0,
				"error_code": "ROLE_DENIED",
				"error_msg":  "Anda tidak memiliki role '" + role + "' untuk mengakses resource ini.",
				"details": gin.H{
					"required_role": role,
				},
			})
			c.Abort()
			return
		}

		c.Next()
	}
}
