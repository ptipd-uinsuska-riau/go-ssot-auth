package permission

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
)

// Middleware handles permission checking
type Middleware struct {
	ssotClient *ssot.Client
}

// NewMiddleware creates a new permission middleware
func NewMiddleware(ssotClient *ssot.Client) *Middleware {
	return &Middleware{
		ssotClient: ssotClient,
	}
}

// RequirePermission returns a middleware that checks if user has the required permission
func (m *Middleware) RequirePermission(permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Get user info from context (set by auth middleware)
		userID, exists := auth.GetUserID(c)
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "AUTH_REQUIRED",
				"error_msg":  "Autentikasi diperlukan. Silakan login terlebih dahulu.",
			})
			c.Abort()
			return
		}

		sessionID, exists := auth.GetSessionID(c)
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "SESSION_REQUIRED",
				"error_msg":  "Session ID tidak ditemukan. Silakan login kembali.",
			})
			c.Abort()
			return
		}

		// Get token from context to forward to SSOT
		token, _ := auth.GetToken(c)

		// Check permission via SSOT
		hasPermission, err := m.ssotClient.CheckPermission(userID, sessionID, permission, token)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"status":     0,
				"error_code": "PERMISSION_CHECK_FAILED",
				"error_msg":  "Gagal memeriksa izin. Silakan coba lagi.",
				"details": gin.H{
					"error": err.Error(),
				},
			})
			c.Abort()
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

// RequireAnyPermission returns a middleware that checks if user has any of the required permissions
func (m *Middleware) RequireAnyPermission(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Get user info from context
		userID, exists := auth.GetUserID(c)
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "AUTH_REQUIRED",
				"error_msg":  "Autentikasi diperlukan. Silakan login terlebih dahulu.",
			})
			c.Abort()
			return
		}

		sessionID, exists := auth.GetSessionID(c)
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "SESSION_REQUIRED",
				"error_msg":  "Session ID tidak ditemukan. Silakan login kembali.",
			})
			c.Abort()
			return
		}

		// Get token from context to forward to SSOT
		token, _ := auth.GetToken(c)

		// Check each permission until one is found
		for _, permission := range permissions {
			hasPermission, err := m.ssotClient.CheckPermission(userID, sessionID, permission, token)
			if err != nil {
				continue // Try next permission
			}
			if hasPermission {
				c.Next()
				return
			}
		}

		// No permission found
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
		// Get user info from context
		userID, exists := auth.GetUserID(c)
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "AUTH_REQUIRED",
				"error_msg":  "Autentikasi diperlukan. Silakan login terlebih dahulu.",
			})
			c.Abort()
			return
		}

		sessionID, exists := auth.GetSessionID(c)
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "SESSION_REQUIRED",
				"error_msg":  "Session ID tidak ditemukan. Silakan login kembali.",
			})
			c.Abort()
			return
		}

		// Get token from context to forward to SSOT
		token, _ := auth.GetToken(c)

		// Check role via SSOT
		hasRole, err := m.ssotClient.CheckRole(userID, sessionID, role, token)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"status":     0,
				"error_code": "ROLE_CHECK_FAILED",
				"error_msg":  "Gagal memeriksa role. Silakan coba lagi.",
				"details": gin.H{
					"error": err.Error(),
				},
			})
			c.Abort()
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
