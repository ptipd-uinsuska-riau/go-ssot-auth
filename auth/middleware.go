package auth

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
)

var (
	// ErrMissingToken is returned when Authorization header is missing
	ErrMissingToken = errors.New("missing authorization token")
	// ErrInvalidAuthHeader is returned when Authorization header format is invalid
	ErrInvalidAuthHeader = errors.New("invalid authorization header format")
)

// Middleware handles JWT authentication
type Middleware struct {
	jwtService *jwt.Service
}

// NewMiddleware creates a new auth middleware
func NewMiddleware(jwtService *jwt.Service) *Middleware {
	return &Middleware{
		jwtService: jwtService,
	}
}

// Authenticate is a Gin middleware that validates JWT token
// It performs local JWT signature verification without calling SSOT
// User information is extracted from JWT claims and stored in context
func (m *Middleware) Authenticate() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Extract token from Authorization header
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "AUTH_TOKEN_MISSING",
				"error_msg":  "Token autentikasi tidak ditemukan. Silakan login terlebih dahulu.",
			})
			c.Abort()
			return
		}

		// Check Bearer prefix
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": "AUTH_HEADER_INVALID",
				"error_msg":  "Format header Authorization tidak valid. Gunakan format: Bearer <token>",
			})
			c.Abort()
			return
		}

		token := parts[1]

		// Validate token locally (verify signature using secretKey)
		claims, err := m.jwtService.ValidateToken(token)
		if err != nil {
			errorCode := "AUTH_TOKEN_INVALID"
			errorMsg := "Token autentikasi tidak valid. Silakan login kembali."

			if errors.Is(err, jwt.ErrTokenExpired) {
				errorCode = "AUTH_TOKEN_EXPIRED"
				errorMsg = "Token autentikasi telah kadaluarsa. Silakan login kembali."
			} else if errors.Is(err, jwt.ErrInvalidSignature) {
				errorCode = "AUTH_TOKEN_INVALID_SIGNATURE"
				errorMsg = "Signature token tidak valid. Token mungkin telah dimodifikasi."
			}

			c.JSON(http.StatusUnauthorized, gin.H{
				"status":     0,
				"error_code": errorCode,
				"error_msg":  errorMsg,
			})
			c.Abort()
			return
		}

		// Set user info in context from JWT claims
		// All necessary data is already in the JWT token, no need to call SSOT
		c.Set(KeyUserID, claims.IDSDM)       // Use IDSDM (UUID) as user_id for SSOT permission check
		c.Set(KeyUserEmail, claims.Email)
		c.Set(KeyUserNIP, claims.ID)         // Use ID (NIP) as user_nip
		c.Set(KeyUserUnitID, claims.UnitID)
		c.Set(KeySessionID, claims.SessionID)
		c.Set(KeyToken, token)
		c.Set(KeyClaims, claims)

		c.Next()
	}
}

