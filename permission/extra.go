package permission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/unit"
)

// ErrUnauthenticated: the request carries no identity (auth middleware missing or not run).
var ErrUnauthenticated = errors.New("permission: request is not authenticated")

// ByMethod maps HTTP methods to the permission they require. A method that is not listed, or whose
// permission is empty, is denied.
type ByMethod struct {
	Read   string // GET, HEAD
	Create string // POST
	Update string // PUT, PATCH
	Delete string // DELETE
}

func (b ByMethod) permission(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		return b.Read
	case http.MethodPost:
		return b.Create
	case http.MethodPut, http.MethodPatch:
		return b.Update
	case http.MethodDelete:
		return b.Delete
	}
	return ""
}

func abortDenied(c *gin.Context, details gin.H) {
	body := gin.H{
		"status":     0,
		"error_code": "PERMISSION_DENIED",
		"error_msg":  "Anda tidak memiliki izin yang diperlukan untuk mengakses resource ini.",
	}
	if details != nil {
		body["details"] = details
	}
	c.AbortWithStatusJSON(http.StatusForbidden, body)
}

// Check answers one permission for an explicit identity, using the cache when enabled.
func (m *Middleware) Check(ctx context.Context, userID, sessionID, permission, token string) (bool, error) {
	return m.check(ctx, userID, sessionID, permission, token, false)
}

// Has answers one permission for the authenticated user of c, using the cache when enabled.
func (m *Middleware) Has(c *gin.Context, permission string) (bool, error) {
	userID, ok := auth.GetUserID(c)
	if !ok {
		return false, ErrUnauthenticated
	}
	sessionID, _ := auth.GetSessionID(c)
	token, _ := auth.GetToken(c)
	return m.Check(c.Request.Context(), userID, sessionID, permission, token)
}

// RequireAllPermissions returns a middleware that requires every listed permission.
// An empty list is denied.
func (m *Middleware) RequireAllPermissions(permissions ...string) gin.HandlerFunc {
	permissions = slices.Clone(permissions)
	return func(c *gin.Context) {
		userID, sessionID, token, ok := identity(c)
		if !ok {
			return
		}
		if len(permissions) == 0 {
			abortDenied(c, nil)
			return
		}
		for _, p := range permissions {
			granted, err := m.Check(c.Request.Context(), userID, sessionID, p, token)
			if err != nil {
				abortCheckFailed(c, err)
				return
			}
			if !granted {
				abortDenied(c, gin.H{"required_permission": p, "required_permissions": permissions})
				return
			}
		}
		c.Next()
	}
}

// RequirePermissionByMethod returns a middleware that picks the permission from the HTTP method.
func (m *Middleware) RequirePermissionByMethod(b ByMethod) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := b.permission(c.Request.Method)
		if p == "" {
			abortDenied(c, nil)
			return
		}
		m.RequirePermission(p)(c)
	}
}

// Roles returns the role names of the token's owner, cached like permissions.
func (m *Middleware) Roles(ctx context.Context, token string) ([]string, error) {
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	if m.roles != nil {
		if r, ok := m.roles.Get(key); ok {
			return slices.Clone(r), nil
		}
	}
	r, err := m.ssotClient.GetUserRoles(ctx, token)
	if err != nil {
		return nil, err
	}
	if m.roles != nil {
		m.roles.Set(key, slices.Clone(r), m.ttl)
	}
	return r, nil
}

// InjectUnitScope returns a middleware that stores the user's unit.Scope in the request context:
// everything when the user holds one of allPermissions, otherwise the user's own unit (claim
// unit_id) and its descendants. A user without a unit gets an empty scope.
//
// The claim unit_struktural is deliberately ignored: SSOT no longer maintains its source, so access
// derived from it could not be revoked. When a permission check or the unit tree fails, the request
// is aborted instead of continuing without a scope.
func (m *Middleware) InjectUnitScope(h *unit.Hierarchy, allPermissions ...string) gin.HandlerFunc {
	allPermissions = slices.Clone(allPermissions)
	return func(c *gin.Context) {
		userID, sessionID, token, ok := identity(c)
		if !ok {
			return
		}
		ctx := c.Request.Context()
		var scope unit.Scope
		for _, p := range allPermissions {
			granted, err := m.Check(ctx, userID, sessionID, p, token)
			if err != nil {
				abortCheckFailed(c, err)
				return
			}
			if granted {
				scope.All = true
				break
			}
		}
		if !scope.All {
			unitID, _ := auth.GetUserUnitID(c)
			if id := unit.CanonicalID(unitID); id != "" {
				ids, err := h.ExpandDescendants(ctx, []string{id})
				if err != nil {
					c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
						"status":     0,
						"error_code": "UNIT_SCOPE_UNAVAILABLE",
						"error_msg":  "Gagal memuat cakupan unit. Silakan coba lagi.",
					})
					return
				}
				scope.UnitIDs = ids
			}
		}
		c.Request = c.Request.WithContext(unit.ContextWithScope(ctx, scope))
		c.Next()
	}
}
