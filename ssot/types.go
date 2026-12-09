package ssot

// CheckPermissionRequest represents the request body for permission check
type CheckPermissionRequest struct {
	UserID     string `json:"user_id"`
	SessionID  string `json:"session_id"`
	AppID      string `json:"app_id"`
	Permission string `json:"permission"`
}

// CheckPermissionResponse represents the response from SSOT permission check
type CheckPermissionResponse struct {
	Status  int                    `json:"status"`
	RC      int                    `json:"rc"`
	Message string                 `json:"message"`
	Data    PermissionData         `json:"data"`
	TS      int64                  `json:"ts"`
}

// PermissionData contains the permission check result
type PermissionData struct {
	HasPermission bool   `json:"has_permission"`
	UserID        string `json:"user_id"`
	AppID         string `json:"app_id"`
	Permission    string `json:"permission"`
	CheckedAt     int64  `json:"checked_at"`
}

// CheckRoleRequest represents the request body for role check
type CheckRoleRequest struct {
	UserID    string `json:"user_id"`
	SessionID string `json:"session_id"`
	AppID     string `json:"app_id"`
	Role      string `json:"role"`
}

// CheckRoleResponse represents the response from SSOT role check
type CheckRoleResponse struct {
	Status  int      `json:"status"`
	RC      int      `json:"rc"`
	Message string   `json:"message"`
	Data    RoleData `json:"data"`
	TS      int64    `json:"ts"`
}

// RoleData contains the role check result
type RoleData struct {
	HasRole   bool   `json:"has_role"`
	UserID    string `json:"user_id"`
	AppID     string `json:"app_id"`
	Role      string `json:"role"`
	CheckedAt int64  `json:"checked_at"`
}

// ErrorResponse represents an error response from SSOT
type ErrorResponse struct {
	Status    int               `json:"status"`
	ErrorCode string            `json:"error_code"`
	ErrorMsg  string            `json:"error_msg"`
	Details   map[string]string `json:"details,omitempty"`
}


// ValidateTokenResult is the (unwrapped) response of GET /v1/auth/validate-token.
type ValidateTokenResult struct {
	IDSDM     string `json:"id_sdm"`
	UserID    string `json:"user_id"`
	Email     string `json:"email"`
	UnitID    string `json:"unit_id"`
	TokenType string `json:"token_type"`
	Status    int    `json:"status"`
}
