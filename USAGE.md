# 📖 Usage Guide

> **v1.3.0:** aplikasi baru memakai mode `VerifySDM` tanpa `SecretKey`. Panduan mode, cakupan unit, dan alat uji ada di [README.md](README.md). Contoh `SecretKey` dan `RequireRole` di bawah ini berlaku untuk mode lama.

## Table of Contents

- [Installation](#installation)
- [Konfigurasi yang dianjurkan](#konfigurasi-yang-dianjurkan)
- [Basic Setup](#basic-setup)
- [Authentication](#authentication)
- [Authorization](#authorization)
- [Helper Functions](#helper-functions)
- [Error Handling](#error-handling)
- [Best Practices](#best-practices)

## Installation

```bash
go get github.com/ptipd-uinsuska-riau/go-ssot-auth
```

## Basic Setup

### 1. Initialize SSOT Auth

```go
import (
    "time"
    ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

func main() {
    // Create config
    config := ssotauth.Config{
        BaseURL:   "https://be-sdm.uin-suska.ac.id",
        SecretKey: "your-jwt-secret-key",
        AppID:     "YOUR-APP-ID",
        Timeout:   30 * time.Second,
    }
    
    // Initialize SSOT Auth
    ssotAuth := ssotauth.New(config)
}
```

### 2. Apply to Gin Router

```go
r := gin.Default()

// Public routes (no auth)
r.GET("/", publicHandler)

// Protected routes (with auth)
api := r.Group("/api/v1")
api.Use(ssotAuth.AuthMiddleware())
{
    api.GET("/profile", profileHandler)
    // ... more routes
}
```

## Konfigurasi yang dianjurkan

Mode remote memvalidasi token ke SSOT (token yang dicabut ditolak paling lambat `ValidateCacheTTL` setelah pencabutan, bawaan 60 detik; nilai negatif mematikan cache sehingga pencabutan langsung berlaku), memeriksa `aud`, dan men-cache hasilnya:

```go
ssotAuth := ssotauth.New(ssotauth.Config{
    BaseURL:            "https://be-sdm.uin-suska.ac.id",
    SecretKey:          "your-secret-key",
    AppID:              "YOUR-APP-ID",
    Timeout:            30 * time.Second,
    VerifyMode:         ssotauth.VerifyRemote,
    ValidateCacheTTL:   time.Minute,       // bawaan 60s di mode remote; 0 = bawaan, negatif = matikan cache
    PermissionCacheTTL: 5 * time.Minute,   // bawaan 0 = cache izin mati
    AllowedAudiences:   []string{"YOUR-APP-ID"},
})
```

Field tambahan: `JWKSURL` (token EdDSA diterima hanya bila `JWKSURL` diisi eksplisit atau `VerifyMode == VerifyRemote`; pada mode remote bawaannya `BaseURL + "/.well-known/jwks.json"`) dan `HTTPClient`.

Rekomendasi mode remote: gunakan `Timeout` lebih pendek (mis. 5 detik) atau `HTTPClient` khusus untuk validasi, agar SSOT yang lambat tidak menahan request terlalu lama.

Kode galat baru: `AUTH_TOKEN_WRONG_TYPE`, `AUTH_TOKEN_AUDIENCE`, `AUTH_TOKEN_REVOKED` (401), `AUTH_TOKEN_INVALID` (4xx non-401 dari SSOT pada `VerifyRemote`), `AUTH_SSOT_UNAVAILABLE` (503). Galat cek izin/peran adalah 503 `PERMISSION_CHECK_FAILED` tanpa `details.error`; request yang dibatalkan klien menghasilkan 499 tanpa body. Token refresh ditolak.

Konteks delegasi: `ssotauth.GetIsDelegated(c)` dan `ssotauth.GetDelegatedBy(c)`.

Catatan: `ssotAuth.ValidateToken()` (programatik) hanya memverifikasi lokal, bahkan pada `VerifyRemote`; validasi remote hanya dijalankan oleh `AuthMiddleware()`.

## Authentication

### Auth Middleware

The `AuthMiddleware()` validates JWT token and sets user info in context.

```go
api.Use(ssotAuth.AuthMiddleware())
```

**What it does:**
1. Extracts JWT token from `Authorization: Bearer <token>` header
2. Verifies JWT signature locally using secretKey (in `VerifyRemote` mode it additionally validates the token against SSOT, cached)
3. Validates token expiration
4. Extracts user info from JWT claims
5. Sets user info in Gin context

**Error Responses:**

```json
// Missing token
{
    "status": 0,
    "error_code": "AUTH_TOKEN_MISSING",
    "error_msg": "Token autentikasi tidak ditemukan. Silakan login terlebih dahulu."
}

// Invalid token format
{
    "status": 0,
    "error_code": "AUTH_HEADER_INVALID",
    "error_msg": "Format header Authorization tidak valid. Gunakan format: Bearer <token>"
}

// Invalid token
{
    "status": 0,
    "error_code": "AUTH_TOKEN_INVALID",
    "error_msg": "Token autentikasi tidak valid. Silakan login kembali."
}

// Expired token
{
    "status": 0,
    "error_code": "AUTH_TOKEN_EXPIRED",
    "error_msg": "Token autentikasi telah kadaluarsa. Silakan login kembali."
}

// Invalid signature
{
    "status": 0,
    "error_code": "AUTH_TOKEN_INVALID_SIGNATURE",
    "error_msg": "Signature token tidak valid. Token mungkin telah dimodifikasi."
}
```

## Authorization

### Permission Middleware

#### Single Permission

```go
api.GET("/users", 
    ssotAuth.RequirePermission("user-read"),
    getUsersHandler,
)
```

#### Multiple Permissions (Any Of)

User needs **any one** of the specified permissions:

```go
api.POST("/users",
    ssotAuth.RequireAnyPermission("user-create", "admin-full"),
    createUserHandler,
)
```

#### Role Check

```go
api.DELETE("/users/:id",
    ssotAuth.RequireRole("admin"),
    deleteUserHandler,
)
```

#### Group-Level Authorization

Apply to all routes in a group:

```go
admin := api.Group("/admin")
admin.Use(ssotAuth.RequireRole("admin"))
{
    admin.GET("/dashboard", dashboardHandler)
    admin.GET("/settings", settingsHandler)
    // All routes here require admin role
}
```

**Error Responses:**

```json
// Permission denied
{
    "status": 0,
    "error_code": "PERMISSION_DENIED",
    "error_msg": "Anda tidak memiliki izin 'user-read' untuk mengakses resource ini.",
    "details": {
        "required_permission": "user-read"
    }
}

// Role denied
{
    "status": 0,
    "error_code": "ROLE_DENIED",
    "error_msg": "Anda tidak memiliki role 'admin' untuk mengakses resource ini.",
    "details": {
        "required_role": "admin"
    }
}
```

## Helper Functions

### Get User Info from Context

```go
func myHandler(c *gin.Context) {
    // Get with existence check
    userID, exists := ssotauth.GetUserID(c)
    if !exists {
        c.JSON(401, gin.H{"error": "Not authenticated"})
        return
    }
    
    userNIP, _ := ssotauth.GetUserNIP(c)
    userEmail, _ := ssotauth.GetUserEmail(c)
    unitID, _ := ssotauth.GetUserUnitID(c)
    sessionID, _ := ssotauth.GetSessionID(c)
    
    // Or use Must* variants (panics if not found)
    userID := ssotauth.MustGetUserID(c)
    userNIP := ssotauth.MustGetUserNIP(c)
    sessionID := ssotauth.MustGetSessionID(c)
}
```

### Programmatic Permission Check

Check permission outside of middleware:

```go
func myHandler(c *gin.Context) {
    userID := ssotauth.MustGetUserID(c)
    sessionID := ssotauth.MustGetSessionID(c)
    
    // Check permission
    hasPermission, err := ssotAuth.CheckPermission(userID, sessionID, "special-action")
    if err != nil {
        c.JSON(500, gin.H{"error": "Failed to check permission"})
        return
    }
    
    if !hasPermission {
        c.JSON(403, gin.H{"error": "Permission denied"})
        return
    }
    
    // Proceed with action
}
```

### Validate Token Manually

```go
claims, err := ssotAuth.ValidateToken(tokenString)
if err != nil {
    // Handle error
}

userID := claims.GetUserID()
userNIP := claims.GetUserNIP()
```

## Error Handling

All middleware returns standardized error responses:

```go
{
    "status": 0,
    "error_code": "ERROR_CODE",
    "error_msg": "Human readable error message",
    "details": {
        // Additional error details (optional)
    }
}
```

## Best Practices

### 1. Use Group-Level Middleware

```go
// Good: Apply auth to entire group
api := r.Group("/api/v1")
api.Use(ssotAuth.AuthMiddleware())
{
    api.GET("/users", getUsersHandler)
    api.POST("/users", createUserHandler)
}

// Avoid: Repeating middleware on each route
api.GET("/users", ssotAuth.AuthMiddleware(), getUsersHandler)
api.POST("/users", ssotAuth.AuthMiddleware(), createUserHandler)
```

### 2. Combine Auth and Permission

```go
api := r.Group("/api/v1")
api.Use(ssotAuth.AuthMiddleware()) // Auth for all routes
{
    // Public authenticated endpoints (no permission check)
    api.GET("/profile", profileHandler)
    
    // Protected endpoints (with permission check)
    api.GET("/users", ssotAuth.RequirePermission("user-read"), getUsersHandler)
}
```

### 3. Use Must* Functions Carefully

```go
// Good: Use Must* when you're sure auth middleware ran
func myHandler(c *gin.Context) {
    userID := ssotauth.MustGetUserID(c) // Safe after auth middleware
}

// Bad: Use Must* without auth middleware
func publicHandler(c *gin.Context) {
    userID := ssotauth.MustGetUserID(c) // Will panic!
}
```

### 4. Handle Errors Gracefully

```go
hasPermission, err := ssotAuth.CheckPermission(userID, sessionID, "action")
if err != nil {
    // Log error
    log.Printf("Permission check failed: %v", err)
    
    // Return user-friendly error
    c.JSON(500, gin.H{
        "status": 0,
        "error_code": "PERMISSION_CHECK_FAILED",
        "error_msg": "Gagal memeriksa izin. Silakan coba lagi.",
    })
    return
}
```

### 5. Use Appropriate Timeout

```go
config := ssotauth.Config{
    Timeout: 30 * time.Second, // Adjust based on your needs
}
```

For high-traffic applications, consider a shorter timeout (10-15s) to fail fast.

