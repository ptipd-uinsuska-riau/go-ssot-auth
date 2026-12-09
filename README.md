# 🔐 Go SSOT Auth

Go library untuk authentication dan authorization menggunakan SSOT (Single Source of Truth) SDM-BE UIN Suska Riau.

Library ini menyediakan middleware Gin yang mudah digunakan untuk:
- ✅ **JWT verification** - Verifikasi signature JWT secara lokal tanpa memanggil SSOT (`VerifyLocal`, bawaan), atau ditambah validasi token ke SSOT dengan cache (`VerifyRemote`)
- ✅ **Permission checking** - Cek permission user via SSOT API
- ✅ **Role checking** - Cek role user via SSOT API
- ✅ **Context helpers** - Helper functions untuk mengambil user info dari context

## 🚀 Features

- **API-First Approach**: Verifikasi JWT signature secara lokal (mode `VerifyLocal`); hanya permission check yang memanggil SSOT. Mode `VerifyRemote` menambah validasi token ke SSOT (di-cache)
- **Performance**: Mengurangi API calls ke SSOT dari 3 menjadi 1 per request (66% reduction)
- **Easy to Use**: Simple API dengan Gin middleware
- **Type Safe**: Fully typed dengan Go structs
- **Production Ready**: Sudah digunakan di production

## 📦 Installation

```bash
go get github.com/ptipd-uinsuska-riau/go-ssot-auth
```

## 🎯 Quick Start

```go
package main

import (
    "time"
    "github.com/gin-gonic/gin"
    ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

func main() {
    // Initialize SSOT Auth
    ssotConfig := ssotauth.Config{
        BaseURL:   "https://be-sdm.uin-suska.ac.id",
        SecretKey: "your-secret-key",
        AppID:     "YOUR-APP-ID",
        Timeout:   30 * time.Second,
    }
    
    ssotAuth := ssotauth.New(ssotConfig)
    
    // Setup Gin router
    r := gin.Default()
    
    // Public routes
    r.GET("/", func(c *gin.Context) {
        c.JSON(200, gin.H{"message": "Public endpoint"})
    })
    
    // Protected routes
    api := r.Group("/api/v1")
    api.Use(ssotAuth.AuthMiddleware())  // Auth middleware
    {
        // Simple authenticated endpoint
        api.GET("/profile", getProfileHandler)
        
        // With permission check
        api.GET("/users", 
            ssotAuth.RequirePermission("user-read"),
            getUsersHandler,
        )
        
        // With multiple permissions (any of)
        api.POST("/users",
            ssotAuth.RequireAnyPermission("user-create", "admin-full"),
            createUserHandler,
        )
        
        // With role check
        api.DELETE("/users/:id",
            ssotAuth.RequireRole("admin"),
            deleteUserHandler,
        )
    }
    
    r.Run(":8080")
}

func getProfileHandler(c *gin.Context) {
    // Get user info from context
    userID, _ := ssotauth.GetUserID(c)
    userNIP, _ := ssotauth.GetUserNIP(c)
    userEmail, _ := ssotauth.GetUserEmail(c)
    
    c.JSON(200, gin.H{
        "user_id": userID,
        "user_nip": userNIP,
        "user_email": userEmail,
    })
}

func getUsersHandler(c *gin.Context) {
    c.JSON(200, gin.H{"users": []string{"user1", "user2"}})
}

func createUserHandler(c *gin.Context) {
    c.JSON(201, gin.H{"message": "User created"})
}

func deleteUserHandler(c *gin.Context) {
    c.JSON(200, gin.H{"message": "User deleted"})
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

Kode galat baru: `AUTH_TOKEN_WRONG_TYPE`, `AUTH_TOKEN_AUDIENCE`, `AUTH_TOKEN_REVOKED` (401), `AUTH_TOKEN_INVALID` (4xx non-401 dari SSOT), `AUTH_SSOT_UNAVAILABLE` (503). Galat cek izin/peran adalah 503 `PERMISSION_CHECK_FAILED` tanpa `details.error`; request yang dibatalkan klien menghasilkan 499 tanpa body. Token refresh ditolak.

Konteks delegasi: `ssotauth.GetIsDelegated(c)` dan `ssotauth.GetDelegatedBy(c)`.

Catatan: `ssotAuth.ValidateToken()` (programatik) hanya memverifikasi lokal, bahkan pada `VerifyRemote`; validasi remote hanya dijalankan oleh `AuthMiddleware()`.

## 📚 Documentation

### Configuration

```go
type Config struct {
    BaseURL   string        // SSOT base URL
    SecretKey string        // JWT secret key
    AppID     string        // Application ID
    Timeout   time.Duration // HTTP timeout (default: 30s)

    // Baru di v1.2.0 (semua opsional)
    VerifyMode         VerifyMode    // VerifyLocal (bawaan) / VerifyRemote
    AllowedAudiences   []string      // klaim aud yang diterima
    JWKSURL            string        // bawaan BaseURL + /.well-known/jwks.json
    ValidateCacheTTL   time.Duration // bawaan 60s di mode remote
    PermissionCacheTTL time.Duration // bawaan 0 (mati)
    HTTPClient         *http.Client
}
```

### Middleware

#### AuthMiddleware()
Validates JWT token locally (and against SSOT when `VerifyMode: VerifyRemote`) and sets user info in context.

```go
api.Use(ssotAuth.AuthMiddleware())
```

#### RequirePermission(permission string)
Checks if user has the required permission.

```go
api.GET("/users", ssotAuth.RequirePermission("user-read"), handler)
```

#### RequireAnyPermission(permissions ...string)
Checks if user has any of the required permissions.

```go
api.POST("/users", 
    ssotAuth.RequireAnyPermission("user-create", "admin-full"),
    handler,
)
```

#### RequireRole(role string)
Checks if user has the required role.

```go
api.DELETE("/users/:id", ssotAuth.RequireRole("admin"), handler)
```

### Helper Functions

Get user info from context:

```go
userID, exists := ssotauth.GetUserID(c)       // User UUID
userNIP, exists := ssotauth.GetUserNIP(c)     // User NIP
userEmail, exists := ssotauth.GetUserEmail(c) // User email
unitID, exists := ssotauth.GetUserUnitID(c)   // Unit ID
sessionID, exists := ssotauth.GetSessionID(c) // Session ID
token, exists := ssotauth.GetToken(c)         // JWT token
claims, exists := ssotauth.GetClaims(c)       // Full JWT claims
```

Or use `Must*` variants (panics if not found):

```go
userID := ssotauth.MustGetUserID(c)
userNIP := ssotauth.MustGetUserNIP(c)
sessionID := ssotauth.MustGetSessionID(c)
```

### Programmatic Checking

Check permission/role outside of middleware:

```go
hasPermission, err := ssotAuth.CheckPermission(userID, sessionID, "user-read")
hasRole, err := ssotAuth.CheckRole(userID, sessionID, "admin")
```

Validate token manually:

```go
claims, err := ssotAuth.ValidateToken(tokenString)
```

## 🔄 How It Works

### Authentication Flow

```
Request → Auth Middleware
          ↓
          1. Extract JWT token from Authorization header
          2. Verify JWT signature locally (<1ms)
          3. Extract user info from JWT claims
          4. Set user info in context
          ↓
          Permission Middleware (if used)
          ↓
          1. Get user_id and session_id from context
          2. Call SSOT API to check permission (~200ms)
          3. Allow or deny access
          ↓
          Handler
```

### Performance Comparison

**Before (SSOT Mode):**
- 3 API calls: validate-token + get-user-profile + check-permission
- Total latency: ~600ms

**After (Local JWT Mode):**
- 1 API call: check-permission only
- Total latency: ~200ms
- **66% faster!**

## 📝 Examples

See [examples/gin/main.go](examples/gin/main.go) for a complete example.

## 🧪 Testing

```bash
# Run tests
go test ./...

# Run tests with coverage
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

## 📄 License

MIT License

## 🤝 Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## 📞 Support

For issues or questions, please contact PTIPD UIN Suska Riau.

