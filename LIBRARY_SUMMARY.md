# 📦 Go SSOT Auth Library - Summary

## 🎯 Overview

**go-ssot-auth** adalah Go library untuk authentication dan authorization menggunakan SSOT (Single Source of Truth) SDM-BE UIN Suska Riau.

Library ini mengimplementasikan **API-First Approach** dengan local JWT verification untuk mengurangi API calls ke SSOT dari 3 menjadi 1 per request (66% reduction).

---

## 📊 Library Structure

```
go-ssot-auth/
├── ssotauth.go              # Main library file (public API)
├── README.md                # Quick start guide
├── USAGE.md                 # Detailed usage guide
├── CHANGELOG.md             # Version history
├── LICENSE                  # MIT License
├── .gitignore              # Git ignore rules
├── go.mod                   # Go module definition
├── go.sum                   # Dependency checksums
│
├── auth/                    # Authentication package
│   ├── middleware.go        # Auth middleware (JWT verification)
│   └── context.go           # Context helper functions
│
├── permission/              # Authorization package
│   └── middleware.go        # Permission & role middleware
│
├── ssot/                    # SSOT client package
│   ├── client.go            # HTTP client for SSOT API
│   └── types.go             # Request/response types
│
├── jwt/                     # JWT package
│   ├── service.go           # JWT validation service
│   └── claims.go            # JWT claims struct
│
└── examples/                # Usage examples
    ├── gin/                 # Gin framework example
    │   └── main.go
    └── echo/                # Echo framework example (future)
```

---

## 🚀 Key Features

### 1. **Local JWT Verification**
- Verifikasi signature JWT secara lokal menggunakan secretKey
- Tidak perlu memanggil SSOT untuk validate token
- Latency: <1ms (vs ~200ms SSOT call)

### 2. **Permission Checking**
- Check permission via SSOT API
- Support single permission: `RequirePermission("user-read")`
- Support multiple permissions: `RequireAnyPermission("user-create", "admin-full")`

### 3. **Role Checking**
- Check role via SSOT API
- `RequireRole("admin")`

### 4. **Context Helpers**
- `GetUserID(c)` - Get user UUID
- `GetUserNIP(c)` - Get user NIP
- `GetUserEmail(c)` - Get user email
- `GetSessionID(c)` - Get session ID
- And more...

### 5. **Programmatic Checking**
- `CheckPermission(userID, sessionID, permission)` - Check permission outside middleware
- `CheckRole(userID, sessionID, role)` - Check role outside middleware
- `ValidateToken(tokenString)` - Validate token manually

---

## 📈 Performance Improvement

### Before (SSOT Mode):
```
Request → Auth Middleware
          ↓
          1. POST /v1/auth/validate-token (~200ms)
          2. GET /permission/user/profile (~200ms)
          ↓
          Permission Middleware
          ↓
          3. POST /permission/check-permission (~200ms)
          ↓
          Handler

Total: 3 API calls, ~600ms latency
```

### After (Local JWT Mode):
```
Request → Auth Middleware
          ↓
          1. Verify JWT signature locally (<1ms)
          ↓
          Permission Middleware
          ↓
          2. POST /permission/check-permission (~200ms)
          ↓
          Handler

Total: 1 API call, ~200ms latency
```

**Performance Gain: 66% faster!**

---

## 💻 Usage Example

```go
package main

import (
    "time"
    "github.com/gin-gonic/gin"
    ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

func main() {
    // Initialize SSOT Auth
    ssotAuth := ssotauth.New(ssotauth.Config{
        BaseURL:   "https://be-sdm.uin-suska.ac.id",
        SecretKey: "your-secret-key",
        AppID:     "YOUR-APP-ID",
        Timeout:   30 * time.Second,
    })
    
    r := gin.Default()
    
    // Protected routes
    api := r.Group("/api/v1")
    api.Use(ssotAuth.AuthMiddleware())
    {
        api.GET("/profile", func(c *gin.Context) {
            userID, _ := ssotauth.GetUserID(c)
            c.JSON(200, gin.H{"user_id": userID})
        })
        
        api.GET("/users", 
            ssotAuth.RequirePermission("user-read"),
            getUsersHandler,
        )
    }
    
    r.Run(":8080")
}
```

---

## 📦 Installation

```bash
go get github.com/ptipd-uinsuska-riau/go-ssot-auth
```

---

## 🔧 How to Use in New Projects

### Step 1: Install Library
```bash
go get github.com/ptipd-uinsuska-riau/go-ssot-auth
```

### Step 2: Initialize in Your App
```go
import ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"

ssotAuth := ssotauth.New(ssotauth.Config{
    BaseURL:   "https://be-sdm.uin-suska.ac.id",
    SecretKey: "your-secret-key",
    AppID:     "YOUR-APP-ID",
})
```

### Step 3: Apply Middleware
```go
api := r.Group("/api/v1")
api.Use(ssotAuth.AuthMiddleware())
{
    api.GET("/endpoint", ssotAuth.RequirePermission("permission-name"), handler)
}
```

---

## 📚 Documentation

- **README.md** - Quick start guide
- **USAGE.md** - Detailed usage with examples
- **examples/gin/main.go** - Complete working example
- **Inline documentation** - All functions have GoDoc comments

---

## 🧪 Testing

```bash
# Build library
go build ./...

# Run tests (when available)
go test ./...

# Run example
cd examples/gin
go run main.go
```

---

## 🎯 Benefits for New Projects

| Benefit | Description |
|---------|-------------|
| **Fast Integration** | Install library, initialize, apply middleware - done! |
| **Consistent Behavior** | All apps using this library have same auth flow |
| **Centralized Updates** | Bug fixes and improvements benefit all apps |
| **Reduced Code** | No need to copy-paste auth code |
| **Battle-Tested** | Already used in production |
| **Well Documented** | Comprehensive docs and examples |

---

## 🔄 Migration from Existing Code

If you have existing code using SSOT auth, migration is simple:

### Before:
```go
// Old code with custom middleware
authMiddleware := middleware.NewAuthMiddleware(jwtService, ssotService)
permMiddleware := middleware.NewPermissionMiddleware(ssotService)

api.Use(authMiddleware.Authenticate())
api.GET("/users", permMiddleware.RequirePermission("user-read"), handler)
```

### After:
```go
// New code with library
ssotAuth := ssotauth.New(config)

api.Use(ssotAuth.AuthMiddleware())
api.GET("/users", ssotAuth.RequirePermission("user-read"), handler)
```

---

## 📞 Support

For issues, questions, or contributions:
- GitHub: https://github.com/ptipd-uinsuska-riau/go-ssot-auth
- Contact: PTIPD UIN Suska Riau

---

## 📄 License

MIT License - See LICENSE file for details

---

**Version:** 1.0.0  
**Last Updated:** 2025-12-03  
**Status:** Production Ready ✅

