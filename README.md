# 🔐 Go SSOT Auth

Go library untuk authentication dan authorization menggunakan SSOT (Single Source of Truth) SDM-BE UIN Suska Riau.

Library ini menyediakan middleware Gin yang mudah digunakan untuk:
- ✅ **JWT verification** - Token diperiksa SDM tanpa memegang kunci (`VerifySDM`, dianjurkan), secara lokal dengan kunci (`VerifyLocal`, nilai nol `Config`), atau keduanya (`VerifyRemote`)
- ✅ **Permission checking** - Cek permission user via SSOT API
- ✅ **Role checking** - Cek role user via SSOT API
- ✅ **Unit scope** - Hierarki unit SDM dan cakupan data per pengguna
- ✅ **Test helper** - Server SDM palsu untuk uji aplikasi (`ssottest`)
- ✅ **Context helpers** - Helper functions untuk mengambil user info dari context

## 🚀 Features

- **Tanpa kunci**: mode `VerifySDM` menyerahkan penilaian token ke SDM, dengan hasil di-cache
- **Hemat panggilan**: hasil validasi token dan cek izin di-cache dengan TTL yang bisa diatur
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
        BaseURL:            "https://be-sdm.uin-suska.ac.id",
        AppID:              "YOUR-APP-ID",
        VerifyMode:         ssotauth.VerifySDM, // tanpa SecretKey
        AllowedAudiences:   []string{"YOUR-APP-ID"},
        PermissionCacheTTL: 5 * time.Minute,
        Timeout:            5 * time.Second,
    }
    if err := ssotConfig.Validate(); err != nil {
        panic(err)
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
            ssotAuth.RequirePermission("app.user.read"),
            getUsersHandler,
        )
        
        // With multiple permissions (any of)
        api.POST("/users",
            ssotAuth.RequireAnyPermission("app.user.create", "app.admin.full"),
            createUserHandler,
        )
        
        // Permission chosen by HTTP method
        api.DELETE("/users/:id",
            ssotAuth.RequirePermissionByMethod(ssotauth.PermissionByMethod{
                Read: "app.user.read", Update: "app.user.update", Delete: "app.user.delete",
            }),
            deleteUserHandler,
        )
    }
    
    r.Run(":8080")
}

func getProfileHandler(c *gin.Context) {
    // Get user info from context
    userID, _ := ssotauth.GetUserID(c)
    userEmail, _ := ssotauth.GetUserEmail(c)

    c.JSON(200, gin.H{
        "user_id": userID,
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

## Mode verifikasi: pilih yang mana

| Mode | Siapa yang menilai token | Butuh `SecretKey` | Pencabutan sesi terlihat | Pakai untuk |
|---|---|---|---|---|
| **`VerifySDM`** (v1.3, **dianjurkan**) | SDM, lewat `GET /v1/auth/validate-token` + cache | Tidak (diabaikan) | Ya, paling lambat `ValidateCacheTTL` | **Semua aplikasi baru**, dan aplikasi yang tidak boleh atau tidak perlu memegang kunci SDM |
| `VerifyRemote` (v1.2) | Kunci lokal/JWKS, **lalu** SDM | Opsional; bila diisi wajib kunci asli | Ya, paling lambat `ValidateCacheTTL` | Aplikasi yang sudah memakainya; tanda tangan diperiksa dua kali |
| `VerifyLocal` (v1.1, nilai nol) | Kunci lokal, atau JWKS bila `JWKSURL` diisi | Ya untuk HS256 | **Tidak** (token tetap sah sampai `exp`) | Aplikasi lama, atau yang harus tetap berjalan saat SDM mati |

Selama sebuah aplikasi belum dialihkan ke EdDSA, SDM menandatangani tokennya dengan HS256. Pada mode yang memakai kunci lokal, `SecretKey` yang salah (misalnya diisi nilai acak) menolak **semua** token dengan 401 `AUTH_TOKEN_INVALID_SIGNATURE`. `VerifySDM` tidak punya masalah ini, dan tidak perlu diubah saat aplikasinya beralih ke EdDSA.

### `VerifySDM`

```go
cfg := ssotauth.Config{
    BaseURL:            "https://be-sdm.uin-suska.ac.id",
    AppID:              "YOUR-APP-ID",
    VerifyMode:         ssotauth.VerifySDM,
    AllowedAudiences:   []string{"YOUR-APP-ID"}, // wajib menurut Validate; tanpa ini token aplikasi lain ikut diterima
    ValidateCacheTTL:   time.Minute,             // 0 = bawaan 60 detik, negatif = tanpa cache
    PermissionCacheTTL: 5 * time.Minute,         // 0 = tanpa cache
    Timeout:            5 * time.Second,         // bawaan 30 detik terlalu lama untuk tiap request
}
if err := cfg.Validate(); err != nil { // AppID/BaseURL kosong, http di luar loopback, dst.
    log.Fatal(err)
}
ssotAuth := ssotauth.New(cfg)
```

| Jawaban SDM | Jawaban middleware |
|---|---|
| Token disahkan | Lanjut; klaim baru dibaca di titik ini, lalu `aud`, `exp`, dan `token_type` diperiksa |
| 401 (HTTP, atau `rc` 401 di amplop) | 401 `AUTH_TOKEN_REVOKED` |
| Tak terjangkau, timeout, 5xx, 4xx lain, badan tak terbaca | 503 `AUTH_SSOT_UNAVAILABLE`. Gagal-tertutup: tidak pernah diloloskan, tetapi juga bukan alasan mengeluarkan pengguna |

Pengecualian dari sisi SDM: bila database SDM terganggu saat memeriksa sesi, SDM sendiri menjawab 401, dan pustaka tidak bisa membedakannya dari pencabutan.

Cache hanya menyimpan token yang disahkan, dengan kunci sidik SHA-256 (token mentah tidak disimpan), dan tidak pernah lebih lama dari `exp`. Akibatnya, saat SDM mati, token yang baru saja disahkan tetap diterima paling lama `ValidateCacheTTL`.

Keaslian token bergantung pada jawaban SDM, jadi `BaseURL` wajib `https` di luar uji lokal. `New` tidak mengembalikan galat; panggil `Config.Validate()` saat boot.

### `VerifyRemote`

Perilakunya sama seperti v1.2. `JWKSURL` bawaannya `BaseURL + "/.well-known/jwks.json"`. Kosongkan `SecretKey` atau isi dengan kunci asli SDM. Berbeda dari `VerifySDM`, 4xx selain 401/404/405/408/429 dari SDM dijawab 401 `AUTH_TOKEN_INVALID`.

### Nama izin

SDM memeriksa izin menurut namanya saja dan mengabaikan `app_id`. Beri nama izin berawalan aplikasi (misalnya `dashboard.laporan.baca`) supaya izin dari aplikasi lain tidak berlaku di aplikasi Anda.

### Kode galat

`AUTH_TOKEN_WRONG_TYPE`, `AUTH_TOKEN_AUDIENCE`, `AUTH_TOKEN_REVOKED` (401), `AUTH_TOKEN_INVALID` (juga untuk 4xx non-401 dari SSOT pada `VerifyRemote`), `AUTH_SSOT_UNAVAILABLE` (503). Galat cek izin/peran adalah 503 `PERMISSION_CHECK_FAILED` tanpa `details.error`; request yang dibatalkan klien menghasilkan 499 tanpa body. Token refresh ditolak.

Konteks delegasi: `ssotauth.GetIsDelegated(c)` dan `ssotauth.GetDelegatedBy(c)`.

Di luar rantai Gin (misalnya WebSocket), pakai `ssotAuth.VerifyToken(ctx, token)`: pemeriksaannya sama dengan `AuthMiddleware()` pada semua mode. `ValidateToken()` yang lama hanya memverifikasi lokal pada `VerifyLocal` dan `VerifyRemote`.

## Cakupan unit

```go
units := unit.New(cfg.BaseURL, unit.Options{}) // snapshot 30 menit, dimuat saat pertama dipakai

api.Use(ssotAuth.AuthMiddleware())
api.Use(ssotAuth.InjectUnitScope(units, "app.laporan.semua-unit")) // pemegang izin ini melihat semua unit

func daftar(c *gin.Context) {
    scope, _ := ssotauth.GetUnitScope(c) // repository: unit.ScopeFromContext(ctx)
    if !scope.All {
        // WHERE unit_id IN scope.UnitIDs; daftar kosong = tidak ada data
    }
}
```

- Cakupan = klaim `unit_id` beserta seluruh unit di bawahnya. Tanpa `unit_id`, cakupannya kosong.
- Klaim `unit_struktural` tidak dipakai untuk wewenang.
- Tanpa middleware, `GetUnitScope` mengembalikan `ok == false` dan cakupan yang tidak mengizinkan apa pun. Bila SDM tidak bisa ditanya, request dihentikan dengan 503.
- Aturan yang dipasang di unit induk (misalnya fakultas) dan berlaku untuk prodi di bawahnya: `units.ExpandAncestors`. Lainnya: `ExpandDescendants`, `ByID`, `ByType`, `Invalidate`.
- Snapshot lama tetap dipakai bila penyegaran gagal. Unit nonaktif tidak dikirim SDM, jadi rantai induk terputus di situ.

## 📚 Documentation

### Configuration

```go
type Config struct {
    BaseURL   string        // SSOT base URL
    SecretKey string        // Kunci HS256 SDM; diabaikan VerifySDM, opsional di VerifyRemote
    AppID     string        // Application ID
    Timeout   time.Duration // HTTP timeout (default: 30s)

    // Semua opsional
    VerifyMode         VerifyMode    // VerifyLocal (nilai nol) / VerifyRemote / VerifySDM (dianjurkan)
    AllowedAudiences   []string      // klaim aud yang diterima
    JWKSURL            string        // VerifyRemote: bawaan BaseURL + /.well-known/jwks.json
    ValidateCacheTTL   time.Duration // bawaan 60s di VerifyRemote dan VerifySDM
    PermissionCacheTTL time.Duration // bawaan 0 (mati)
    HTTPClient         *http.Client
}
```

### Middleware

#### AuthMiddleware()
Validates the JWT according to `VerifyMode` and sets user info in context.

```go
api.Use(ssotAuth.AuthMiddleware())
```

#### RequirePermission(permission string)
Checks if user has the required permission.

```go
api.GET("/users", ssotAuth.RequirePermission("app.user.read"), handler)
```

#### RequireAnyPermission(permissions ...string)
Checks if user has any of the required permissions.

```go
api.POST("/users", 
    ssotAuth.RequireAnyPermission("app.user.create", "app.admin.full"),
    handler,
)
```

#### RequireAllPermissions(permissions ...string)
Requires every listed permission. An empty list is denied.

#### RequirePermissionByMethod(PermissionByMethod)
Picks the permission from the HTTP method. A method without a permission is denied.

```go
api.Use(ssotAuth.RequirePermissionByMethod(ssotauth.PermissionByMethod{
    Read: "app.user.read", Create: "app.user.create", Update: "app.user.update", Delete: "app.user.delete",
}))
```

#### InjectUnitScope(hierarchy, allPermissions ...string)
See [Cakupan unit](#cakupan-unit).

#### RequireRole(role string)
> ⚠️ **Jangan dipakai.** `RequireRole` dan `CheckRole` membaca `has_role`, sedangkan SDM hanya mengirim daftar `roles`, jadi keduanya selalu menolak. Perilakunya dibiarkan demi kompatibilitas. Pakai izin; bila memang butuh nama peran, pakai `GetUserRoles`.

### Helper Functions

Get user info from context:

```go
userID, exists := ssotauth.GetUserID(c)       // User UUID
userNIP, exists := ssotauth.GetUserNIP(c)     // Klaim "id" (nama historis; BUKAN NIP, lihat GetUserProfile)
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

Inside a handler (identity and token from the context, uses the permission cache):

```go
allowed, err := ssotAuth.HasPermission(c, "app.user.read") // galat = perlakukan sebagai tolak
```

Elsewhere, pass the caller's token; without it SDM answers 401:

```go
allowed, err := ssotAuth.CheckPermissionContext(ctx, userID, sessionID, "app.user.read", token)
roles, err := ssotAuth.GetUserRoles(ctx, token)     // peran yang punya izin di aplikasi ini
profile, err := ssotAuth.GetUserProfile(ctx, token) // NIP, nama, unit; tidak di-cache
claims, err := ssotAuth.VerifyToken(ctx, token)
```

## 🔄 How It Works

### Authentication Flow

```
Request → Auth Middleware
          ↓
          1. Extract JWT token from Authorization header
          2. VerifySDM: ask SDM (or the cache); VerifyLocal: verify the signature locally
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

**After (`VerifyLocal`; `VerifySDM` menambah satu panggilan validasi per token per `ValidateCacheTTL`):**
- 1 API call: check-permission only
- Total latency: ~200ms
- **66% faster!**

## 📝 Examples

See [examples/gin/main.go](examples/gin/main.go) for a complete example.

## 🧪 Testing

Uji aplikasi Anda dengan SDM palsu dari paket `ssottest`. Perilakunya ditulis dari handler SDM: tanda tangan diperiksa, token yang dicabut atau tak dikenal dijawab 401, dan bentuk amplopnya sama.

```go
func TestLaporan(t *testing.T) {
    sdm := ssottest.New(t)
    ssotAuth := ssotauth.New(ssotauth.Config{
        BaseURL: sdm.URL, AppID: "APP", VerifyMode: ssotauth.VerifySDM, ValidateCacheTTL: -1,
    })
    token := sdm.Login(ssottest.User{IDSDM: "sdm-1", UnitID: "10", Permissions: []string{"app.laporan.baca"}})

    // ... panggil router dengan token itu: 200
    sdm.Revoke(token)  // berikutnya: 401
    sdm.SetStatus(503) // SDM mati: 503
    // sdm.Forge(user): token bertanda tangan palsu; sdm.SetUnits(...): hierarki unit
}
```

Menguji pustaka ini sendiri:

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

