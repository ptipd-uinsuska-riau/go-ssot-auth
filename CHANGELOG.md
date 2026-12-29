# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

Kompatibel ke belakang: `VerifyLocal` dan `VerifyRemote` tidak berubah, dan konsumen tidak perlu mengubah kode.

### Ditambah
- Mode `VerifySDM`: tanda tangan, kedaluwarsa, dan pencabutan token dinilai SDM lewat `GET /v1/auth/validate-token` (cache bersidik SHA-256, `ValidateCacheTTL`). `SecretKey` tidak dibutuhkan dan diabaikan, jadi kunci yang salah tidak lagi menolak semua token. Klaim dibaca hanya sesudah SDM mengesahkan token. Penolakan SDM (401) menjadi 401; semua jawaban lain menjadi 503 dan tidak pernah diloloskan. Dianjurkan untuk aplikasi baru.
- `Config.Validate()`: memeriksa konfigurasi saat boot, termasuk `BaseURL` wajib `https` di luar loopback pada `VerifyRemote`/`VerifySDM` dan `AllowedAudiences` wajib pada `VerifySDM`.
- `VerifyToken(ctx, token)`: verifikasi penuh sesuai mode di luar rantai Gin.
- `RequireAllPermissions`, `RequirePermissionByMethod`, `HasPermission(c, izin)`, dan `CheckPermissionContext` (dengan ctx dan cache izin).
- `GetUserRoles` (`check-role-v2`, di-cache) dan `GetUserProfile` (NIP dan nama; token tidak memuat NIP).
- Paket `unit`: hierarki unit SDM ber-cache dan `Scope`; middleware `InjectUnitScope` serta `GetUnitScope`.
- Paket `ssottest`: server SDM palsu untuk uji aplikasi.
- Paket `ssot`: `GetUserRoles`, `GetUserProfile`, `ErrEnvelopeUnauthorized` (selalu menyertai `ErrEnvelope`), `ValidateTokenResult.RC`.

### Diketahui
- `RequireRole`/`CheckRole` selalu menolak karena SDM tidak mengirim `has_role`. Sengaja tidak diubah pada rilis ini: memperbaikinya akan membuka akses di konsumen yang sudah memasangnya.

## [1.2.0] - 2026-12-09

### Ditambah
- `VerifyMode` (`VerifyLocal` bawaan, `VerifyRemote`): mode remote memvalidasi token ke SSOT `GET /v1/auth/validate-token` dengan cache hasil validasi. Token yang dicabut ditolak paling lambat `ValidateCacheTTL` (bawaan 60 dtk) setelah pencabutan; nilai negatif mematikan cache.
- `AllowedAudiences`: klaim `aud` token harus cocok (galat `AUTH_TOKEN_AUDIENCE`).
- Verifikasi EdDSA (Ed25519) lewat JWKS (`JWKSURL`; bawaan `BaseURL + /.well-known/jwks.json` hanya pada `VerifyRemote`); HS256 tetap didukung. Paket `jwt`: `NewJWKS`, `WithKeySource`, `WithAllowedAudiences`, `ErrKeySourceUnavailable`.
- `ValidateCacheTTL` (bawaan 60 dtk pada mode remote; 0 = bawaan, negatif = matikan cache) dan `PermissionCacheTTL` (bawaan 0 = mati) untuk cache izin/peran.
- `HTTPClient` opsional pada `Config`.
- Konteks delegasi: `GetIsDelegated`, `GetDelegatedBy`.
- Paket `ssot`: `ValidateToken`, `CheckPermissionContext`, `CheckRoleContext`, galat `ErrTokenRevoked`, `ErrEnvelope`, `ErrUnavailable`, `ErrRejected`.
- Kode galat baru: `AUTH_TOKEN_WRONG_TYPE`, `AUTH_TOKEN_AUDIENCE`, `AUTH_TOKEN_REVOKED` (401), `AUTH_TOKEN_INVALID` untuk 4xx non-401 dari SSOT, `AUTH_SSOT_UNAVAILABLE` (503; juga bila JWKS tak terjangkau dan belum ada kunci tersimpan).

### Diubah
- HS384/HS512 sekarang ditolak (v1.1 menerima semua HMAC; kini hanya HS256). EdDSA hanya diterima bila JWKS dipasang (`JWKSURL` diisi eksplisit atau `VerifyRemote`); pada `VerifyLocal` gaya v1.1 token EdDSA tetap `AUTH_TOKEN_INVALID`.
- 401 dari SSOT pada cek izin/peran dijawab 401 `AUTH_TOKEN_REVOKED` (bukan 503).
- `validate-token` yang dijawab 404/405/408/429 diperlakukan sebagai SSOT tidak tersedia (503), bukan token ditolak.
- Galat cek izin/peran sekarang 503 `PERMISSION_CHECK_FAILED` tanpa `details.error` (sebelumnya 500; `RequireRole` sebelumnya `ROLE_CHECK_FAILED`).
- Token `token_type="refresh"` ditolak (`AUTH_TOKEN_WRONG_TYPE`). Token tanpa klaim `token_type` tetap diterima.
- Klien yang membatalkan request saat pengecekan berlangsung menghasilkan 499 tanpa body.
- `SSOTAuth.ValidateToken()` (programatik) tetap hanya memverifikasi lokal, juga pada `VerifyRemote`.

### Catatan migrasi
- Konfigurasi v1.1.0 (`BaseURL`, `SecretKey`, `AppID`, `Timeout`) berperilaku sama, kecuali token refresh ditolak dan kode galat izin berubah (lihat Diubah).
- Untuk menyalakan mode remote yang dianjurkan (lihat `docs/PANDUAN_SSOT_INTEGRASI.md` di repo sdm-be): set `VerifyMode: ssotauth.VerifyRemote`, `ValidateCacheTTL: time.Minute`, `PermissionCacheTTL: 5*time.Minute`, `AllowedAudiences: []string{"YOUR-APP-ID"}`. Klien yang mencocokkan `ROLE_CHECK_FAILED` atau status 500 perlu menyesuaikan. Disarankan `Timeout` lebih pendek (mis. 5 dtk) atau `HTTPClient` khusus untuk validasi pada mode remote.

## [1.0.0] - 2025-12-03

### Added
- Initial release of go-ssot-auth library
- JWT authentication middleware with local signature verification
- Permission checking middleware via SSOT API
- Role checking middleware via SSOT API
- Context helper functions (GetUserID, GetUserNIP, etc.)
- Support for multiple permissions (RequireAnyPermission)
- Programmatic permission and role checking
- Comprehensive documentation and examples
- Gin framework support

### Features
- **API-First Approach**: Local JWT verification reduces SSOT API calls from 3 to 1 per request
- **Performance**: 66% reduction in authentication latency
- **Type Safe**: Fully typed with Go structs
- **Production Ready**: Battle-tested in production environments

### Documentation
- README.md with quick start guide
- USAGE.md with detailed usage examples
- Example Gin application
- Inline code documentation

