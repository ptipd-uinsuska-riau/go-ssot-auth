package ssotauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	gojwt "github.com/golang-jwt/jwt/v5"
	ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssottest"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/unit"
)

const (
	app      = "UJI-APP"
	validate = "/v1/auth/validate-token"
	checkP   = "/permission/check-permission"
)

func ptr(i int) *int { return &i }

func sdmAuth(url string, mod func(*ssotauth.Config)) *ssotauth.SSOTAuth {
	c := ssotauth.Config{BaseURL: url, AppID: app, Timeout: 2 * time.Second,
		VerifyMode: ssotauth.VerifySDM, AllowedAudiences: []string{app}}
	if mod != nil {
		mod(&c)
	}
	return ssotauth.New(c)
}

func user(mod func(*ssottest.User)) ssottest.User {
	u := ssottest.User{IDSDM: "sdm-1", Email: "a@contoh.test", UnitID: "10", Audience: []string{app}}
	if mod != nil {
		mod(&u)
	}
	return u
}

// hit runs one request through the handlers and returns status and error_code.
func hit(method, token string, h ...gin.HandlerFunc) (int, string) {
	r := gin.New()
	r.Handle(method, "/x", append(h, func(c *gin.Context) { c.Status(http.StatusOK) })...)
	req := httptest.NewRequest(method, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var b struct {
		Code string `json:"error_code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	return w.Code, b.Code
}

func want(t *testing.T, name string, status int, code string, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus || code != wantCode {
		t.Errorf("%s: got %d %q, want %d %q", name, status, code, wantStatus, wantCode)
	}
}

func TestVerifySDM_Verdicts(t *testing.T) {
	sdm := ssottest.New(t)
	// A wrong SecretKey must not matter in this mode.
	for _, secret := range []string{"", "kunci-salah"} {
		h := sdmAuth(sdm.URL, func(c *ssotauth.Config) { c.SecretKey = secret }).AuthMiddleware()
		revoked := sdm.Login(user(nil))
		sdm.Revoke(revoked)
		for _, k := range []struct {
			name, token string
			status      int
			code        string
		}{
			{"valid", sdm.Login(user(nil)), 200, ""},
			{"forged signature", sdm.Forge(user(nil)), 401, "AUTH_TOKEN_REVOKED"},
			{"revoked", revoked, 401, "AUTH_TOKEN_REVOKED"},
			{"expired", sdm.Login(user(func(u *ssottest.User) { u.ExpiresIn = -time.Minute })), 401, "AUTH_TOKEN_REVOKED"},
			{"refresh token", sdm.Login(user(func(u *ssottest.User) { u.TokenType = "refresh" })), 401, "AUTH_TOKEN_REVOKED"},
			{"other application", sdm.Login(user(func(u *ssottest.User) { u.Audience = []string{"LAIN-APP"} })), 401, "AUTH_TOKEN_AUDIENCE"},
			{"garbage", "bukan-token", 401, "AUTH_TOKEN_REVOKED"},
		} {
			status, code := hit("GET", k.token, h)
			want(t, "secret="+secret+" "+k.name, status, code, k.status, k.code)
		}
	}
}

// Every answer that is not a verdict on the token must refuse the request, and as 503.
func TestVerifySDM_FailsClosed(t *testing.T) {
	sdm := ssottest.New(t)
	token := sdm.Login(user(nil))
	for _, status := range []int{400, 403, 404, 422, 429, 500, 502, 503} {
		sdm.SetStatus(status)
		got, code := hit("GET", token, sdmAuth(sdm.URL, nil).AuthMiddleware())
		want(t, http.StatusText(status), got, code, 503, "AUTH_SSOT_UNAVAILABLE")
	}
	sdm.SetStatus(0)

	for body, exp := range map[string]struct {
		status int
		code   string
	}{
		`<html>pemeliharaan</html>`:          {503, "AUTH_SSOT_UNAVAILABLE"},
		`{}`:                                 {503, "AUTH_SSOT_UNAVAILABLE"},
		`{"status":0,"rc":500}`:              {503, "AUTH_SSOT_UNAVAILABLE"},
		`{"status":1}`:                       {503, "AUTH_SSOT_UNAVAILABLE"},
		`{"status":0,"rc":401}`:              {401, "AUTH_TOKEN_REVOKED"},
		`{"status":1,"id_sdm":"orang-lain"}`: {401, "AUTH_TOKEN_INVALID"},
		`{"status":1,"id_sdm":"sdm-1","token_type":"refresh"}`: {401, "AUTH_TOKEN_WRONG_TYPE"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		status, code := hit("GET", token, sdmAuth(srv.URL, nil).AuthMiddleware())
		want(t, body, status, code, exp.status, exp.code)
		srv.Close()
		status, code = hit("GET", token, sdmAuth(srv.URL, nil).AuthMiddleware())
		want(t, "server down", status, code, 503, "AUTH_SSOT_UNAVAILABLE")
	}
}

// Even if SDM approved it, a token without exp or already expired is refused.
func TestVerifySDM_RequiresUnexpiredExp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":1,"id_sdm":"sdm-1","token_type":"access"}`))
	}))
	defer srv.Close()
	h := sdmAuth(srv.URL, nil).AuthMiddleware()
	for name, k := range map[string]struct {
		exp  *gojwt.NumericDate
		code string
	}{
		"no exp":  {nil, "AUTH_TOKEN_INVALID"},
		"expired": {gojwt.NewNumericDate(time.Now().Add(-time.Second)), "AUTH_TOKEN_EXPIRED"},
	} {
		c := &jwt.SSOTClaims{IDSDM: "sdm-1", TokenType: "access"}
		c.Audience, c.ExpiresAt = []string{app}, k.exp
		tok, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, c).SignedString([]byte("k"))
		if err != nil {
			t.Fatal(err)
		}
		status, code := hit("GET", tok, h)
		want(t, name, status, code, 401, k.code)
	}
}

func TestVerifySDM_Cache(t *testing.T) {
	sdm := ssottest.New(t)
	token := sdm.Login(user(nil))
	h := sdmAuth(sdm.URL, func(c *ssotauth.Config) { c.ValidateCacheTTL = 300 * time.Millisecond }).AuthMiddleware()
	for range 3 {
		if s, code := hit("GET", token, h); s != 200 {
			t.Fatal(s, code)
		}
	}
	if n := sdm.Calls(validate); n != 1 {
		t.Fatalf("calls=%d, want 1", n)
	}
	// A cached token does not vouch for another one with the same claims.
	if s, _ := hit("GET", sdm.Forge(user(nil)), h); s != 401 {
		t.Fatalf("forged: %d", s)
	}
	sdm.Revoke(token)
	time.Sleep(400 * time.Millisecond)
	if s, code := hit("GET", token, h); s != 401 || code != "AUTH_TOKEN_REVOKED" {
		t.Fatalf("after TTL: %d %s", s, code)
	}

	// Refusals and outages are not cached; a negative TTL disables the cache.
	token = sdm.Login(user(nil))
	h = sdmAuth(sdm.URL, func(c *ssotauth.Config) { c.ValidateCacheTTL = -1 }).AuthMiddleware()
	sdm.SetStatus(503)
	if s, _ := hit("GET", token, h); s != 503 {
		t.Fatal(s)
	}
	sdm.SetStatus(0)
	before := sdm.Calls(validate)
	for range 2 {
		if s, _ := hit("GET", token, h); s != 200 {
			t.Fatal(s)
		}
	}
	if n := sdm.Calls(validate) - before; n != 2 {
		t.Fatalf("calls=%d, want 2", n)
	}
}

// Claims come from a shared cache; changing them must not leak into the next request.
func TestVerifyToken_ClaimsAreCopies(t *testing.T) {
	sdm := ssottest.New(t)
	s := sdmAuth(sdm.URL, nil)
	token := sdm.Login(user(func(u *ssottest.User) { u.UnitStruktural = []string{"20"} }))
	for i := range 3 {
		c, err := s.VerifyToken(context.Background(), token)
		if err != nil || c.UnitID != "10" || c.UnitStruktural[0] != "20" {
			t.Fatalf("call %d: %+v %v", i, c, err)
		}
		if !c.ExpiresAt.After(time.Now()) {
			t.Fatalf("call %d: exp %v", i, c.ExpiresAt)
		}
		c.UnitID, c.UnitStruktural[0], c.ExpiresAt.Time = "1", "1", time.Unix(0, 0)
	}
}

func TestVerifyToken_AllModes(t *testing.T) {
	sdm := ssottest.New(t)
	ctx := context.Background()
	for _, mode := range []ssotauth.VerifyMode{ssotauth.VerifyLocal, ssotauth.VerifyRemote, ssotauth.VerifySDM} {
		s := sdmAuth(sdm.URL, func(c *ssotauth.Config) {
			c.VerifyMode, c.SecretKey, c.ValidateCacheTTL = mode, sdm.SecretKey(), -1
		})
		token := sdm.Login(user(func(u *ssottest.User) { u.DelegatedBy = "operator-1" }))
		c, err := s.VerifyToken(ctx, token)
		if err != nil || c.IDSDM != "sdm-1" || c.DelegatedBy != "operator-1" {
			t.Fatalf("mode %d: %+v %v", mode, c, err)
		}
		if _, err := s.VerifyToken(ctx, sdm.Forge(user(nil))); err == nil {
			t.Fatalf("mode %d accepted a forged token", mode)
		}
		sdm.Revoke(token)
		_, err = s.VerifyToken(ctx, token)
		if local := mode == ssotauth.VerifyLocal; local != (err == nil) || (!local && !errors.Is(err, ssot.ErrTokenRevoked)) {
			t.Fatalf("mode %d revoked: %v", mode, err)
		}
		// ValidateToken: local only in the old modes, the full verdict in VerifySDM.
		if _, err := s.ValidateToken(token); (mode == ssotauth.VerifySDM) != (err != nil) {
			t.Fatalf("mode %d ValidateToken: %v", mode, err)
		}
	}
}

func TestPermissions(t *testing.T) {
	sdm := ssottest.New(t)
	s := sdmAuth(sdm.URL, func(c *ssotauth.Config) { c.PermissionCacheTTL = time.Minute })
	auth := s.AuthMiddleware()
	token := sdm.Login(user(func(u *ssottest.User) { u.Permissions = []string{"baca", "buat"} }))

	byMethod := s.RequirePermissionByMethod(ssotauth.PermissionByMethod{Read: "baca", Create: "buat", Update: "ubah"})
	for _, k := range []struct {
		name, method string
		h            gin.HandlerFunc
		status       int
	}{
		{"all granted", "GET", s.RequireAllPermissions("baca", "buat"), 200},
		{"all, one missing", "GET", s.RequireAllPermissions("baca", "hapus"), 403},
		{"all, empty list", "GET", s.RequireAllPermissions(), 403},
		{"method read", "GET", byMethod, 200},
		{"method create", "POST", byMethod, 200},
		{"method update denied", "PATCH", byMethod, 403},
		{"method without permission", "DELETE", byMethod, 403},
		{"unlisted method", "OPTIONS", byMethod, 403},
	} {
		code := ""
		if k.status == 403 {
			code = "PERMISSION_DENIED"
		}
		status, got := hit(k.method, token, auth, k.h)
		want(t, k.name, status, got, k.status, code)
	}

	// HasPermission and CheckPermissionContext share the middleware's cache.
	before := sdm.Calls(checkP)
	status, _ := hit("GET", token, auth, func(c *gin.Context) {
		if ok, err := s.HasPermission(c, "baca"); !ok || err != nil {
			t.Errorf("HasPermission: %v %v", ok, err)
		}
		claims, _ := ssotauth.GetClaims(c)
		if ok, err := s.CheckPermissionContext(c.Request.Context(), claims.IDSDM, claims.SessionID, "hapus", token); ok || err != nil {
			t.Errorf("CheckPermissionContext: %v %v", ok, err)
		}
	})
	if n := sdm.Calls(checkP) - before; status != 200 || n != 0 {
		t.Fatalf("status=%d calls=%d, want 200 and 0", status, n)
	}
	hit("GET", token, func(c *gin.Context) {
		if ok, err := s.HasPermission(c, "baca"); ok || err == nil {
			t.Error("HasPermission without authentication must fail")
		}
	})

	sdm.SetStatus(500)
	status, code := hit("GET", token, auth, s.RequireAllPermissions("baca", "belum-pernah"))
	want(t, "outage", status, code, 503, "PERMISSION_CHECK_FAILED")
}

func TestRolesAndProfile(t *testing.T) {
	sdm := ssottest.New(t)
	ctx := context.Background()
	s := sdmAuth(sdm.URL, func(c *ssotauth.Config) { c.PermissionCacheTTL = time.Minute })
	token := sdm.Login(user(func(u *ssottest.User) { u.Roles, u.NIP, u.Nama = []string{"Operator"}, "123", "Contoh" }))
	for range 2 {
		roles, err := s.GetUserRoles(ctx, token)
		if err != nil || !reflect.DeepEqual(roles, []string{"Operator"}) {
			t.Fatal(roles, err)
		}
		roles[0] = "diubah pemanggil"
	}
	if n := sdm.Calls("/permission/check-role-v2"); n != 1 {
		t.Fatalf("calls=%d", n)
	}
	sdm.SetUnits(unit.Unit{ID: 10, Nama: "Unit Contoh"})
	p, err := s.GetUserProfile(ctx, token)
	if err != nil || p.UnitName != "Unit Contoh" || p.NIP != "123" || p.Nama != "Contoh" || p.IDSDM != "sdm-1" {
		t.Fatal(p, err)
	}
	if _, err := s.GetUserProfile(ctx, sdm.Forge(user(nil))); !errors.Is(err, ssot.ErrTokenRevoked) {
		t.Fatal(err)
	}
	if _, err := s.GetUserRoles(ctx, sdm.Forge(user(nil))); !errors.Is(err, ssot.ErrTokenRevoked) {
		t.Fatal(err)
	}
}

func TestInjectUnitScope(t *testing.T) {
	sdm := ssottest.New(t)
	sdm.SetUnits(unit.Unit{ID: 1}, unit.Unit{ID: 10, ParentID: ptr(1)}, unit.Unit{ID: 11, ParentID: ptr(10)}, unit.Unit{ID: 20, ParentID: ptr(1)})
	s := sdmAuth(sdm.URL, nil)
	h := unit.New(sdm.URL, unit.Options{})

	scopeOf := func(u ssottest.User) (got unit.Scope, status int) {
		status, _ = hit("GET", sdm.Login(u), s.AuthMiddleware(), s.InjectUnitScope(h, "semua-unit"), func(c *gin.Context) {
			var ok bool
			if got, ok = ssotauth.GetUnitScope(c); !ok {
				t.Error("scope missing")
			}
		})
		return got, status
	}
	// unit_struktural must not widen the scope.
	got, _ := scopeOf(user(func(u *ssottest.User) { u.UnitID, u.UnitStruktural = " 010 ", []string{"20"} }))
	if !reflect.DeepEqual(got, unit.Scope{UnitIDs: []string{"10", "11"}}) || got.Allows("20") || !got.Allows("11") {
		t.Fatalf("%+v", got)
	}
	if got, _ = scopeOf(user(func(u *ssottest.User) { u.UnitID, u.UnitStruktural = "", []string{"20"} })); !got.Empty() {
		t.Fatalf("no unit_id must mean empty scope: %+v", got)
	}
	if got, _ = scopeOf(user(func(u *ssottest.User) { u.Permissions = []string{"semua-unit"} })); !got.All {
		t.Fatalf("%+v", got)
	}

	// No unit tree: refuse, do not continue without a scope.
	h = unit.New("http://127.0.0.1:1", unit.Options{})
	if _, status := scopeOfStatus(sdm, s, h); status != "UNIT_SCOPE_UNAVAILABLE" {
		t.Fatal(status)
	}
	hit("GET", "x", func(c *gin.Context) {
		if sc, ok := ssotauth.GetUnitScope(c); ok || !sc.Empty() || sc.Allows("10") {
			t.Error("a missing scope must allow nothing")
		}
	})
}

func scopeOfStatus(sdm *ssottest.Server, s *ssotauth.SSOTAuth, h *unit.Hierarchy) (int, string) {
	return hit("GET", sdm.Login(user(nil)), s.AuthMiddleware(), s.InjectUnitScope(h))
}

func TestConfigValidate(t *testing.T) {
	for _, k := range []struct {
		name string
		c    ssotauth.Config
		want string // "" = valid
	}{
		{"sdm https", ssotauth.Config{BaseURL: "https://sdm.contoh.test", AppID: app, AllowedAudiences: []string{app}, VerifyMode: ssotauth.VerifySDM}, ""},
		{"sdm loopback", ssotauth.Config{BaseURL: "http://127.0.0.1:9000", AppID: app, AllowedAudiences: []string{app}, VerifyMode: ssotauth.VerifySDM}, ""},
		{"sdm http", ssotauth.Config{BaseURL: "http://sdm.contoh.test", AppID: app, AllowedAudiences: []string{app}, VerifyMode: ssotauth.VerifySDM}, "https"},
		{"remote http", ssotauth.Config{BaseURL: "http://sdm.contoh.test", AppID: app, VerifyMode: ssotauth.VerifyRemote}, "https"},
		{"sdm without audience", ssotauth.Config{BaseURL: "https://sdm.contoh.test", AppID: app, VerifyMode: ssotauth.VerifySDM}, "AllowedAudiences"},
		{"blank audience", ssotauth.Config{BaseURL: "https://sdm.contoh.test", AppID: app, AllowedAudiences: []string{" "}, VerifyMode: ssotauth.VerifySDM}, "empty value"},
		{"no base", ssotauth.Config{AppID: app, AllowedAudiences: []string{app}, VerifyMode: ssotauth.VerifySDM}, "BaseURL"},
		{"no app", ssotauth.Config{BaseURL: "https://sdm.contoh.test", VerifyMode: ssotauth.VerifySDM}, "AppID"},
		{"local without key", ssotauth.Config{BaseURL: "https://sdm.contoh.test", AppID: app}, "SecretKey"},
		{"local with key", ssotauth.Config{BaseURL: "https://sdm.contoh.test", AppID: app, SecretKey: "k"}, ""},
		{"unknown mode", ssotauth.Config{BaseURL: "https://sdm.contoh.test", AppID: app, VerifyMode: 9}, "unknown"},
	} {
		err := k.c.Validate()
		if (k.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), k.want)) {
			t.Errorf("%s: %v", k.name, err)
		}
	}
}
