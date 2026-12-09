package permission

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/auth"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
)

// fakeSSOT answers check-permission per permission name from the table:
// "ok" -> status 1 data true, "no" -> status 1 data false, other -> status 0.
func fakeSSOT(t *testing.T, calls *int32, answers map[string]string) *ssot.Client {
	t.Helper()
	gin.SetMode(gin.TestMode)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		body := string(buf[:n])
		w.Header().Set("Content-Type", "application/json")
		for name, a := range answers {
			if strings.Contains(body, `"`+name+`"`) {
				switch a {
				case "revoked":
					w.WriteHeader(http.StatusUnauthorized)
					w.Write([]byte(`{"status":0,"error_msg":"rahasia-internal"}`))
				case "ok":
					w.Write([]byte(`{"status":1,"data":{"has_permission":true,"has_role":true}}`))
				case "no":
					w.Write([]byte(`{"status":1,"data":{"has_permission":false,"has_role":false}}`))
				default:
					w.Write([]byte(`{"status":0,"error_code":"X","error_msg":"rahasia-internal"}`))
				}
				return
			}
		}
		w.Write([]byte(`{"status":0}`))
	}))
	t.Cleanup(srv.Close)
	return ssot.NewClientWithHTTP(srv.URL, "app", srv.Client())
}

func run(h gin.HandlerFunc, ctx context.Context) *httptest.ResponseRecorder {
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(auth.KeyUserID, "u1")
		c.Set(auth.KeySessionID, "s1")
		c.Set(auth.KeyToken, "tok")
	})
	r.GET("/", h, func(c *gin.Context) { c.String(200, "ok") })
	req := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestPerm_CachedWithinTTL(t *testing.T) {
	var calls int32
	m := NewMiddlewareWithCache(fakeSSOT(t, &calls, map[string]string{"p1": "ok"}), 5*time.Minute)
	for i := 0; i < 2; i++ {
		if w := run(m.RequirePermission("p1"), context.Background()); w.Code != 200 {
			t.Fatalf("code %d", w.Code)
		}
	}
	if calls != 1 {
		t.Fatalf("calls=%d want 1", calls)
	}
}

func TestPerm_NoCacheByDefault(t *testing.T) {
	var calls int32
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"p1": "ok"}))
	for i := 0; i < 2; i++ {
		run(m.RequirePermission("p1"), context.Background())
	}
	if calls != 2 {
		t.Fatalf("calls=%d want 2", calls)
	}
}

func TestPerm_DeniedIsCachedToo(t *testing.T) {
	var calls int32
	m := NewMiddlewareWithCache(fakeSSOT(t, &calls, map[string]string{"p1": "no"}), time.Minute)
	for i := 0; i < 2; i++ {
		if w := run(m.RequirePermission("p1"), context.Background()); w.Code != 403 {
			t.Fatalf("code %d", w.Code)
		}
	}
	if calls != 1 {
		t.Fatalf("calls=%d want 1", calls)
	}
}

func TestPerm_ErrorIs503NotCached(t *testing.T) {
	var calls int32
	m := NewMiddlewareWithCache(fakeSSOT(t, &calls, map[string]string{"p1": "err"}), time.Minute)
	var w *httptest.ResponseRecorder
	for i := 0; i < 2; i++ {
		w = run(m.RequirePermission("p1"), context.Background())
	}
	if w.Code != 503 || !strings.Contains(w.Body.String(), "PERMISSION_CHECK_FAILED") {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "details") || strings.Contains(w.Body.String(), "rahasia") {
		t.Fatalf("bocor: %s", w.Body.String())
	}
	if calls != 2 {
		t.Fatalf("galat tidak boleh di-cache, calls=%d", calls)
	}
}

func TestRole_ErrorIs503(t *testing.T) {
	var calls int32
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"r1": "err"}))
	w := run(m.RequireRole("r1"), context.Background())
	if w.Code != 503 || strings.Contains(w.Body.String(), "details") {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
}

func TestPermAny_AllErrors503(t *testing.T) {
	var calls int32
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"a": "err", "b": "err"}))
	w := run(m.RequireAnyPermission("a", "b"), context.Background())
	if w.Code != 503 {
		t.Fatalf("code %d", w.Code)
	}
}

func TestPermAny_OneGranted(t *testing.T) {
	var calls int32
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"a": "err", "b": "ok"}))
	if w := run(m.RequireAnyPermission("a", "b"), context.Background()); w.Code != 200 {
		t.Fatalf("code %d", w.Code)
	}
}

func TestPermAny_DeniedAndErrorIs403(t *testing.T) {
	var calls int32
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"a": "err", "b": "no"}))
	if w := run(m.RequireAnyPermission("a", "b"), context.Background()); w.Code != 403 {
		t.Fatalf("code %d", w.Code)
	}
}

func TestPerm_CancelledContextIs499(t *testing.T) {
	var calls int32
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"p1": "ok"}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := run(m.RequirePermission("p1"), ctx)
	if w.Code != 499 || w.Body.Len() != 0 {
		t.Fatalf("code %d body %q", w.Code, w.Body.String())
	}
}

func assertRevoked401(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != 401 || !strings.Contains(w.Body.String(), "AUTH_TOKEN_REVOKED") {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "rahasia") {
		t.Fatalf("bocor: %s", w.Body.String())
	}
}

func TestPerm_RevokedIs401NotCached(t *testing.T) {
	var calls int32
	m := NewMiddlewareWithCache(fakeSSOT(t, &calls, map[string]string{"p1": "revoked"}), time.Minute)
	var w *httptest.ResponseRecorder
	for i := 0; i < 2; i++ {
		w = run(m.RequirePermission("p1"), context.Background())
	}
	assertRevoked401(t, w)
	if calls != 2 {
		t.Fatalf("401 tidak boleh di-cache, calls=%d", calls)
	}
}

func TestRole_RevokedIs401NotCached(t *testing.T) {
	var calls int32
	m := NewMiddlewareWithCache(fakeSSOT(t, &calls, map[string]string{"r1": "revoked"}), time.Minute)
	var w *httptest.ResponseRecorder
	for i := 0; i < 2; i++ {
		w = run(m.RequireRole("r1"), context.Background())
	}
	assertRevoked401(t, w)
	if calls != 2 {
		t.Fatalf("401 tidak boleh di-cache, calls=%d", calls)
	}
}

func TestPermAny_AnyRevokedIs401(t *testing.T) {
	var calls int32
	// "a" ditolak (403 path), "b" dicabut, "c" diberikan -> tetap 401 selama ada yang dicabut sebelum granted
	m := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"a": "no", "b": "revoked", "c": "ok"}))
	assertRevoked401(t, run(m.RequireAnyPermission("a", "b", "c"), context.Background()))
	// revoked bercampur galat biasa tetap 401
	m2 := NewMiddleware(fakeSSOT(t, &calls, map[string]string{"a": "err", "b": "revoked"}))
	assertRevoked401(t, run(m2.RequireAnyPermission("a", "b"), context.Background()))
}
