package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/ssot"
)

const testSecret = "rahasia-uji"

func init() { gin.SetMode(gin.TestMode) }

func mkToken(t *testing.T, secret string, mod func(*jwt.SSOTClaims)) string {
	t.Helper()
	c := &jwt.SSOTClaims{
		IDSDM:     "uuid-1",
		Email:     "a@b.c",
		TokenType: "access",
		RegisteredClaims: gojwt.RegisteredClaims{
			ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	if mod != nil {
		mod(c)
	}
	s, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, c).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type fakeSSOT struct {
	srv    *httptest.Server
	calls  atomic.Int32
	status int
	body   string
}

func newFakeSSOT(t *testing.T, status int, body string) *fakeSSOT {
	f := &fakeSSOT{status: status, body: body}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

const okBody = `{"status":1,"id_sdm":"uuid-1","email":"a@b.c","token_type":"access"}`

func (f *fakeSSOT) client() *ssot.Client {
	return ssot.NewClientWithHTTP(f.srv.URL, "app", &http.Client{Timeout: 2 * time.Second})
}

func newRouter(m *Middleware, handler gin.HandlerFunc) *gin.Engine {
	r := gin.New()
	r.GET("/x", m.Authenticate(), handler)
	return r
}

func do(r *gin.Engine, token string) *httptest.ResponseRecorder {
	return doCtx(r, context.Background(), token)
}

func doCtx(r *gin.Engine, ctx context.Context, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(ctx)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var b map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	s, _ := b["error_code"].(string)
	return s
}

func ok(c *gin.Context) { c.Status(http.StatusOK) }

func remoteMW(f *fakeSSOT, secret string, ttl time.Duration) *Middleware {
	return NewMiddlewareWithOptions(jwt.NewService(secret), MiddlewareOptions{Remote: f.client(), CacheTTL: ttl})
}

func TestAuth_LocalModeUnchanged(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	r := newRouter(NewMiddleware(jwt.NewService(testSecret)), ok)
	if w := do(r, mkToken(t, testSecret, nil)); w.Code != 200 {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
	if f.calls.Load() != 0 {
		t.Fatalf("calls=%d", f.calls.Load())
	}
	if w := do(r, mkToken(t, "salah", nil)); w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_INVALID_SIGNATURE" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
	if w := do(r, ""); w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_MISSING" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_RemoteRevoked401(t *testing.T) {
	f := newFakeSSOT(t, 401, `{"status":0}`)
	w := do(newRouter(remoteMW(f, testSecret, time.Minute), ok), mkToken(t, testSecret, nil))
	if w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_REVOKED" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_RemoteDown503(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	f.srv.Close()
	w := do(newRouter(remoteMW(f, testSecret, time.Minute), ok), mkToken(t, testSecret, nil))
	if w.Code != 503 || errCode(t, w) != "AUTH_SSOT_UNAVAILABLE" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_Remote5xxAndEnvelope503NotCached(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{"5xx": {500, `{}`}, "envelope": {200, `{"status":0}`}, "emptyIDSDM": {200, `{"status":1,"id_sdm":""}`}} {
		t.Run(name, func(t *testing.T) {
			f := newFakeSSOT(t, tc.status, tc.body)
			r := newRouter(remoteMW(f, testSecret, time.Minute), ok)
			tok := mkToken(t, testSecret, nil)
			for i := 0; i < 2; i++ {
				if w := do(r, tok); w.Code != 503 || errCode(t, w) != "AUTH_SSOT_UNAVAILABLE" {
					t.Fatalf("code=%d %s", w.Code, w.Body)
				}
			}
			if f.calls.Load() != 2 {
				t.Fatalf("failure was cached: calls=%d", f.calls.Load())
			}
		})
	}
}

func TestAuth_RemoteCached(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	r := newRouter(remoteMW(f, testSecret, time.Minute), ok)
	tok := mkToken(t, testSecret, nil)
	for i := 0; i < 3; i++ {
		if w := do(r, tok); w.Code != 200 {
			t.Fatalf("code=%d %s", w.Code, w.Body)
		}
	}
	if f.calls.Load() != 1 {
		t.Fatalf("calls=%d", f.calls.Load())
	}
}

func TestAuth_CacheNotPastExpiry(t *testing.T) {
	m := remoteMW(newFakeSSOT(t, 200, okBody), testSecret, time.Minute)
	base := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return base }
	exp := func(d time.Duration) *jwt.SSOTClaims {
		return &jwt.SSOTClaims{RegisteredClaims: gojwt.RegisteredClaims{ExpiresAt: gojwt.NewNumericDate(base.Add(d))}}
	}
	if got := m.cacheTTL(exp(2 * time.Second)); got != 2*time.Second {
		t.Fatalf("ttl=%v", got)
	}
	if got := m.cacheTTL(exp(time.Hour)); got != time.Minute {
		t.Fatalf("ttl=%v", got)
	}
	if got := m.cacheTTL(&jwt.SSOTClaims{}); got != time.Minute {
		t.Fatalf("no exp ttl=%v", got)
	}
	if got := m.cacheTTL(exp(-time.Second)); got > 0 {
		t.Fatalf("expired ttl=%v", got)
	}
}

func TestAuth_RefreshToken401(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	for name, secret := range map[string]string{"withSecret": testSecret, "noSecret": ""} {
		t.Run(name, func(t *testing.T) {
			before := f.calls.Load()
			w := do(newRouter(remoteMW(f, secret, time.Minute), ok), mkToken(t, testSecret, func(c *jwt.SSOTClaims) { c.TokenType = "refresh" }))
			if w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_WRONG_TYPE" {
				t.Fatalf("code=%d %s", w.Code, w.Body)
			}
			if f.calls.Load() != before {
				t.Fatal("remote called")
			}
		})
	}
}

func TestAuth_Audience(t *testing.T) {
	svc := jwt.NewService(testSecret, jwt.WithAllowedAudiences("sitasi"))
	r := newRouter(NewMiddleware(svc), ok)
	w := do(r, mkToken(t, testSecret, func(c *jwt.SSOTClaims) { c.Audience = []string{"lain"} }))
	if w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_AUDIENCE" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_DelegationInContext(t *testing.T) {
	var deleg bool
	var by string
	var byOK bool
	h := func(c *gin.Context) {
		deleg = GetIsDelegated(c)
		by, byOK = GetDelegatedBy(c)
		c.Status(200)
	}
	r := newRouter(NewMiddleware(jwt.NewService(testSecret)), h)
	if w := do(r, mkToken(t, testSecret, func(c *jwt.SSOTClaims) { c.IsDelegated = true; c.DelegatedBy = "boss" })); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if !deleg || !byOK || by != "boss" {
		t.Fatalf("deleg=%v by=%q ok=%v", deleg, by, byOK)
	}
	if w := do(r, mkToken(t, testSecret, nil)); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if deleg {
		t.Fatal("should not be delegated")
	}
}

func TestAuth_RemoteUserIDFromClaimsAndMismatch(t *testing.T) {
	var uid string
	h := func(c *gin.Context) { uid, _ = GetUserID(c); c.Status(200) }
	f := newFakeSSOT(t, 200, okBody)
	if w := do(newRouter(remoteMW(f, testSecret, time.Minute), h), mkToken(t, testSecret, nil)); w.Code != 200 || uid != "uuid-1" {
		t.Fatalf("code=%d uid=%q", w.Code, uid)
	}
	f2 := newFakeSSOT(t, 200, `{"status":1,"id_sdm":"orang-lain"}`)
	w := do(newRouter(remoteMW(f2, testSecret, time.Minute), ok), mkToken(t, testSecret, nil))
	if w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_INVALID" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_RemoteNoSecretMustPassRemote(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	r := newRouter(remoteMW(f, "", time.Minute), ok)
	if w := do(r, mkToken(t, "apa-saja", nil)); w.Code != 200 {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
	if f.calls.Load() != 1 {
		t.Fatalf("calls=%d", f.calls.Load())
	}
	f.status, f.body = 401, `{}`
	if w := do(newRouter(remoteMW(f, "", 0), ok), mkToken(t, "apa-saja", nil)); w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_REVOKED" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
	if w := do(r, "bukan-jwt"); w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_INVALID" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_RequestCancelledNo503Body(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	f.srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := doCtx(newRouter(remoteMW(f, testSecret, time.Minute), ok), ctx, mkToken(t, testSecret, nil))
	if w.Body.Len() != 0 || w.Code != 499 {
		t.Fatalf("code=%d body=%q", w.Code, w.Body)
	}
}

func TestAuth_RemoteNoSecretEnforcesAudience(t *testing.T) {
	f := newFakeSSOT(t, 200, okBody)
	svc := jwt.NewService("", jwt.WithAllowedAudiences("sitasi"))
	r := newRouter(NewMiddlewareWithOptions(svc, MiddlewareOptions{Remote: f.client(), CacheTTL: time.Minute}), ok)
	w := do(r, mkToken(t, "x", func(c *jwt.SSOTClaims) { c.Audience = []string{"lain"} }))
	if w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_AUDIENCE" {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
	if f.calls.Load() != 0 {
		t.Fatal("remote called")
	}
	if w := do(r, mkToken(t, "x", func(c *jwt.SSOTClaims) { c.Audience = []string{"sitasi"} })); w.Code != 200 {
		t.Fatalf("code=%d %s", w.Code, w.Body)
	}
}

func TestAuth_KeySourceUnavailable503(t *testing.T) {
	jw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer jw.Close()
	svc := jwt.NewService("", jwt.WithKeySource(jwt.NewJWKS(jw.URL, jw.Client(), time.Minute)))
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tk := gojwt.NewWithClaims(gojwt.SigningMethodEdDSA, &jwt.SSOTClaims{IDSDM: "u", TokenType: "access"})
	tk.Header["kid"] = "k1"
	tok, err := tk.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeSSOT(t, 200, okBody)
	for name, m := range map[string]*Middleware{
		"local":  NewMiddleware(svc),
		"remote": NewMiddlewareWithOptions(svc, MiddlewareOptions{Remote: f.client(), CacheTTL: time.Minute}),
	} {
		w := do(newRouter(m, ok), tok)
		if w.Code != 503 || errCode(t, w) != "AUTH_SSOT_UNAVAILABLE" {
			t.Fatalf("%s: code=%d %s", name, w.Code, w.Body)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("remote called")
	}
}

func TestAuth_Remote4xxIsTokenInvalid401(t *testing.T) {
	f := newFakeSSOT(t, 400, `{"status":0,"error_msg":"bad"}`)
	r := newRouter(remoteMW(f, testSecret, time.Minute), ok)
	tok := mkToken(t, testSecret, nil)
	for i := 0; i < 2; i++ {
		if w := do(r, tok); w.Code != 401 || errCode(t, w) != "AUTH_TOKEN_INVALID" {
			t.Fatalf("code=%d %s", w.Code, w.Body)
		}
	}
	if f.calls.Load() != 2 {
		t.Fatalf("rejection cached: calls=%d", f.calls.Load())
	}
}
