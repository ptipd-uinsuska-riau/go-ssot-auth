package ssotauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
)

const testSecret = "rahasia-uji"

func init() { gin.SetMode(gin.TestMode) }

// ssotStub is an httptest SSOT counting validate-token calls.
type ssotStub struct {
	srv            *httptest.Server
	validateCalls  atomic.Int32
	validateStatus int
	validateBody   string
}

func newStub(t *testing.T) *ssotStub {
	s := &ssotStub{validateStatus: 200, validateBody: `{"status":1,"id_sdm":"uuid-1","token_type":"access"}`}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/validate-token":
			s.validateCalls.Add(1)
			w.WriteHeader(s.validateStatus)
			_, _ = w.Write([]byte(s.validateBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func sign(t *testing.T, method gojwt.SigningMethod, key any, kid string, mod func(*jwt.SSOTClaims)) string {
	t.Helper()
	c := &jwt.SSOTClaims{
		IDSDM:     "uuid-1",
		TokenType: "access",
		RegisteredClaims: gojwt.RegisteredClaims{
			ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	if mod != nil {
		mod(c)
	}
	tok := gojwt.NewWithClaims(method, c)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hsToken(t *testing.T, mod func(*jwt.SSOTClaims)) string {
	return sign(t, gojwt.SigningMethodHS256, []byte(testSecret), "", mod)
}

func edToken(t *testing.T, priv ed25519.PrivateKey) string {
	return sign(t, gojwt.SigningMethodEdDSA, priv, "ed-1", nil)
}

func call(h gin.HandlerFunc, token string) (*httptest.ResponseRecorder, string) {
	r := gin.New()
	r.GET("/x", h, func(c *gin.Context) { c.Status(http.StatusOK) })
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var b map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	code, _ := b["error_code"].(string)
	return w, code
}

func TestNew_V11StyleConfig(t *testing.T) {
	stub := newStub(t)
	s := New(Config{BaseURL: stub.srv.URL, SecretKey: testSecret, AppID: "app", Timeout: 2 * time.Second})
	h := s.AuthMiddleware()

	if w, code := call(h, hsToken(t, nil)); w.Code != 200 {
		t.Fatalf("access token: code=%d %s", w.Code, code)
	}
	if n := stub.validateCalls.Load(); n != 0 {
		t.Fatalf("VerifyLocal must not call SSOT, calls=%d", n)
	}
	if w, code := call(h, hsToken(t, func(c *jwt.SSOTClaims) { c.TokenType = "refresh" })); w.Code != 401 || code != "AUTH_TOKEN_WRONG_TYPE" {
		t.Fatalf("refresh: code=%d %s", w.Code, code)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if w, code := call(h, edToken(t, priv)); w.Code != 401 || code != "AUTH_TOKEN_INVALID" {
		t.Fatalf("EdDSA under v1.1 config must be 401 INVALID (not 503): code=%d %s", w.Code, code)
	}
	if n := stub.validateCalls.Load(); n != 0 {
		t.Fatalf("no SSOT calls expected, calls=%d", n)
	}
}

func TestNew_ExplicitJWKSURLEnablesEdDSA(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"ed-1","x":"` +
			base64.RawURLEncoding.EncodeToString(pub) + `","alg":"EdDSA","use":"sig"}]}`))
	}))
	defer jwks.Close()
	s := New(Config{BaseURL: "http://127.0.0.1:1", SecretKey: testSecret, AppID: "app", JWKSURL: jwks.URL})
	if w, code := call(s.AuthMiddleware(), edToken(t, priv)); w.Code != 200 {
		t.Fatalf("code=%d %s", w.Code, code)
	}
}

func TestNew_VerifyRemote(t *testing.T) {
	stub := newStub(t)
	s := New(Config{BaseURL: stub.srv.URL, SecretKey: testSecret, AppID: "app", Timeout: 2 * time.Second, VerifyMode: VerifyRemote})
	h := s.AuthMiddleware()
	tok := hsToken(t, nil)

	// cache wired: two requests, one validate call
	for i := 0; i < 2; i++ {
		if w, code := call(h, tok); w.Code != 200 {
			t.Fatalf("req %d: code=%d %s", i, w.Code, code)
		}
	}
	if n := stub.validateCalls.Load(); n != 1 {
		t.Fatalf("want 1 validate call (cached), got %d", n)
	}

	// revoked
	stub2 := newStub(t)
	stub2.validateStatus, stub2.validateBody = 401, `{"status":0}`
	s2 := New(Config{BaseURL: stub2.srv.URL, SecretKey: testSecret, AppID: "app", VerifyMode: VerifyRemote})
	if w, code := call(s2.AuthMiddleware(), tok); w.Code != 401 || code != "AUTH_TOKEN_REVOKED" {
		t.Fatalf("revoked: code=%d %s", w.Code, code)
	}

	// SSOT down
	down := newStub(t)
	url := down.srv.URL
	down.srv.Close()
	s3 := New(Config{BaseURL: url, SecretKey: testSecret, AppID: "app", Timeout: time.Second, VerifyMode: VerifyRemote})
	if w, code := call(s3.AuthMiddleware(), tok); w.Code != 503 || code != "AUTH_SSOT_UNAVAILABLE" {
		t.Fatalf("down: code=%d %s", w.Code, code)
	}
}

func TestNew_NegativeCacheTTLDisablesCache(t *testing.T) {
	stub := newStub(t)
	s := New(Config{BaseURL: stub.srv.URL, SecretKey: testSecret, AppID: "app", VerifyMode: VerifyRemote, ValidateCacheTTL: -1})
	tok := hsToken(t, nil)
	for i := 0; i < 2; i++ {
		call(s.AuthMiddleware(), tok)
	}
	if n := stub.validateCalls.Load(); n != 2 {
		t.Fatalf("want 2 validate calls, got %d", n)
	}
}
