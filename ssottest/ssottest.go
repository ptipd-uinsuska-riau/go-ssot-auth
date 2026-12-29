// Package ssottest provides a fake SDM server for tests of applications that use go-ssot-auth.
//
// The fake follows the handlers of SDM, not the structs of this library: it verifies signatures,
// takes the identity from the token, refuses unknown and revoked tokens with 401, and answers in
// the envelopes SDM uses. Endpoints:
//
//	GET  /v1/auth/validate-token      (flat body, no "data")
//	POST /permission/check-permission
//	POST /permission/check-role       (lists roles; has no has_role, exactly like SDM)
//	GET  /permission/check-role-v2
//	GET  /permission/user/profile
//	GET  /v1/public/units
//	GET  /.well-known/jwks.json       (no keys; tokens are HS256)
package ssottest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/jwt"
	"github.com/ptipd-uinsuska-riau/go-ssot-auth/unit"
)

// User describes who a token is issued for. Only IDSDM is required.
type User struct {
	IDSDM          string
	Email          string
	Nama           string
	NIP            string
	NIDN           string
	JenisSDM       string
	StatusPegawai  string
	StatusAktif    string
	GelarDepan     string
	GelarBelakang  string
	UnitID         string
	UnitStruktural []string
	Permissions    []string
	Roles          []string
	// DelegatedBy, when set, makes the token a delegated one.
	DelegatedBy string
	// Audience is the aud claim, normally the application ID.
	Audience []string
	// TokenType defaults to "access".
	TokenType string
	// ExpiresIn defaults to one hour; negative yields an expired token.
	ExpiresIn time.Duration
}

// Server is the fake SDM. Its methods are safe for concurrent use.
type Server struct {
	// URL is the base URL to use as ssotauth.Config.BaseURL.
	URL string

	key []byte

	mu     sync.Mutex
	users  map[string]User   // by id_sdm
	tokens map[string]string // live tokens -> id_sdm
	units  []unit.Unit
	status int
	calls  map[string]int
}

// New starts a fake SDM that is closed when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{
		key:    []byte(randomHex(32)),
		users:  map[string]User{},
		tokens: map[string]string{},
		calls:  map[string]int{},
	}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// SecretKey is the HS256 key the fake signs with, for testing the modes that need it.
func (s *Server) SecretKey() string { return string(s.key) }

// Login registers u (replacing an earlier user with the same IDSDM) and returns a live token.
func (s *Server) Login(u User) string {
	token := sign(u, s.key)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.IDSDM] = u
	s.tokens[token] = u.IDSDM
	return token
}

// Forge returns a token with the claims of u that SDM never signed.
func (s *Server) Forge(u User) string { return sign(u, []byte(randomHex(32))) }

// Revoke ends the session of a token, like a logout.
func (s *Server) Revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, token)
}

// SetPermissions replaces the permissions of a registered user.
func (s *Server) SetPermissions(idSDM string, permissions ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[idSDM]
	u.Permissions = slices.Clone(permissions)
	s.users[idSDM] = u
}

// SetUnits sets the unit list. Inactive units are left out of the answer, as SDM does.
func (s *Server) SetUnits(units ...unit.Unit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.units = slices.Clone(units)
}

// SetStatus makes every endpoint answer with this HTTP status, e.g. 503 to simulate an outage.
// 0 restores normal service.
func (s *Server) SetStatus(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

// Calls returns how many requests a path received.
func (s *Server) Calls(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[path]
}

func sign(u User, key []byte) string {
	if u.TokenType == "" {
		u.TokenType = "access"
	}
	if u.ExpiresIn == 0 {
		u.ExpiresIn = time.Hour
	}
	now := time.Now()
	t := gojwt.NewWithClaims(gojwt.SigningMethodHS256, &jwt.SSOTClaims{
		ID:             "user-" + u.IDSDM,
		Email:          u.Email,
		UnitID:         u.UnitID,
		UnitStruktural: u.UnitStruktural,
		IDSDM:          u.IDSDM,
		SessionID:      "sess_" + randomHex(8),
		TokenType:      u.TokenType,
		IsDelegated:    u.DelegatedBy != "",
		DelegatedBy:    u.DelegatedBy,
		RegisteredClaims: gojwt.RegisteredClaims{
			ID:        randomHex(16),
			Subject:   "user-" + u.IDSDM,
			Audience:  u.Audience,
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(now.Add(u.ExpiresIn)),
		},
	})
	t.Header["kid"] = "hs-1"
	str, err := t.SignedString(key)
	if err != nil {
		panic(err)
	}
	return str
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]any{"status": 0, "rc": status, "error_msg": msg})
}

func succeed(w http.ResponseWriter, data any) {
	reply(w, http.StatusOK, map[string]any{
		"status": 1, "rc": http.StatusOK, "message": "ok", "data": data, "ts": time.Now().Unix(),
	})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[r.URL.Path]++
	if s.status != 0 {
		fail(w, s.status, "simulated status")
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /.well-known/jwks.json":
		reply(w, http.StatusOK, map[string]any{"keys": []any{}})
		return
	case "GET /v1/public/units":
		units := []unit.Unit{}
		for _, u := range s.units {
			if u.Active() {
				units = append(units, u)
			}
		}
		succeed(w, units)
		return
	case "GET /v1/auth/validate-token", "POST /permission/check-permission", "POST /permission/check-role",
		"GET /permission/check-role-v2", "GET /permission/user/profile":
	default:
		http.NotFound(w, r)
		return
	}

	claims, msg := s.authenticate(r)
	if claims == nil {
		fail(w, http.StatusUnauthorized, msg)
		return
	}
	u := s.users[claims.IDSDM]
	switch r.URL.Path {
	case "/v1/auth/validate-token":
		reply(w, http.StatusOK, map[string]any{
			"status": 1, "rc": http.StatusOK, "valid": true,
			"user_id": claims.ID, "id_sdm": claims.IDSDM, "email": claims.Email, "unit_id": claims.UnitID,
			"unit_struktural": claims.UnitStruktural, "token_type": claims.TokenType,
			"expires_at": claims.ExpiresAt, "issued_at": claims.IssuedAt,
		})
	case "/permission/check-permission":
		s.checkPermission(w, r)
	case "/permission/check-role":
		var req struct {
			AppID string `json:"app_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		replyRoles(w, req.AppID, u)
	case "/permission/check-role-v2":
		replyRoles(w, r.URL.Query().Get("app_id"), u)
	case "/permission/user/profile":
		var own unit.Unit
		for _, x := range s.units {
			if strconv.Itoa(x.ID) == claims.UnitID {
				own = x
			}
		}
		succeed(w, map[string]any{
			"user_id": claims.ID, "id_sdm": claims.IDSDM, "email": claims.Email,
			"nama": u.Nama, "nip": u.NIP, "nidn": u.NIDN, "jenis_sdm": u.JenisSDM,
			"status_pegawai": u.StatusPegawai, "status_aktif": u.StatusAktif,
			"gelar_depan": u.GelarDepan, "gelar_belakang": u.GelarBelakang,
			"unit_id": claims.UnitID, "unit_name": own.Nama, "unit_code": own.Kode,
		})
	}
}

// authenticate mirrors the token checks SDM runs before every one of these handlers: signature,
// expiry, token type, then the session table. nil claims mean 401.
func (s *Server) authenticate(r *http.Request) (*jwt.SSOTClaims, string) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims := &jwt.SSOTClaims{}
	_, err := gojwt.ParseWithClaims(raw, claims, func(*gojwt.Token) (any, error) { return s.key, nil },
		gojwt.WithValidMethods([]string{"HS256"}), gojwt.WithExpirationRequired())
	if err != nil {
		return nil, "Token validation failed: " + err.Error()
	}
	if claims.TokenType != "access" {
		return nil, "Token validation failed: token bukan token access"
	}
	if _, live := s.tokens[raw]; !live {
		return nil, "Token has been revoked. Please login again."
	}
	return claims, ""
}

func (s *Server) checkPermission(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID     string `json:"user_id"`
		SessionID  string `json:"session_id"`
		AppID      string `json:"app_id"`
		Permission string `json:"permission"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil ||
		req.UserID == "" || req.SessionID == "" || req.AppID == "" || req.Permission == "" {
		fail(w, http.StatusUnprocessableEntity, "Missing required fields: user_id, session_id, app_id, permission")
		return
	}
	if !strings.HasPrefix(req.SessionID, "sess_") || len(req.SessionID) < 15 || len(req.SessionID) > 50 {
		fail(w, http.StatusUnauthorized, "Invalid or expired session")
		return
	}
	succeed(w, map[string]any{
		"has_permission": slices.Contains(s.users[req.UserID].Permissions, req.Permission),
		"user_id":        req.UserID, "app_id": req.AppID, "permission": req.Permission,
		"checked_at": time.Now().Unix(),
	})
}

func replyRoles(w http.ResponseWriter, appID string, u User) {
	if appID == "" {
		fail(w, http.StatusUnprocessableEntity, "Missing required parameter: app_id")
		return
	}
	succeed(w, map[string]any{
		"user_id": u.IDSDM, "app_id": appID, "roles": append([]string{}, u.Roles...),
		"role_count": len(u.Roles), "checked_at": time.Now().Unix(),
	})
}
