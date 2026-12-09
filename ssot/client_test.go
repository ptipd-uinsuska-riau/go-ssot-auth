package ssot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateToken_OK(t *testing.T) {
	var gotAuth, gotPath, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotMethod = r.Header.Get("Authorization"), r.URL.Path, r.Method
		_, _ = w.Write([]byte(`{"status":1,"rc":200,"id_sdm":"u1","user_id":"nip1","email":"a@b.c","unit_id":"un1","token_type":"access"}`))
	}))
	defer srv.Close()

	c := NewClientWithHTTP(srv.URL, "app", srv.Client())
	res, err := c.ValidateToken(context.Background(), "tok")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IDSDM != "u1" || res.UserID != "nip1" || res.TokenType != "access" || res.Status != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotAuth != "Bearer tok" || gotPath != "/v1/auth/validate-token" || gotMethod != http.MethodGet {
		t.Fatalf("bad request: %s %s %s", gotMethod, gotPath, gotAuth)
	}
}

func TestValidateToken_Revoked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"status":0}`))
	}))
	defer srv.Close()

	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).ValidateToken(context.Background(), "tok")
	if !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("want ErrTokenRevoked, got %v", err)
	}
}

func TestValidateToken_Unavailable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	hc := srv.Client()
	url := srv.URL
	srv.Close()

	_, err := NewClientWithHTTP(url, "app", hc).ValidateToken(context.Background(), "secret-token")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("token leaked in error: %v", err)
	}
}

func TestValidateToken_5xxUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).ValidateToken(context.Background(), "tok")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}

func TestValidateToken_Envelope0(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":0}`))
	}))
	defer srv.Close()

	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).ValidateToken(context.Background(), "tok")
	if !errors.Is(err, ErrEnvelope) {
		t.Fatalf("want ErrEnvelope, got %v", err)
	}
}

func TestCheckPermission_Envelope0IsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":0,"data":{"has_permission":false}}`))
	}))
	defer srv.Close()

	ok, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).CheckPermissionContext(context.Background(), "u", "s", "p", "tok")
	if !errors.Is(err, ErrEnvelope) || ok {
		t.Fatalf("want ErrEnvelope/false, got %v/%v", ok, err)
	}
}

func TestCheckRole_Envelope0IsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":0,"data":{"has_role":true}}`))
	}))
	defer srv.Close()

	ok, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).CheckRoleContext(context.Background(), "u", "s", "r", "tok")
	if !errors.Is(err, ErrEnvelope) || ok {
		t.Fatalf("want ErrEnvelope/false, got %v/%v", ok, err)
	}
}

func TestCheckPermission_5xxUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).CheckPermission("u", "s", "p", "tok")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}

func TestCheckRole_5xxAndNetwork(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	c := NewClientWithHTTP(srv.URL, "app", srv.Client())
	if _, err := c.CheckRole("u", "s", "r", "tok"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("5xx: want ErrUnavailable, got %v", err)
	}
	srv.Close()
	if _, err := c.CheckRole("u", "s", "r", "tok"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("network: want ErrUnavailable, got %v", err)
	}
}

func TestCheckPermission_4xxStaysPlainError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"status":0,"error_msg":"nope"}`))
	}))
	defer srv.Close()

	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).CheckPermission("u", "s", "p", "tok")
	if err == nil || errors.Is(err, ErrUnavailable) {
		t.Fatalf("want plain error, got %v", err)
	}
}

func TestCheckPermission_Granted(t *testing.T) {
	var body CheckPermissionRequest
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"status":1,"data":{"has_permission":true}}`))
	}))
	defer srv.Close()

	ok, err := NewClientWithHTTP(srv.URL, "app-x", srv.Client()).CheckPermission("u", "s", "p", "tok")
	if err != nil || !ok {
		t.Fatalf("want true/nil, got %v/%v", ok, err)
	}
	if body.AppID != "app-x" || body.UserID != "u" || body.Permission != "p" || gotPath != "/permission/check-permission" {
		t.Fatalf("bad request: %+v %s", body, gotPath)
	}
}

func TestCheckRole_Granted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":1,"data":{"has_role":true}}`))
	}))
	defer srv.Close()

	ok, err := NewClient(srv.URL, "app", time.Second).CheckRole("u", "s", "r", "tok")
	if err != nil || !ok {
		t.Fatalf("want true/nil, got %v/%v", ok, err)
	}
}

func TestContextCancelIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).ValidateToken(ctx, "tok")
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("want ErrUnavailable wrapping Canceled, got %v", err)
	}
}

func TestValidateToken_Other4xxRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"status":0,"error_msg":"bad"}`))
	}))
	defer srv.Close()

	_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).ValidateToken(context.Background(), "tok")
	if !errors.Is(err, ErrRejected) || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("want ErrRejected only, got %v", err)
	}
}

func TestValidateToken_RouteAndThrottleStatusesAreUnavailable(t *testing.T) {
	for _, code := range []int{404, 405, 408, 429} {
		code := code
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"status":0,"error_msg":"x"}`))
		}))
		_, err := NewClientWithHTTP(srv.URL, "app", srv.Client()).ValidateToken(context.Background(), "tok")
		srv.Close()
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrRejected) || errors.Is(err, ErrTokenRevoked) {
			t.Fatalf("status %d: want ErrUnavailable only, got %v", code, err)
		}
	}
}

func TestCheck_401IsTokenRevoked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"status":0,"error_msg":"token revoked"}`))
	}))
	defer srv.Close()
	c := NewClientWithHTTP(srv.URL, "app", srv.Client())
	if _, err := c.CheckPermission("u", "s", "p", "tok"); !errors.Is(err, ErrTokenRevoked) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("permission: want ErrTokenRevoked, got %v", err)
	}
	if _, err := c.CheckRole("u", "s", "r", "tok"); !errors.Is(err, ErrTokenRevoked) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("role: want ErrTokenRevoked, got %v", err)
	}
}
