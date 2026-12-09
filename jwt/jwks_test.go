package jwt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func jwksBody(kid string, pub ed25519.PublicKey) string {
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "RSA", "kid": "rsa-1", "n": "AQAB", "e": "AQAB"},
		{"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "use": "sig",
			"x": base64.RawURLEncoding.EncodeToString(pub)},
	}})
	return string(b)
}

func TestJWKS_FetchesAndCaches(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Write([]byte(jwksBody("ed-1", pub)))
	}))
	defer srv.Close()
	j := NewJWKS(srv.URL, srv.Client(), 0)
	for i := 0; i < 2; i++ {
		k, err := j.Ed25519Key(context.Background(), "ed-1")
		if err != nil || !k.Equal(pub) {
			t.Fatalf("err=%v", err)
		}
	}
	if n != 1 {
		t.Fatalf("permintaan=%d", n)
	}
	if _, err := j.Ed25519Key(context.Background(), "rsa-1"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("kunci non-Ed25519 harus diabaikan: %v", err)
	}
}

func TestJWKS_UnknownKidRefetchRateLimited(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Write([]byte(jwksBody("ed-1", pub)))
	}))
	defer srv.Close()
	j := NewJWKS(srv.URL, srv.Client(), time.Hour)
	for i := 0; i < 3; i++ {
		if _, err := j.Ed25519Key(context.Background(), "nope"); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("err=%v", err)
		}
	}
	if n != 2 {
		t.Fatalf("permintaan=%d, ingin 2", n)
	}
}

func TestJWKS_KeepsOldKeysOnFetchError(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) > 1 {
			http.Error(w, "boom", 500)
			return
		}
		w.Write([]byte(jwksBody("ed-1", pub)))
	}))
	defer srv.Close()
	j := NewJWKS(srv.URL, srv.Client(), time.Minute)
	now := time.Now()
	j.now = func() time.Time { return now }
	if _, err := j.Ed25519Key(context.Background(), "ed-1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	k, err := j.Ed25519Key(context.Background(), "ed-1")
	if err != nil || !k.Equal(pub) {
		t.Fatalf("err=%v", err)
	}
	if n != 2 {
		t.Fatalf("permintaan=%d", n)
	}
}

func TestJWKS_FailedRefreshBacksOff(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) > 1 {
			http.Error(w, "boom", 500)
			return
		}
		w.Write([]byte(jwksBody("ed-1", pub)))
	}))
	defer srv.Close()
	j := NewJWKS(srv.URL, srv.Client(), time.Minute)
	now := time.Now()
	j.now = func() time.Time { return now }
	if _, err := j.Ed25519Key(context.Background(), "ed-1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	for i := 0; i < 3; i++ {
		if _, err := j.Ed25519Key(context.Background(), "ed-1"); err != nil {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Fatalf("permintaan=%d, ingin 2", n)
	}
}

func TestJWKS_FetchErrorWithoutCacheIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", 500)
	}))
	defer srv.Close()
	j := NewJWKS(srv.URL, srv.Client(), time.Minute)
	for i := 0; i < 2; i++ {
		if _, err := j.Ed25519Key(context.Background(), "ed-1"); !errors.Is(err, ErrKeySourceUnavailable) {
			t.Fatalf("err=%v", err)
		}
	}
}
