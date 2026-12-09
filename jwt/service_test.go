package jwt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

const testSecret = "rahasia-uji"

type fakeKeySource struct {
	kid string
	pub ed25519.PublicKey
}

func (f fakeKeySource) Ed25519Key(_ context.Context, kid string) (ed25519.PublicKey, error) {
	if kid != f.kid {
		return nil, ErrUnknownKey
	}
	return f.pub, nil
}

func baseClaims(mod func(*SSOTClaims)) *SSOTClaims {
	c := &SSOTClaims{
		IDSDM:     "uuid-1",
		TokenType: "access",
		RegisteredClaims: gojwt.RegisteredClaims{
			ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	if mod != nil {
		mod(c)
	}
	return c
}

func signHS(t *testing.T, secret string, claims *SSOTClaims) string {
	t.Helper()
	s, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signEd(t *testing.T, priv ed25519.PrivateKey, kid string, claims *SSOTClaims) string {
	t.Helper()
	tok := gojwt.NewWithClaims(gojwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValidate_HS256Accepted(t *testing.T) {
	c, err := NewService(testSecret).ValidateToken(signHS(t, testSecret, baseClaims(nil)))
	if err != nil || c.IDSDM != "uuid-1" {
		t.Fatalf("err=%v claims=%+v", err, c)
	}
}

func TestValidate_RefreshRejected(t *testing.T) {
	tok := signHS(t, testSecret, baseClaims(func(c *SSOTClaims) { c.TokenType = "refresh" }))
	if _, err := NewService(testSecret).ValidateToken(tok); !errors.Is(err, ErrWrongTokenType) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidate_NoTokenTypeAccepted(t *testing.T) {
	tok := signHS(t, testSecret, baseClaims(func(c *SSOTClaims) { c.TokenType = "" }))
	if _, err := NewService(testSecret).ValidateToken(tok); err != nil {
		t.Fatal(err)
	}
}

func TestValidate_AudienceChecked(t *testing.T) {
	svc := NewService(testSecret, WithAllowedAudiences("SITASI-APP"))
	bad := signHS(t, testSecret, baseClaims(func(c *SSOTClaims) { c.Audience = gojwt.ClaimStrings{"IRAISE"} }))
	if _, err := svc.ValidateToken(bad); !errors.Is(err, ErrAudienceNotAllowed) {
		t.Fatalf("err=%v", err)
	}
	none := signHS(t, testSecret, baseClaims(nil))
	if _, err := svc.ValidateToken(none); !errors.Is(err, ErrAudienceNotAllowed) {
		t.Fatalf("tanpa aud harus ditolak, err=%v", err)
	}
	ok := signHS(t, testSecret, baseClaims(func(c *SSOTClaims) { c.Audience = gojwt.ClaimStrings{"X", "SITASI-APP"} }))
	if _, err := svc.ValidateToken(ok); err != nil {
		t.Fatal(err)
	}
}

func TestValidate_AudienceIgnoredWhenUnset(t *testing.T) {
	tok := signHS(t, testSecret, baseClaims(func(c *SSOTClaims) { c.Audience = gojwt.ClaimStrings{"APA-SAJA"} }))
	if _, err := NewService(testSecret).ValidateToken(tok); err != nil {
		t.Fatal(err)
	}
}

func TestValidate_EdDSAWithKeySource(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := NewService("", WithKeySource(fakeKeySource{kid: "ed-1", pub: pub}))
	if _, err := svc.ValidateToken(signEd(t, priv, "ed-1", baseClaims(nil))); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateToken(signEd(t, priv, "ed-2", baseClaims(nil))); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidate_EdDSAWithoutKeySourceRejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewService(testSecret).ValidateToken(signEd(t, priv, "ed-1", baseClaims(nil))); err == nil {
		t.Fatal("harus ditolak")
	}
}

func TestValidate_AlgNoneRejected(t *testing.T) {
	tok, err := gojwt.NewWithClaims(gojwt.SigningMethodNone, baseClaims(nil)).SignedString(gojwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(testSecret).ValidateToken(tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidate_HS256SignedWithPublicKeyRejected(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	tok := signHS(t, string(pub), baseClaims(nil))
	svc := NewService(testSecret, WithKeySource(fakeKeySource{kid: "ed-1", pub: pub}))
	if _, err := svc.ValidateToken(tok); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidate_EmptySecretRejectsHS256(t *testing.T) {
	if _, err := NewService("").ValidateToken(signHS(t, "", baseClaims(nil))); err == nil {
		t.Fatal("secret kosong harus ditolak")
	}
}

func TestValidate_DelegationClaimsParsed(t *testing.T) {
	tok := signHS(t, testSecret, baseClaims(func(c *SSOTClaims) {
		c.IsDelegated, c.DelegatedBy, c.UnitTurunan = true, "x", []string{"u1"}
	}))
	c, err := NewService(testSecret).ValidateToken(tok)
	if err != nil || !c.IsDelegated || c.DelegatedBy != "x" || len(c.UnitTurunan) != 1 {
		t.Fatalf("err=%v c=%+v", err, c)
	}
}

type downKeySource struct{}

func (downKeySource) Ed25519Key(context.Context, string) (ed25519.PublicKey, error) {
	return nil, fmt.Errorf("%w: down", ErrKeySourceUnavailable)
}

func TestValidate_KeySourceUnavailablePreserved(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := NewService("", WithKeySource(downKeySource{}))
	if _, err := svc.ValidateToken(signEd(t, priv, "ed-1", baseClaims(nil))); !errors.Is(err, ErrKeySourceUnavailable) {
		t.Fatalf("err=%v", err)
	}
}
