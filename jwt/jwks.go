package jwt

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// KeySource resolves Ed25519 public keys by key ID.
type KeySource interface {
	Ed25519Key(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// JWKS fetches and caches an Ed25519 JSON Web Key Set.
type JWKS struct {
	url     string
	client  *http.Client
	refresh time.Duration

	now        func() time.Time
	minRefetch time.Duration

	mu        sync.Mutex
	keys      map[string]ed25519.PublicKey
	fetchedAt time.Time // last successful fetch
	missAt    time.Time // last unknown-kid refetch attempt
}

// NewJWKS creates a JWKS key source. refresh <= 0 defaults to 5 minutes.
func NewJWKS(url string, client *http.Client, refresh time.Duration) *JWKS {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if refresh <= 0 {
		refresh = 5 * time.Minute
	}
	return &JWKS{url: url, client: client, refresh: refresh, now: time.Now, minRefetch: time.Minute}
}

// Ed25519Key returns the key for kid, refetching when the cache is stale or the kid is unknown.
func (j *JWKS) Ed25519Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()

	if j.keys == nil || now.Sub(j.fetchedAt) > j.refresh {
		// Stale or empty: fetch; on error keep old keys if any.
		if err := j.fetch(ctx, now); err != nil && j.keys == nil {
			return nil, err
		}
	}
	if k, ok := j.keys[kid]; ok {
		return k, nil
	}
	// Unknown kid: refetch, rate limited.
	if j.missAt.IsZero() || now.Sub(j.missAt) >= j.minRefetch {
		j.missAt = now
		if err := j.fetch(ctx, now); err != nil && j.keys == nil {
			return nil, err
		}
		if k, ok := j.keys[kid]; ok {
			return k, nil
		}
	}
	return nil, ErrUnknownKey
}

// fetch must be called with j.mu held.
func (j *JWKS) fetch(ctx context.Context, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch: status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return fmt.Errorf("jwks decode: %w", err)
	}
	keys := make(map[string]ed25519.PublicKey)
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(raw)
	}
	j.keys = keys
	j.fetchedAt = now
	return nil
}
