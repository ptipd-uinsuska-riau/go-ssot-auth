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

	fetchMu   sync.Mutex // serializes network fetches (single-flight)
	mu        sync.Mutex // guards the fields below; never held during HTTP
	keys      map[string]ed25519.PublicKey
	fetchedAt time.Time // last successful fetch
	missAt    time.Time // last unknown-kid refetch attempt
	failAt    time.Time // last failed fetch
	lastErr   error     // last fetch error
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
// Failed fetches are retried at most once per minRefetch. When no keys are cached and the
// fetch fails, the error wraps ErrKeySourceUnavailable.
func (j *JWKS) Ed25519Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := j.now()

	j.mu.Lock()
	k, ok := j.keys[kid]
	fresh := j.keys != nil && now.Sub(j.fetchedAt) <= j.refresh
	j.mu.Unlock()
	if ok && fresh {
		return k, nil
	}

	j.fetchMu.Lock()
	defer j.fetchMu.Unlock()

	j.mu.Lock()
	stale := j.keys == nil || now.Sub(j.fetchedAt) > j.refresh
	backoff := !j.failAt.IsZero() && now.Sub(j.failAt) < j.minRefetch
	j.mu.Unlock()
	if stale && !backoff {
		j.fetch(ctx, now)
	}

	j.mu.Lock()
	k, ok = j.keys[kid]
	hasKeys := j.keys != nil
	lastErr := j.lastErr
	j.mu.Unlock()
	if ok {
		return k, nil
	}
	if !hasKeys {
		if lastErr == nil {
			lastErr = ErrKeySourceUnavailable
		}
		return nil, lastErr
	}

	// Unknown kid: refetch, rate limited.
	j.mu.Lock()
	allowed := (j.missAt.IsZero() || now.Sub(j.missAt) >= j.minRefetch) &&
		(j.failAt.IsZero() || now.Sub(j.failAt) >= j.minRefetch)
	if allowed {
		j.missAt = now
	}
	j.mu.Unlock()
	if allowed {
		j.fetch(ctx, now)
		j.mu.Lock()
		k, ok = j.keys[kid]
		j.mu.Unlock()
		if ok {
			return k, nil
		}
	}
	return nil, ErrUnknownKey
}

// fetch performs the HTTP request without holding mu, then records the outcome.
// Must be called with fetchMu held.
func (j *JWKS) fetch(ctx context.Context, now time.Time) {
	keys, err := j.doFetch(ctx)
	j.mu.Lock()
	defer j.mu.Unlock()
	if err != nil {
		j.failAt = now
		j.lastErr = fmt.Errorf("%w: %v", ErrKeySourceUnavailable, err)
		return
	}
	j.keys, j.fetchedAt, j.failAt, j.lastErr = keys, now, time.Time{}, nil
}

func (j *JWKS) doFetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch: status %d", resp.StatusCode)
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
		return nil, fmt.Errorf("jwks decode: %w", err)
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
	return keys, nil
}
