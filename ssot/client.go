package ssot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

var (
	// ErrTokenRevoked: SSOT menjawab 401 pada validate-token / check-permission / check-role (token kedaluwarsa/dicabut).
	ErrTokenRevoked = errors.New("ssot: token revoked or expired")
	// ErrEnvelope: SSOT menjawab HTTP 200 tetapi amplop berstatus != 1.
	ErrEnvelope = errors.New("ssot: response envelope status is not 1")
	// ErrEnvelopeUnauthorized: ErrEnvelope yang amplopnya membawa rc 401, yaitu penolakan token
	// di dalam HTTP 200. Selalu disertai ErrEnvelope.
	ErrEnvelopeUnauthorized = errors.New("ssot: response envelope rc is 401")
	// ErrUnavailable: galat jaringan, timeout, HTTP 5xx, atau 404/405/408/429 pada validate-token.
	ErrUnavailable = errors.New("ssot: service unavailable")
	// ErrRejected: SSOT menjawab 4xx selain 401/404/405/408/429 pada validate-token (token/permintaan ditolak).
	ErrRejected = errors.New("ssot: token rejected")
)

// Client handles HTTP communication with SSOT
type Client struct {
	baseURL    string
	httpClient *http.Client
	appID      string
}

// NewClient creates a new SSOT client
func NewClient(baseURL string, appID string, timeout time.Duration) *Client {
	return NewClientWithHTTP(baseURL, appID, &http.Client{Timeout: timeout})
}

// NewClientWithHTTP creates a client using the supplied http.Client.
func NewClientWithHTTP(baseURL, appID string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{baseURL: baseURL, appID: appID, httpClient: hc}
}

// do sends the request and returns status code and body. Transport errors and
// 5xx become ErrUnavailable. The token is never included in returned errors.
func (c *Client) do(ctx context.Context, method, path string, payload any, token string) (int, []byte, error) {
	var rd io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to create request: %w", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: failed to send request: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: failed to read response: %w", ErrUnavailable, err)
	}
	if resp.StatusCode >= 500 {
		return resp.StatusCode, body, fmt.Errorf("%w: SSOT returned status %d", ErrUnavailable, resp.StatusCode)
	}
	return resp.StatusCode, body, nil
}

// nonOKError builds the error for a non-200, non-5xx response.
func nonOKError(code int, body []byte) error {
	var errResp ErrorResponse
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.ErrorMsg != "" {
		return fmt.Errorf("SSOT error: %s", errResp.ErrorMsg)
	}
	return fmt.Errorf("SSOT returned status %d", code)
}

// envelopeError builds the error for an HTTP 200 whose envelope status is not 1.
func envelopeError(rc int) error {
	if rc == http.StatusUnauthorized {
		return fmt.Errorf("%w: %w", ErrEnvelope, ErrEnvelopeUnauthorized)
	}
	return ErrEnvelope
}

// ValidateToken validates a token against SSOT (GET /v1/auth/validate-token).
func (c *Client) ValidateToken(ctx context.Context, token string) (*ValidateTokenResult, error) {
	code, body, err := c.do(ctx, http.MethodGet, "/v1/auth/validate-token", nil, token)
	if err != nil {
		return nil, err
	}
	if code == http.StatusUnauthorized {
		return nil, ErrTokenRevoked
	}
	switch code {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestTimeout, http.StatusTooManyRequests:
		// endpoint hilang / salah rute / throttling: masalah layanan, bukan token ditolak
		return nil, fmt.Errorf("%w: SSOT returned status %d", ErrUnavailable, code)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("%w: %w", ErrRejected, nonOKError(code, body))
	}
	var res ValidateTokenResult
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if res.Status != 1 {
		return nil, envelopeError(res.RC)
	}
	return &res, nil
}

// CheckPermission checks if a user has a specific permission
func (c *Client) CheckPermission(userID, sessionID, permission, token string) (bool, error) {
	return c.CheckPermissionContext(context.Background(), userID, sessionID, permission, token)
}

// CheckPermissionContext is CheckPermission with a caller-supplied context.
func (c *Client) CheckPermissionContext(ctx context.Context, userID, sessionID, permission, token string) (bool, error) {
	code, body, err := c.do(ctx, http.MethodPost, "/permission/check-permission", CheckPermissionRequest{
		UserID:     userID,
		SessionID:  sessionID,
		AppID:      c.appID,
		Permission: permission,
	}, token)
	if err != nil {
		return false, err
	}
	if code == http.StatusUnauthorized {
		return false, fmt.Errorf("%w: check-permission", ErrTokenRevoked)
	}
	if code != http.StatusOK {
		return false, nonOKError(code, body)
	}
	var response CheckPermissionResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if response.Status != 1 {
		return false, ErrEnvelope
	}
	return response.Data.HasPermission, nil
}

// CheckRole checks if a user has a specific role
func (c *Client) CheckRole(userID, sessionID, role, token string) (bool, error) {
	return c.CheckRoleContext(context.Background(), userID, sessionID, role, token)
}

// CheckRoleContext is CheckRole with a caller-supplied context.
func (c *Client) CheckRoleContext(ctx context.Context, userID, sessionID, role, token string) (bool, error) {
	code, body, err := c.do(ctx, http.MethodPost, "/permission/check-role", CheckRoleRequest{
		UserID:    userID,
		SessionID: sessionID,
		AppID:     c.appID,
		Role:      role,
	}, token)
	if err != nil {
		return false, err
	}
	if code == http.StatusUnauthorized {
		return false, fmt.Errorf("%w: check-role", ErrTokenRevoked)
	}
	if code != http.StatusOK {
		return false, nonOKError(code, body)
	}
	var response CheckRoleResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if response.Status != 1 {
		return false, ErrEnvelope
	}
	return response.Data.HasRole, nil
}
