package ssot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client handles HTTP communication with SSOT
type Client struct {
	baseURL    string
	httpClient *http.Client
	appID      string
}

// NewClient creates a new SSOT client
func NewClient(baseURL string, appID string, timeout time.Duration) *Client {
	return &Client{
		baseURL: baseURL,
		appID:   appID,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// CheckPermission checks if a user has a specific permission
func (c *Client) CheckPermission(userID, sessionID, permission, token string) (bool, error) {
	reqBody := CheckPermissionRequest{
		UserID:     userID,
		SessionID:  sessionID,
		AppID:      c.appID,
		Permission: permission,
	}

	jsonData, err := json.Marshal(reqBody)
	if err != nil {
		return false, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", c.baseURL+"/permission/check-permission", bytes.NewBuffer(jsonData))
	if err != nil {
		return false, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("failed to read response: %w", err)
	}

	// Check for error response
	if resp.StatusCode != http.StatusOK {
		var errResp ErrorResponse
		if err := json.Unmarshal(body, &errResp); err == nil {
			return false, fmt.Errorf("SSOT error: %s", errResp.ErrorMsg)
		}
		return false, fmt.Errorf("SSOT returned status %d", resp.StatusCode)
	}

	var response CheckPermissionResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return response.Data.HasPermission, nil
}

// CheckRole checks if a user has a specific role
func (c *Client) CheckRole(userID, sessionID, role, token string) (bool, error) {
	reqBody := CheckRoleRequest{
		UserID:    userID,
		SessionID: sessionID,
		AppID:     c.appID,
		Role:      role,
	}

	jsonData, err := json.Marshal(reqBody)
	if err != nil {
		return false, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", c.baseURL+"/permission/check-role", bytes.NewBuffer(jsonData))
	if err != nil {
		return false, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("failed to read response: %w", err)
	}

	// Check for error response
	if resp.StatusCode != http.StatusOK {
		var errResp ErrorResponse
		if err := json.Unmarshal(body, &errResp); err == nil {
			return false, fmt.Errorf("SSOT error: %s", errResp.ErrorMsg)
		}
		return false, fmt.Errorf("SSOT returned status %d", resp.StatusCode)
	}

	var response CheckRoleResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return response.Data.HasRole, nil
}

