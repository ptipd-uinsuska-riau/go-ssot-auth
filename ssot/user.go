package ssot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// UserProfile is the caller's own profile (GET /permission/user/profile). SSOT access tokens do
// not carry the NIP; this is where it comes from.
type UserProfile struct {
	UserID        string `json:"user_id"`
	IDSDM         string `json:"id_sdm"`
	Email         string `json:"email"`
	Nama          string `json:"nama"`
	NIP           string `json:"nip"`
	NIDN          string `json:"nidn"`
	StatusAktif   string `json:"status_aktif"`
	StatusPegawai string `json:"status_pegawai"`
	JenisSDM      string `json:"jenis_sdm"`
	UnitID        string `json:"unit_id"`
	UnitName      string `json:"unit_name"`
	UnitCode      string `json:"unit_code"`
	GelarDepan    string `json:"gelar_depan"`
	GelarBelakang string `json:"gelar_belakang"`
}

// GetUserRoles returns the caller's role names (GET /permission/check-role-v2). SSOT only lists
// roles that hold at least one permission of this client's application, so a role shared across
// applications can appear and a role without permissions here does not. Prefer permission checks
// for authorization.
func (c *Client) GetUserRoles(ctx context.Context, token string) ([]string, error) {
	var data struct {
		Roles []string `json:"roles"`
	}
	path := "/permission/check-role-v2?app_id=" + url.QueryEscape(c.appID)
	if err := c.getData(ctx, path, token, &data); err != nil {
		return nil, err
	}
	return data.Roles, nil
}

// GetUserProfile returns the profile of the token's owner. For an account without staff data SDM
// answers with an invalid HTTP status (50), which cannot be told apart from an outage: the error is
// ErrUnavailable, so do not retry it endlessly.
func (c *Client) GetUserProfile(ctx context.Context, token string) (*UserProfile, error) {
	var p UserProfile
	if err := c.getData(ctx, "/permission/user/profile", token, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// getData performs a GET and decodes the "data" member of a successful envelope into out.
func (c *Client) getData(ctx context.Context, path, token string, out any) error {
	code, body, err := c.do(ctx, http.MethodGet, path, nil, token)
	if err != nil {
		return err
	}
	if code == http.StatusUnauthorized {
		return ErrTokenRevoked
	}
	if code != http.StatusOK {
		return nonOKError(code, body)
	}
	var env struct {
		Status int             `json:"status"`
		RC     int             `json:"rc"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if env.Status != 1 {
		return envelopeError(env.RC)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("failed to unmarshal response data: %w", err)
	}
	return nil
}
