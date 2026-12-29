// Package unit provides the SSOT organisation-unit tree and per-user unit scopes.
package unit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Common values of Unit.UnitType. SSOT has more and does not constrain the column, so never treat
// an unlisted value as impossible.
const (
	TypeFakultas = "fakultas"
	TypeProdi    = "prodi"
)

const statusInactive = "inactive"

const (
	defaultTTL   = 30 * time.Minute
	fetchTimeout = 10 * time.Second
	// retry pause after a failed fetch, with and without an older snapshot to serve
	staleRetry = time.Minute
	emptyRetry = 5 * time.Second
)

// ErrUnavailable: the unit list could not be loaded and no earlier snapshot exists.
var ErrUnavailable = errors.New("unit: hierarchy unavailable")

// Unit is one organisation unit as served by SSOT (GET /v1/public/units).
type Unit struct {
	ID       int    `json:"id"`
	Nama     string `json:"nama"`
	Kode     string `json:"kode"`
	ParentID *int   `json:"parent_id"`
	Level    int    `json:"level"`
	UnitType string `json:"unit_type"`
	Status   string `json:"status"`
}

// Active reports whether the unit is not deactivated. A missing status counts as active.
func (u Unit) Active() bool { return u.Status != statusInactive }

// Options configures a Hierarchy.
type Options struct {
	// TTL is how long a snapshot is used before it is refreshed. Default: 30 minutes.
	TTL time.Duration
	// HTTPClient performs the request. Default: http.Client; every fetch is capped at 10 seconds.
	HTTPClient *http.Client
}

// Hierarchy is a cached snapshot of the unit tree, safe for concurrent use. While a refresh runs, and
// when it fails, the previous snapshot stays in use; only a Hierarchy that never loaded returns ErrUnavailable.
//
// SSOT leaves deactivated units out of the list, so a chain ends below a deactivated parent.
type Hierarchy struct {
	url    string
	client *http.Client
	ttl    time.Duration
	now    func() time.Time

	fetchMu sync.Mutex // one fetch at a time; never held together with a slow mu section
	mu      sync.RWMutex
	snap    *snapshot
	nextTry time.Time // snapshot expiry, or end of the pause after a failure
	lastErr error
}

type snapshot struct {
	byID     map[string]Unit
	children map[string][]string
}

// New creates a Hierarchy for the SSOT at baseURL. Nothing is fetched until first use.
func New(baseURL string, opts Options) *Hierarchy {
	if opts.TTL <= 0 {
		opts.TTL = defaultTTL
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}
	return &Hierarchy{
		url:    strings.TrimRight(baseURL, "/") + "/v1/public/units?all=true",
		client: opts.HTTPClient,
		ttl:    opts.TTL,
		now:    time.Now,
	}
}

// Ancestors returns id followed by its parents up to the root. An unknown id yields just itself.
func (h *Hierarchy) Ancestors(ctx context.Context, id string) ([]string, error) {
	return h.ExpandAncestors(ctx, []string{id})
}

// ExpandAncestors returns the given units and all their ancestors, without duplicates. Use it when
// a rule attached to a parent (e.g. a faculty) also applies to users placed below it.
func (h *Hierarchy) ExpandAncestors(ctx context.Context, ids []string) ([]string, error) {
	return h.expand(ctx, ids, func(s *snapshot, id string) []string {
		if u, ok := s.byID[id]; ok && u.ParentID != nil && *u.ParentID > 0 {
			return []string{strconv.Itoa(*u.ParentID)}
		}
		return nil
	})
}

// ExpandDescendants returns the given units and everything below them, without duplicates. Use it
// when a user placed in a unit may see the data of its sub-units.
func (h *Hierarchy) ExpandDescendants(ctx context.Context, ids []string) ([]string, error) {
	return h.expand(ctx, ids, func(s *snapshot, id string) []string { return s.children[id] })
}

func (h *Hierarchy) expand(ctx context.Context, ids []string, next func(*snapshot, string) []string) ([]string, error) {
	s, err := h.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := make(map[string]bool) // also breaks cycles
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range ids {
		add(CanonicalID(id))
	}
	for i := 0; i < len(out); i++ {
		for _, id := range next(s, out[i]) {
			add(id)
		}
	}
	return out, nil
}

// ByID returns one unit; ok is false when SSOT does not list it.
func (h *Hierarchy) ByID(ctx context.Context, id string) (u Unit, ok bool, err error) {
	s, err := h.load(ctx)
	if err != nil {
		return Unit{}, false, err
	}
	u, ok = s.byID[CanonicalID(id)]
	return u, ok, nil
}

// ByType returns the active units of a type, ordered by ID. The match is exact.
func (h *Hierarchy) ByType(ctx context.Context, unitType string) ([]Unit, error) {
	s, err := h.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []Unit
	for _, u := range s.byID {
		if u.UnitType == unitType && u.Active() {
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b Unit) int { return a.ID - b.ID })
	return out, nil
}

// Invalidate makes the next call fetch a new snapshot. Concurrent callers may still get the old one
// until that fetch is done.
func (h *Hierarchy) Invalidate() {
	h.mu.Lock()
	h.nextTry = time.Time{}
	h.mu.Unlock()
}

// current returns the usable state, or done=false when a fetch is due.
func (h *Hierarchy) current() (s *snapshot, err error, done bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.now().Before(h.nextTry) {
		return nil, nil, false
	}
	if h.snap == nil {
		return nil, h.lastErr, true
	}
	return h.snap, nil, true
}

func (h *Hierarchy) load(ctx context.Context) (*snapshot, error) {
	if s, err, done := h.current(); done {
		return s, err
	}
	if !h.fetchMu.TryLock() {
		// Someone is already fetching: serve the old snapshot meanwhile, wait only if there is none.
		h.mu.RLock()
		old := h.snap
		h.mu.RUnlock()
		if old != nil {
			return old, nil
		}
		h.fetchMu.Lock()
	}
	defer h.fetchMu.Unlock()
	if s, err, done := h.current(); done {
		return s, err
	}

	// The result is shared, so one caller going away must not fail it for everyone.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	s, err := h.fetch(fctx)

	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		h.snap, h.lastErr, h.nextTry = s, nil, h.now().Add(h.ttl)
		return s, nil
	}
	h.lastErr = fmt.Errorf("%w: %v", ErrUnavailable, err)
	if h.snap != nil {
		h.nextTry = h.now().Add(min(staleRetry, h.ttl))
		return h.snap, nil
	}
	h.nextTry = h.now().Add(emptyRetry)
	return nil, h.lastErr
}

func (h *Hierarchy) fetch(ctx context.Context) (*snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SSOT returned status %d", resp.StatusCode)
	}
	var env struct {
		Status int    `json:"status"`
		Data   []Unit `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	// SSOT reports internal errors as HTTP 200 with status 0; never let that replace a good snapshot.
	if env.Status != 1 || len(env.Data) == 0 {
		return nil, fmt.Errorf("SSOT answered status %d with %d units", env.Status, len(env.Data))
	}

	s := &snapshot{byID: make(map[string]Unit, len(env.Data)), children: make(map[string][]string)}
	for _, u := range env.Data {
		id := strconv.Itoa(u.ID)
		s.byID[id] = u
		if u.ParentID != nil && *u.ParentID > 0 {
			p := strconv.Itoa(*u.ParentID)
			s.children[p] = append(s.children[p], id)
		}
	}
	return s, nil
}
