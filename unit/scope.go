package unit

import (
	"context"
	"slices"
	"strconv"
	"strings"
)

// Scope is the set of units whose data a user may touch. The zero value allows nothing.
type Scope struct {
	// All lifts the restriction entirely.
	All bool
	// UnitIDs are canonical unit IDs (see CanonicalID).
	UnitIDs []string
}

// Empty reports whether the scope allows no unit at all.
func (s Scope) Empty() bool { return !s.All && len(s.UnitIDs) == 0 }

// Allows reports whether data owned by unitID is within the scope.
func (s Scope) Allows(unitID string) bool {
	if s.All {
		return true
	}
	id := CanonicalID(unitID)
	return id != "" && slices.Contains(s.UnitIDs, id)
}

type scopeKey struct{}

// ContextWithScope stores a scope, so code that only sees a context.Context (repositories,
// background jobs) can read it.
func ContextWithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}

// ScopeFromContext returns the stored scope. When none was stored, ok is false and the returned
// scope allows nothing, so forgetting the middleware hides data instead of exposing it.
func ScopeFromContext(ctx context.Context) (s Scope, ok bool) {
	s, ok = ctx.Value(scopeKey{}).(Scope)
	return s, ok
}

// CanonicalID trims a unit ID and normalises numeric IDs ("06" becomes "6"), the form used by
// Hierarchy and Scope.
func CanonicalID(id string) string {
	id = strings.TrimSpace(id)
	if n, err := strconv.Atoi(id); err == nil {
		return strconv.Itoa(n)
	}
	return id
}
