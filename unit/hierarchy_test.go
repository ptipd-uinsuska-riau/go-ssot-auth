package unit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const tree = `{"status":1,"data":[
 {"id":1,"nama":"U","parent_id":null,"unit_type":"universitas","status":"active"},
 {"id":10,"nama":"F","parent_id":1,"unit_type":"fakultas","status":"active"},
 {"id":12,"nama":"P2","parent_id":10,"unit_type":"prodi"},
 {"id":11,"nama":"P1","parent_id":10,"unit_type":"prodi","status":"active"},
 {"id":13,"nama":"P3","parent_id":10,"unit_type":"prodi","status":"inactive"},
 {"id":30,"parent_id":31},{"id":31,"parent_id":30},{"id":40,"parent_id":0}]}`

type stub struct {
	*httptest.Server
	calls atomic.Int32
	body  atomic.Value
}

func newStub(t *testing.T) *stub {
	s := &stub{}
	s.body.Store(tree)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		if r.URL.Path != "/v1/public/units" || r.URL.Query().Get("all") != "true" {
			t.Errorf("unexpected request %s", r.URL)
		}
		_, _ = w.Write([]byte(s.body.Load().(string)))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestHierarchy_Tree(t *testing.T) {
	s := newStub(t)
	h := New(s.URL+"/", Options{})
	ctx := context.Background()
	for _, k := range []struct {
		name string
		f    func(context.Context, []string) ([]string, error)
		in   []string
		want []string
	}{
		{"ancestors", h.ExpandAncestors, []string{"11", "12"}, []string{"11", "12", "10", "1"}},
		{"descendants", h.ExpandDescendants, []string{" 010"}, []string{"10", "12", "11", "13"}},
		{"cycle up", h.ExpandAncestors, []string{"30"}, []string{"30", "31"}},
		{"cycle down", h.ExpandDescendants, []string{"30"}, []string{"30", "31"}},
		{"unknown", h.ExpandDescendants, []string{"999"}, []string{"999"}},
		{"zero is not a root", h.ExpandDescendants, []string{"0"}, []string{"0"}},
		{"blank", h.ExpandDescendants, []string{" "}, nil},
	} {
		got, err := k.f(ctx, k.in)
		if err != nil || !reflect.DeepEqual(got, k.want) {
			t.Errorf("%s: %v %v, want %v", k.name, got, err, k.want)
		}
	}
	prodi, err := h.ByType(ctx, TypeProdi)
	if err != nil || len(prodi) != 2 || prodi[0].ID != 11 || prodi[1].ID != 12 {
		t.Errorf("ByType: %+v %v", prodi, err)
	}
	if u, ok, err := h.ByID(ctx, "10"); !ok || err != nil || u.Nama != "F" {
		t.Errorf("ByID: %+v %v %v", u, ok, err)
	}
	if n := s.calls.Load(); n != 1 {
		t.Errorf("calls=%d, want 1", n)
	}
}

func TestHierarchy_KeepsSnapshotWhenRefreshFails(t *testing.T) {
	s := newStub(t)
	h := New(s.URL, Options{TTL: time.Hour})
	now := time.Now()
	h.now = func() time.Time { return now }
	ctx := context.Background()
	if _, err := h.Ancestors(ctx, "11"); err != nil {
		t.Fatal(err)
	}
	// SDM reports internal errors as HTTP 200 with status 0.
	s.body.Store(`{"status":0,"rc":500,"error_msg":"x"}`)
	now = now.Add(time.Hour)
	for range 3 {
		if got, err := h.Ancestors(ctx, "11"); err != nil || len(got) != 3 {
			t.Fatal(got, err)
		}
	}
	if n := s.calls.Load(); n != 2 {
		t.Fatalf("calls=%d, want 2 (one pause after the failure)", n)
	}
	s.body.Store(`{"status":1,"data":[{"id":11}]}`)
	h.Invalidate()
	if got, _ := h.Ancestors(ctx, "11"); len(got) != 1 {
		t.Fatalf("not refreshed: %v", got)
	}
}

func TestHierarchy_UnavailableWithoutSnapshot(t *testing.T) {
	s := newStub(t)
	s.body.Store(`{"status":1,"data":[]}`)
	h := New(s.URL, Options{})
	now := time.Now()
	h.now = func() time.Time { return now }
	ctx := context.Background()
	for range 2 {
		if got, err := h.ExpandDescendants(ctx, []string{"10"}); !errors.Is(err, ErrUnavailable) || got != nil {
			t.Fatal(got, err)
		}
	}
	if n := s.calls.Load(); n != 1 {
		t.Fatalf("calls=%d, want 1", n)
	}
	s.body.Store(tree)
	now = now.Add(emptyRetry)
	if _, err := h.Ancestors(ctx, "10"); err != nil {
		t.Fatal(err)
	}
}

// A caller that goes away must not poison the shared snapshot.
func TestHierarchy_CancelledCaller(t *testing.T) {
	h := New(newStub(t).URL, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Ancestors(ctx, "10"); err != nil {
		t.Fatal(err)
	}
}

// While one caller refreshes against a hanging SSOT, the others keep using the old snapshot.
func TestHierarchy_ServesOldSnapshotDuringRefresh(t *testing.T) {
	release, started := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 2 {
			close(started)
			<-release
		}
		_, _ = w.Write([]byte(tree))
	}))
	defer srv.Close()
	h := New(srv.URL, Options{})
	ctx := context.Background()
	if _, err := h.Ancestors(ctx, "11"); err != nil {
		t.Fatal(err)
	}
	h.Invalidate()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = h.Ancestors(ctx, "11")
	}()
	<-started
	got := make(chan int, 1)
	go func() {
		a, _ := h.Ancestors(ctx, "11")
		got <- len(a)
	}()
	select {
	case n := <-got:
		if n != 3 {
			t.Errorf("chain length %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Error("blocked by the running refresh")
	}
	close(release)
	<-done
}

func TestHierarchy_ConcurrentFirstUse(t *testing.T) {
	s := newStub(t)
	h := New(s.URL, Options{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := h.ExpandDescendants(context.Background(), []string{"10"}); err != nil || len(got) != 4 {
				t.Error(got, err)
			}
		}()
	}
	wg.Wait()
	if n := s.calls.Load(); n != 1 {
		t.Fatalf("calls=%d, want 1", n)
	}
}
