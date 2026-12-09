package ttlcache

import (
	"sync"
	"testing"
	"time"
)

func TestCache_SetGetExpire(t *testing.T) {
	c := New[string, int](10)
	base := time.Unix(1000, 0)
	c.now = func() time.Time { return base }
	c.Set("a", 1, time.Minute)
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("got %v %v", v, ok)
	}
	c.now = func() time.Time { return base.Add(61 * time.Second) }
	if _, ok := c.Get("a"); ok {
		t.Fatal("harus kedaluwarsa")
	}
}

func TestCache_ZeroTTLNotStored(t *testing.T) {
	c := New[string, int](10)
	c.Set("a", 1, 0)
	if _, ok := c.Get("a"); ok {
		t.Fatal("ttl 0 tidak boleh disimpan")
	}
}

func TestCache_EvictsWhenFull(t *testing.T) {
	c := New[int, int](2)
	c.Set(1, 1, time.Minute)
	c.Set(2, 2, 2*time.Minute)
	c.Set(3, 3, 3*time.Minute)
	if _, ok := c.Get(1); ok {
		t.Fatal("entri tercepat kedaluwarsa harus terbuang")
	}
	if _, ok := c.Get(3); !ok {
		t.Fatal("entri baru harus ada")
	}
}

func TestCache_EvictsExpiredFirst(t *testing.T) {
	c := New[int, int](2)
	base := time.Unix(1000, 0)
	c.now = func() time.Time { return base }
	c.Set(1, 1, 10*time.Minute)
	c.Set(2, 2, time.Second)
	c.now = func() time.Time { return base.Add(time.Minute) }
	c.Set(3, 3, time.Minute)
	if _, ok := c.Get(1); !ok {
		t.Fatal("entri belum kedaluwarsa tidak boleh terbuang")
	}
	if _, ok := c.Get(2); ok {
		t.Fatal("entri kedaluwarsa harus terbuang")
	}
}

func TestCache_OverwriteWhenFullKeepsOthers(t *testing.T) {
	c := New[int, int](2)
	c.Set(1, 1, time.Minute)
	c.Set(2, 2, time.Minute)
	c.Set(1, 10, time.Minute)
	if v, ok := c.Get(2); !ok || v != 2 {
		t.Fatal("menimpa kunci yang ada tidak boleh membuang entri lain")
	}
	if v, _ := c.Get(1); v != 10 {
		t.Fatal("nilai harus tertimpa")
	}
}

func TestCache_Delete(t *testing.T) {
	c := New[string, int](10)
	c.Set("a", 1, time.Minute)
	c.Delete("a")
	if _, ok := c.Get("a"); ok {
		t.Fatal("harus terhapus")
	}
}

func TestCache_Concurrent(t *testing.T) {
	c := New[int, int](50)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				c.Set(i%100, i, time.Minute)
				c.Get(i % 100)
				c.Delete((i + g) % 100)
			}
		}(g)
	}
	wg.Wait()
}
