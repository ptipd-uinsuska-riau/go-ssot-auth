// Package ttlcache menyediakan cache TTL generik yang aman dipakai konkuren,
// dengan batas jumlah entri.
package ttlcache

import (
	"sync"
	"time"
)

type entry[V any] struct {
	v   V
	exp time.Time
}

// Cache adalah cache key-value dengan masa berlaku per entri.
type Cache[K comparable, V any] struct {
	mu         sync.Mutex
	items      map[K]entry[V]
	maxEntries int
	now        func() time.Time
}

// New membuat cache dengan batas maxEntries (minimal 1).
func New[K comparable, V any](maxEntries int) *Cache[K, V] {
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &Cache[K, V]{
		items:      make(map[K]entry[V]),
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

// Get mengembalikan nilai bila ada dan belum kedaluwarsa.
func (c *Cache[K, V]) Get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[k]
	if !ok {
		var zero V
		return zero, false
	}
	if !c.now().Before(e.exp) {
		delete(c.items, k)
		var zero V
		return zero, false
	}
	return e.v, true
}

// Set menyimpan nilai selama ttl. ttl <= 0 berarti tidak disimpan (entri lama
// dengan kunci sama dibuang agar tidak menyajikan nilai usang).
// Bila penuh: buang satu entri kedaluwarsa, jika tidak ada buang entri yang
// paling cepat kedaluwarsa.
func (c *Cache[K, V]) Set(k K, v V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ttl <= 0 {
		delete(c.items, k)
		return
	}
	now := c.now()
	if _, exists := c.items[k]; !exists && len(c.items) >= c.maxEntries {
		c.evict(now)
	}
	c.items[k] = entry[V]{v: v, exp: now.Add(ttl)}
}

// Delete menghapus entri.
func (c *Cache[K, V]) Delete(k K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, k)
}

// evict membuang satu entri; pemanggil memegang mutex.
func (c *Cache[K, V]) evict(now time.Time) {
	var (
		victim  K
		found   bool
		soonest time.Time
	)
	for k, e := range c.items {
		if !now.Before(e.exp) {
			delete(c.items, k)
			return
		}
		if !found || e.exp.Before(soonest) {
			victim, soonest, found = k, e.exp, true
		}
	}
	if found {
		delete(c.items, victim)
	}
}
