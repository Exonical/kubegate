package decision

import (
	"sync"
	"time"

	"github.com/Exonical/kubegate/internal/metrics"
)

// cacheEntry holds a cached authorization decision with expiry.
type cacheEntry struct {
	allowed   bool
	expiresAt time.Time
}

// DecisionCache is a bounded, TTL-based LRU cache for authorization decisions.
type DecisionCache struct {
	mu         sync.RWMutex
	entries    map[string]cacheEntry
	allowTTL   time.Duration
	denyTTL    time.Duration
	maxEntries int
}

// NewDecisionCache creates a new decision cache.
func NewDecisionCache(allowTTL, denyTTL time.Duration, maxEntries int) *DecisionCache {
	return &DecisionCache{
		entries:    make(map[string]cacheEntry, maxEntries),
		allowTTL:   allowTTL,
		denyTTL:    denyTTL,
		maxEntries: maxEntries,
	}
}

// Get retrieves a cached decision. Returns (allowed, found).
func (c *DecisionCache) Get(key string) (bool, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()

	if !ok {
		return false, false
	}

	if time.Now().After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, key)
		metrics.CacheSize.Set(float64(len(c.entries)))
		c.mu.Unlock()
		return false, false
	}

	return entry.allowed, true
}

// Set stores a decision in the cache.
func (c *DecisionCache) Set(key string, allowed bool) {
	ttl := c.denyTTL
	if allowed {
		ttl = c.allowTTL
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Evict expired entries if at capacity
	if len(c.entries) >= c.maxEntries {
		c.evictExpired()
	}

	// If still at capacity after eviction, drop oldest entries
	if len(c.entries) >= c.maxEntries {
		count := 0
		for k := range c.entries {
			delete(c.entries, k)
			count++
			if count >= c.maxEntries/10 {
				break
			}
		}
	}

	c.entries[key] = cacheEntry{
		allowed:   allowed,
		expiresAt: time.Now().Add(ttl),
	}
	metrics.CacheSize.Set(float64(len(c.entries)))
}

// evictExpired removes all expired entries. Caller must hold the write lock.
func (c *DecisionCache) evictExpired() {
	now := time.Now()
	for k, v := range c.entries {
		if now.After(v.expiresAt) {
			delete(c.entries, k)
		}
	}
}

// Size returns the current number of entries.
func (c *DecisionCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Clear removes all entries from the cache.
func (c *DecisionCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]cacheEntry, c.maxEntries)
	metrics.CacheSize.Set(0)
}
