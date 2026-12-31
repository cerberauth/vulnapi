package scan

import (
	"crypto/sha256"
	"sync"

	"github.com/cerberauth/harnessx"
)

// CrackCache keeps the outcome of cracking the secret of each token of a scan,
// so that operations sharing a token run the dictionary once.
type CrackCache struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*crackEntry
}

type crackEntry struct {
	mu     sync.Mutex
	done   bool
	result harnessx.Result
	secret string
}

// NewCrackCache returns an empty cache.
func NewCrackCache() *CrackCache {
	return &CrackCache{entries: map[[sha256.Size]byte]*crackEntry{}}
}

func (c *CrackCache) entry(token string) *crackEntry {
	key := sha256.Sum256([]byte(token))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[key] == nil {
		c.entries[key] = &crackEntry{}
	}
	return c.entries[key]
}

// Crack returns the result and secret crack found for token, running it only
// the first time it succeeds for that token. Calls for the same token wait for
// each other. A nil cache always runs crack.
func (c *CrackCache) Crack(token string, crack func() (harnessx.Result, string, error)) (harnessx.Result, string, error) {
	if c == nil {
		return crack()
	}

	entry := c.entry(token)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.done {
		return entry.result, entry.secret, nil
	}

	result, secret, err := crack()
	if err != nil || result.Err != nil {
		return result, secret, err
	}
	entry.done, entry.result, entry.secret = true, result, secret
	return result, secret, nil
}
