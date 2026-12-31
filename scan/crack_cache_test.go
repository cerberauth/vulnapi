package scan_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
)

func TestCrackCacheRunsOncePerToken(t *testing.T) {
	cache := scan.NewCrackCache()
	var runs atomic.Int32
	crack := func() (harnessx.Result, string, error) {
		runs.Add(1)
		return harnessx.Result{Skipped: true}, "secret", nil
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, secret, err := cache.Crack("token", crack)
			assert.NoError(t, err)
			assert.True(t, result.Skipped)
			assert.Equal(t, "secret", secret)
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), runs.Load())

	_, _, err := cache.Crack("other token", crack)
	assert.NoError(t, err)
	assert.Equal(t, int32(2), runs.Load())
}

func TestCrackCacheDoesNotKeepFailures(t *testing.T) {
	cache := scan.NewCrackCache()
	runs := 0
	crack := func() (harnessx.Result, string, error) {
		runs++
		return harnessx.Result{}, "", errors.New("boom")
	}

	for range 2 {
		_, _, err := cache.Crack("token", crack)
		assert.Error(t, err)
	}
	assert.Equal(t, 2, runs)
}
