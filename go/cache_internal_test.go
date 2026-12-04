package entitlements

// White-box tests for the parse/intern cache bounds. The cache is keyed by
// caller-supplied strings, so it must be bounded by entry count AND key
// length, and a full cache must not take the write lock on a miss.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func cacheLen(ec *EntitlementsChecker) int {
	ec.mu.RLock()
	defer ec.mu.RUnlock()
	return len(ec.cache)
}

func cacheHas(ec *EntitlementsChecker, s string) bool {
	ec.mu.RLock()
	defer ec.mu.RUnlock()
	_, ok := ec.cache[s]
	return ok
}

// overLengthPattern returns a pattern whose length exceeds maxInternKeyLen.
func overLengthPattern() string {
	return "pages:" + strings.Repeat("a", maxInternKeyLen) + ":read"
}

func TestParsePatternOverLengthIsNotInterned(t *testing.T) {
	ec := NewEntitlementsChecker(nil, "bearer", false)
	long := overLengthPattern()
	if len(long) <= maxInternKeyLen {
		t.Fatalf("test pattern is %d bytes, want > %d", len(long), maxInternKeyLen)
	}

	held := Entitlements{"bearer": {long}}
	if !ec.VerifyEntitlements(held, Requirements{{"bearer": {long}}}) {
		t.Fatal("over-length pattern must still verify against itself")
	}
	if ec.VerifyEntitlements(held, Requirements{{"bearer": {"pages:other:read"}}}) {
		t.Fatal("over-length pattern must not satisfy an unrelated requirement")
	}
	if !ec.VerifyEntitlements(Entitlements{"bearer": {"pages::read"}}, Requirements{{"bearer": {long}}}) {
		t.Fatal("wildcard must satisfy an over-length requirement")
	}
	if cacheHas(ec, long) {
		t.Fatal("over-length pattern must not be interned")
	}
	if got, want := ec.parsePattern(long), parse(long); !patternsEqual(got, want) {
		t.Fatalf("uncached parse differs: got %+v want %+v", got, want)
	}
}

func TestParsePatternAtLimitIsInterned(t *testing.T) {
	ec := NewEntitlementsChecker(nil, "bearer", false)
	s := "pages:" + strings.Repeat("a", maxInternKeyLen-len("pages::read")) + ":read"
	if len(s) != maxInternKeyLen {
		t.Fatalf("test pattern is %d bytes, want %d", len(s), maxInternKeyLen)
	}
	ec.parsePattern(s)
	if !cacheHas(ec, s) {
		t.Fatal("a pattern of exactly maxInternKeyLen bytes must be interned")
	}
}

func TestParsePatternFullCacheStaysAtCapacity(t *testing.T) {
	ec := NewEntitlementsChecker(nil, "bearer", false)
	ec.cacheCap = 8
	for i := range ec.cacheCap {
		ec.parsePattern(fmt.Sprintf("pages:p%d:read", i))
	}
	if got := cacheLen(ec); got != ec.cacheCap {
		t.Fatalf("cache len = %d, want %d", got, ec.cacheCap)
	}

	fresh := "pages:fresh:write"
	held := Entitlements{"bearer": {fresh}}
	if !ec.VerifyEntitlements(held, Requirements{{"bearer": {fresh}}}) {
		t.Fatal("a miss on a full cache must still verify")
	}
	if ec.VerifyEntitlements(held, Requirements{{"bearer": {"pages:fresh:read"}}}) {
		t.Fatal("a miss on a full cache must not widen matching")
	}
	if got := cacheLen(ec); got != ec.cacheCap {
		t.Fatalf("cache len = %d after misses, want %d", got, ec.cacheCap)
	}
	if cacheHas(ec, fresh) {
		t.Fatal("a full cache must not admit new keys")
	}
}

// A miss on a full cache, or an over-length key, must not take the write lock.
// Holding a read lock here would make any Lock() call block forever.
func TestParsePatternNoWriteLockWhenFullOrOverLength(t *testing.T) {
	ec := NewEntitlementsChecker(nil, "bearer", false)
	ec.cacheCap = 2
	ec.parsePattern("a:b:c")
	ec.parsePattern("d:e:f")

	for _, s := range []string{"pages:miss:read", overLengthPattern()} {
		ec.mu.RLock()
		done := make(chan struct{})
		go func() {
			ec.parsePattern(s)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			ec.mu.RUnlock()
			<-done
			t.Fatalf("parsePattern(%.20q...) took the write lock", s)
		}
		ec.mu.RUnlock()
	}
}

func TestParsePatternFullCacheConcurrentMisses(t *testing.T) {
	ec := NewEntitlementsChecker(nil, "bearer", false)
	ec.cacheCap = 16

	const workers = 16
	const perWorker = 500
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range perWorker {
				s := fmt.Sprintf("pages:w%d-%d:read", w, i)
				if i%7 == 0 {
					s = overLengthPattern() + fmt.Sprint(w)
				}
				held := Entitlements{"bearer": {s}}
				if !ec.VerifyEntitlements(held, Requirements{{"bearer": {s}}}) {
					t.Errorf("pattern %.30q failed to verify", s)
					return
				}
			}
		})
	}
	wg.Wait()

	if got := cacheLen(ec); got != ec.cacheCap {
		t.Fatalf("cache len = %d, want %d", got, ec.cacheCap)
	}
}

func patternsEqual(a, b entitlementPattern) bool {
	return reflect.DeepEqual(a, b)
}
