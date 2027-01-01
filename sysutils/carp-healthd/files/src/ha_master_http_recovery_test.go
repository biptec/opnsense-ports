package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const primaryHA = "vlan2821-104"
const checkHA = "/ha-master?carp=" + primaryHA

func saveDecision(h *haMasterHandler, s string, until int64) error {
	fp, err := h.fingerprint(s)
	if err != nil {
		return err
	}
	epoch, err := h.epochValue(s)
	if err != nil {
		return err
	}
	data, err := json.Marshal(haMasterCache{Fingerprint: fp, Epoch: epoch, Ready: true, Expires: until})
	if err != nil {
		return err
	}
	return os.WriteFile(h.ready+"."+s, data, 0600)
}
func TestHARecoversAfterTemporaryFailure(t *testing.T) {
	var h *haMasterHandler
	var calls atomic.Int32
	h, _ = haFixture(t, func(ctx context.Context, s string) error {
		switch calls.Add(1) {
		case 1:
			return context.DeadlineExceeded
		case 2:
			return nil // PHP exits successfully on 503 too
		}
		return saveDecision(h, s, 0)
	})
	now := time.Unix(1000, 0)
	h.now = func() time.Time { return now }
	for _, tc := range []struct {
		sec   int64
		want  int
		count int32
	}{
		{0, 503, 1}, {0, 503, 1}, {1, 503, 2}, {2, 503, 2}, {3, 200, 3}, {40, 200, 3},
	} {
		now = time.Unix(1000+tc.sec, 0)
		if got := haRequest(h, checkHA); got != tc.want || calls.Load() != tc.count {
			t.Fatalf("at %ds: HTTP %d calls %d", tc.sec, got, calls.Load())
		}
	}
}

func TestHAObservedFailbackCannotReuseDecision(t *testing.T) {
	for _, mid := range []bool{false, true} {
		var calls atomic.Int32
		h, p := haFixture(t, func(context.Context, string) error { calls.Add(1); return nil })
		haReady(t, h, primaryHA)
		if haRequest(h, checkHA) != 200 {
			t.Fatal("initial master unavailable")
		}
		if mid {
			p.states = []string{"MASTER", "BACKUP"}
		} else {
			p.current = "BACKUP"
		}
		if haRequest(h, checkHA) != 503 {
			t.Fatal("role loss not detected")
		}
		p.current = "MASTER"
		if haRequest(h, checkHA) != 503 || calls.Load() != 1 {
			t.Fatal("reused old authority before CARP hook")
		}
		haReady(t, h, primaryHA)
		if haRequest(h, checkHA) != 200 {
			t.Fatal("new approval not accepted")
		}
	}
}
func TestHARestartDoesNotAdoptOldDecision(t *testing.T) {
	h, _ := haFixture(t, nil)
	h.freshStart = true
	haReady(t, h, primaryHA)
	if haRequest(h, checkHA) != 503 {
		t.Fatal("inherited authority after restart")
	}
}

type multiHA struct{ Platform }

func (multiHA) GetCARP(string, int) (CarpRuntime, error) { return CarpRuntime{State: "MASTER"}, nil }
func TestHAIndependentListeners(t *testing.T) {
	var h *haMasterHandler
	var calls atomic.Int32
	h, _ = haFixture(t, func(_ context.Context, s string) error { calls.Add(1); return saveDecision(h, s, 0) })
	h.platform = multiHA{}
	for _, url := range []string{checkHA, "/ha-master?carp=vlan3804-101", checkHA} {
		if haRequest(h, url) != 200 {
			t.Fatal("listener displaced", url)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unnecessary validation")
	}
}
func TestHARejectsExpiredMalformedOrFenced(t *testing.T) {
	h, _ := haFixture(t, nil)
	now := time.Unix(2000, 0)
	h.now = func() time.Time { return now }
	if err := saveDecision(h, primaryHA, 2010); err != nil {
		t.Fatal(err)
	}
	if haRequest(h, checkHA) != 200 {
		t.Fatal("offline grace not active")
	}
	now = now.Add(10 * time.Second)
	if haRequest(h, checkHA) != 503 {
		t.Fatal("offline lease did not expire")
	}
	haReady(t, h, primaryHA)
	path := h.ready + "." + primaryHA
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range []string{"broken", "{} ", string(make([]byte, 600))} {
		if err := os.WriteFile(path, append(valid, tail...), 0600); err != nil {
			t.Fatal(err)
		}
		if haRequest(h, checkHA) != 503 {
			t.Fatal("accepted corrupt record")
		}
	}
	haReady(t, h, primaryHA)
	if err := os.WriteFile(h.pending, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if haRequest(h, checkHA) != 503 {
		t.Fatal("ignored pending peer fence")
	}
}
func TestHALegacyIsPerRequest(t *testing.T) {
	var calls atomic.Int32
	h, _ := haFixture(t, func(context.Context, string) error {
		if calls.Add(1) == 1 {
			return errLegacyCurrent
		}
		return nil
	})
	if haRequest(h, checkHA) != 200 || haRequest(h, checkHA) != 503 || calls.Load() != 2 {
		t.Fatal("invalid legacy reuse")
	}
}
func TestHAConcurrentChecksShareColdValidation(t *testing.T) {
	var h *haMasterHandler
	var calls atomic.Int32
	h, _ = haFixture(t, func(_ context.Context, s string) error {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return saveDecision(h, s, 0)
	})
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if got := haRequest(h, checkHA); got != 200 {
				t.Errorf("status=%d", got)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
}
func TestHADurableQueueNotificationRetry(t *testing.T) {
	h, _ := haFixture(t, nil)
	ticks := make(chan time.Time, 2)
	ticks <- time.Now()
	ticks <- time.Now()
	close(ticks)
	calls := 0
	retryPending(context.Background(), h.queue, ticks, func(context.Context) error {
		calls++
		return nil
	})
	if calls != 0 {
		t.Fatal("idle router contacted peer")
	}
	if err := os.WriteFile(h.queue, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	pending := make(chan time.Time, 4)
	for range 4 {
		pending <- time.Now()
	}
	close(pending)
	retryPending(context.Background(), h.queue, pending, func(context.Context) error {
		calls++
		if calls == 1 {
			return context.DeadlineExceeded
		}
		return os.Remove(h.queue)
	})
	if calls != 2 {
		t.Fatalf("lost event or repeated after drain: %d", calls)
	}
}

func TestHAHTTPFailureDoesNotCancelController(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	calls := 0
	superviseHAMaster(ctx, func() error {
		calls++
		if calls == 1 {
			return os.ErrPermission
		}
		cancel()
		return nil
	}, time.Millisecond)
	if calls != 2 || ctx.Err() != context.Canceled {
		t.Fatalf("calls=%d err=%v", calls, ctx.Err())
	}
}

func TestHADeploymentCanIdentifyRealProxyTarget(t *testing.T) {
	h, _ := haFixture(t, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ha-master", nil))
	if rec.Code != 503 || rec.Header().Get("X-CARP-Health") != "go-v2" {
		t.Fatal("missing proxy canary")
	}
}
