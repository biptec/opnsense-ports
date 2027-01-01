package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type haTestPlatform struct {
	Platform
	mu      sync.Mutex
	states  []string
	current string
	err     error
}

func (p *haTestPlatform) GetCARP(iface string, vhid int) (CarpRuntime, error) {
	if iface != "vlan2821" || vhid != 104 {
		return CarpRuntime{}, errors.New("unknown CARP")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return CarpRuntime{}, p.err
	}
	state := p.current
	if len(p.states) != 0 {
		state = p.states[0]
		p.states = p.states[1:]
	}
	return CarpRuntime{State: state}, nil
}

func haFixture(t *testing.T, probe func(context.Context, string) error) (*haMasterHandler, *haTestPlatform) {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(config, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	platform := &haTestPlatform{current: "MASTER"}
	return newHAMasterHandler(context.Background(), platform, config,
		filepath.Join(dir, "queue.json"), filepath.Join(dir, "ready.json"), filepath.Join(dir, "epoch"), probe), platform
}

func haReady(t *testing.T, h *haMasterHandler, instance string) {
	t.Helper()
	fingerprint, err := h.fingerprint(instance)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := h.epochValue(instance)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(haMasterCache{Fingerprint: fingerprint, Ready: true, Epoch: epoch})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.ready+"."+instance, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func haRequest(h *haMasterHandler, url string) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
	return rec.Code
}

func TestHAWriterFingerprintCompatibleWithPHP(t *testing.T) {
	h, _ := haFixture(t, nil)
	got, err := h.fingerprint("vlan2821-104")
	if err != nil {
		t.Fatal(err)
	}
	if want := "b5e9c1ad071b3e7fc779cfaa5e523818:vlan2821-104:0"; got != want {
		t.Fatalf("Go XXH3 fingerprint %s, expected PHP xxh128 %s", got, want)
	}
	if err := os.WriteFile(h.queue, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	got, _ = h.fingerprint("vlan2821-104")
	if !strings.HasSuffix(got, ":1") {
		t.Fatalf("pending queue absent from fingerprint: %s", got)
	}
}

func TestHAMasterHealthFailClosed(t *testing.T) {
	h, p := haFixture(t, nil)
	url := "/ha-master?carp=vlan2821-104"
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("missing lease returned %d", got)
	}
	haReady(t, h, "vlan2821-104")
	if got := haRequest(h, url); got != http.StatusOK {
		t.Fatalf("valid master lease returned %d", got)
	}
	// Same listener and config, but a new CARP epoch cannot trust the old lease.
	if err := os.WriteFile(h.epoch+".vlan2821-104", []byte("event001\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("stale lease after CARP event returned %d", got)
	}
	haReady(t, h, "vlan2821-104")
	if got := haRequest(h, url); got != http.StatusOK {
		t.Fatalf("refreshed lease returned %d", got)
	}
	// Same-second, same-length config edits still invalidate the PHP-compatible
	// XXH3 fingerprint; a timestamp/length-only cache would be unsafe here.
	if err := os.WriteFile(h.config, []byte("world"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("same-length config edit returned %d", got)
	}
	if err := os.WriteFile(h.config, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	haReady(t, h, "vlan2821-104")
	p.current = "BACKUP"
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("BACKUP returned %d", got)
	}
	p.current = "MASTER"
	for _, invalid := range []string{
		"/ha-master", "/ha-master?carp=vlan2821-104&carp=vlan2821-104",
		"/ha-master?carp=../../etc/passwd-104", "/ha-master?carp=vlan2821-0",
		"/ha-master?carp=vlan2821-256", "/ha_master.php?carp=vlan2821-104",
	} {
		if got := haRequest(h, invalid); got != http.StatusServiceUnavailable {
			t.Fatalf("invalid %s returned %d", invalid, got)
		}
	}
	if err := os.WriteFile(h.queue, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("pending queue with stale lease returned %d", got)
	}
	haReady(t, h, "vlan2821-104")
	if got := haRequest(h, url); got != http.StatusOK {
		t.Fatalf("matching pending queue fingerprint returned %d", got)
	}
	if err := os.WriteFile(h.ready+".vlan2821-104", []byte(`{"ready":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("missing fingerprint returned %d", got)
	}
	if err := os.WriteFile(h.config, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := haRequest(h, url); got != http.StatusServiceUnavailable {
		t.Fatalf("changed config returned %d", got)
	}
}

func TestHAMasterRejectsRoleTransitionDuringRead(t *testing.T) {
	h, p := haFixture(t, nil)
	haReady(t, h, "vlan2821-104")
	p.states = []string{"MASTER", "BACKUP"}
	if got := haRequest(h, "/ha-master?carp=vlan2821-104"); got != http.StatusServiceUnavailable {
		t.Fatalf("role changed during check, returned %d", got)
	}
}

func TestHAMasterColdProbeOncePerEpoch(t *testing.T) {
	called := make(chan string, 8)
	h, _ := haFixture(t, func(_ context.Context, instance string) error {
		called <- instance
		return nil
	})
	url := "/ha-master?carp=vlan2821-104"
	for range 7 {
		if got := haRequest(h, url); got != http.StatusServiceUnavailable {
			t.Fatalf("uncached returned %d", got)
		}
	}
	select {
	case instance := <-called:
		if instance != "vlan2821-104" {
			t.Fatalf("wrong instance %s", instance)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cold validation was not triggered")
	}
	for range 7 {
		haRequest(h, url)
	}
	select {
	case <-called:
		t.Fatal("cold validation repeated without an event")
	default:
	}
	if err := os.WriteFile(h.epoch, []byte("newcarpmasterepoch"), 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		haRequest(h, url)
		select {
		case <-called:
			return
		default:
			time.Sleep(time.Millisecond)
		}
	}
	t.Fatal("new CARP epoch did not trigger a new one-shot validation")
}

func TestHAMasterSocketPath(t *testing.T) {
	if got := haMasterSocketPath(defaultSocketPath); got != "/var/run/api_extensions_carp_health-http.sock" {
		t.Fatal(got)
	}
}

func TestHAMasterFastColdValidationDoesNotReturnFalseDown(t *testing.T) {
	var handler *haMasterHandler
	var calls int
	handler, _ = haFixture(t, func(_ context.Context, instance string) error {
		calls++
		fingerprint, err := handler.fingerprint(instance)
		if err != nil {
			return err
		}
		epoch, err := handler.epochValue(instance)
		if err != nil {
			return err
		}
		data, err := json.Marshal(haMasterCache{Fingerprint: fingerprint, Ready: true, Epoch: epoch})
		if err != nil {
			return err
		}
		return os.WriteFile(handler.ready+"."+instance, data, 0600)
	})
	for range 3 {
		if got := haRequest(handler, "/ha-master?carp=vlan2821-104"); got != http.StatusOK {
			t.Fatalf("healthy peer cold path caused transient DOWN: %d", got)
		}
	}
	if calls != 1 {
		t.Fatalf("cold validation repeated: %d", calls)
	}
}

func BenchmarkHAMasterSteady2VCPU(b *testing.B) {
	dir := b.TempDir()
	config := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(config, []byte(strings.Repeat("x", 920_000)), 0600); err != nil {
		b.Fatal(err)
	}
	platform := &haTestPlatform{current: "MASTER"}
	h := newHAMasterHandler(context.Background(), platform, config,
		filepath.Join(dir, "queue"), filepath.Join(dir, "ready"), filepath.Join(dir, "epoch"), nil)
	fingerprint, err := h.fingerprint("vlan2821-104")
	if err != nil {
		b.Fatal(err)
	}
	epoch, err := h.epochValue("vlan2821-104")
	if err != nil {
		b.Fatal(err)
	}
	data, _ := json.Marshal(haMasterCache{Fingerprint: fingerprint, Ready: true, Epoch: epoch})
	if err := os.WriteFile(h.ready+".vlan2821-104", data, 0600); err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/ha-master?carp=vlan2821-104", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			b.Fatalf("steady master returned %d", recorder.Code)
		}
	}
}

// Verify the actual FreeBSD CARP ioctl and HTTP-over-Unix behavior without
// replacing the installed daemon, changing a live writer lease or switching
// HAProxy. A synthetic lease lives only inside t.TempDir().
func TestHAMasterLiveFreeBSD(t *testing.T) {
	if runtime.GOOS != "freebsd" || os.Getenv("HA_MASTER_LIVE_TEST") != "1" {
		t.Skip("requires an explicitly requested FreeBSD Sandbox integration run")
	}
	wantRole := os.Getenv("HA_MASTER_LIVE_EXPECT")
	if wantRole != "MASTER" && wantRole != "BACKUP" {
		t.Fatal("HA_MASTER_LIVE_EXPECT must be MASTER or BACKUP")
	}
	platform, err := newNativePlatform()
	if err != nil {
		t.Fatal(err)
	}
	defer platform.Close()
	device, vhid, err := parseHAInstance("vlan2821-104")
	if err != nil {
		t.Fatal(err)
	}
	actual, err := platform.GetCARP(device, vhid)
	if err != nil {
		t.Fatal(err)
	}
	if actual.State != wantRole {
		t.Fatalf("expected %s, native CARP state %s", wantRole, actual.State)
	}

	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := newHAMasterHandler(ctx, platform, haMasterConfigPath, haMasterQueuePath,
		filepath.Join(dir, "ready.json"), filepath.Join(dir, "epoch"), nil)
	fp, err := h.fingerprint("vlan2821-104")
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := h.epochValue("vlan2821-104")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(haMasterCache{Fingerprint: fp, Ready: true, Epoch: epoch})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.ready+".vlan2821-104", payload, 0600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "health.sock")
	errCh := make(chan error, 1)
	go func() { errCh <- serveHAMasterHTTP(ctx, sock, h) }()
	ready := false
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("Go HTTP Unix listener did not start")
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.DialTimeout("unix", sock, time.Second)
		},
	}}
	defer client.CloseIdleConnections()
	get := func() int {
		res, err := client.Get("http://unix/ha-master?carp=vlan2821-104")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	want := http.StatusServiceUnavailable
	if wantRole == "MASTER" {
		want = http.StatusOK
	}
	if status := get(); status != want {
		t.Fatalf("native CARP %s returned HTTP %d (want %d)", wantRole, status, want)
	}
	if err := os.Remove(h.ready + ".vlan2821-104"); err != nil {
		t.Fatal(err)
	}
	if status := get(); status != http.StatusServiceUnavailable {
		t.Fatalf("missing lease returned HTTP %d", status)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal(fmt.Errorf("HTTP Unix server did not stop"))
	}
}
