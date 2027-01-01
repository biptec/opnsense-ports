package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeebo/xxh3"
)

const (
	haMasterConfigPath = "/conf/config.xml"
	haMasterQueuePath  = "/var/db/hasync_deferred.json"
	haMasterReadyPath  = "/var/run/hasync_writer_ready.json"
	haMasterEpochPath  = "/var/run/hasync_writer_epoch"
	haMasterPHPPath    = "/usr/local/www/ha_master.php"
	haMasterPHPBinary  = "/usr/local/bin/php"
)

type haMasterCache struct {
	Fingerprint string `json:"fingerprint"`
	Ready       bool   `json:"ready"`
	Epoch       string `json:"epoch"`
}

var (
	haInstancePattern    = regexp.MustCompile(`^vlan[0-9]{1,4}-([1-9][0-9]{0,2})$`)
	haMaintenancePattern = regexp.MustCompile(`<virtualip_carp_maintenancemode(?:\s|/|>)`)
	haEpochPattern       = regexp.MustCompile(`^[a-zA-Z0-9]{1,128}$`)
)

type haMasterHandler struct {
	platform Platform
	ctx      context.Context
	config   string
	queue    string
	ready    string
	epoch    string
	probe    func(context.Context, string) error

	mu        sync.Mutex
	attempted map[string]string
	inFlight  map[string]*haColdCall
}

func haMasterSocketPath(statusSocket string) string {
	return strings.TrimSuffix(statusSocket, ".sock") + "-http.sock"
}

func newHAMasterHandler(ctx context.Context, platform Platform, config, queue, ready, epoch string, probe func(context.Context, string) error) *haMasterHandler {
	return &haMasterHandler{
		platform:  platform,
		ctx:       ctx,
		config:    config,
		queue:     queue,
		ready:     ready,
		epoch:     epoch,
		probe:     probe,
		attempted: make(map[string]string),
		inFlight:  make(map[string]*haColdCall),
	}
}

func parseHAInstance(instance string) (string, int, error) {
	match := haInstancePattern.FindStringSubmatch(instance)
	if len(match) != 2 {
		return "", 0, errors.New("invalid CARP listener")
	}
	vhid, err := strconv.Atoi(match[1])
	if err != nil || vhid > 255 {
		return "", 0, errors.New("invalid CARP VHID")
	}
	return instance[:strings.LastIndexByte(instance, '-')], vhid, nil
}

func (h *haMasterHandler) fingerprint(instance string) (string, error) {
	xml, err := os.ReadFile(h.config)
	if err != nil || len(xml) == 0 || haMaintenancePattern.Match(xml) {
		return "", errors.New("cannot authorize writer in unknown or maintenance state")
	}
	queueBit := 0
	if _, err := os.Stat(h.queue); err == nil {
		queueBit = 1
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	digest := xxh3.Hash128(xml)
	return fmt.Sprintf("%016x%016x:%s:%d", digest.Hi, digest.Lo, instance, queueBit), nil
}

func (h *haMasterHandler) cachedReady(fingerprint, epoch string) bool {
	f, err := os.Open(h.ready)
	if err != nil {
		return false
	}
	defer f.Close()
	var record haMasterCache
	if err := json.NewDecoder(io.LimitReader(f, 512)).Decode(&record); err != nil {
		return false
	}
	return record.Ready && record.Fingerprint == fingerprint && record.Epoch == epoch
}

func (h *haMasterHandler) epochValue(instance string) (string, error) {
	var epochs [2]string
	for i, path := range []string{h.epoch, h.epoch + "." + instance} {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			epochs[i] = "initial"
			continue
		}
		raw := string(data)
		normalized := strings.TrimSuffix(raw, "\n")
		if err != nil || !haEpochPattern.MatchString(normalized) || len(data) > 129 {
			return "", fmt.Errorf("invalid writer epoch at %s", path)
		}
		epochs[i] = normalized
	}
	return strings.Join(epochs[:], ":"), nil
}

type haColdCall struct {
	key  string
	done chan struct{}
}

// A single cold validation may be needed on an ownership/config epoch change.
// Healthy peers normally finish inside the HAProxy check budget; a slow peer
// fails closed while the validation continues outside the request deadline.
func (h *haMasterHandler) validateOnce(ctx context.Context, instance, fingerprint string) {
	if h.probe == nil {
		return
	}
	epoch, err := h.epochValue(instance)
	if err != nil {
		return
	}
	key := fingerprint + "|" + epoch
	h.mu.Lock()
	if h.attempted[instance] == key {
		call := h.inFlight[instance]
		h.mu.Unlock()
		if call != nil && call.key == key {
			select {
			case <-call.done:
			case <-ctx.Done():
			case <-time.After(1500 * time.Millisecond):
			}
		}
		return
	}
	// Never spawn parallel PHP probes for different CARP instances. The
	// public health path is not a way to flood the native XML-RPC control plane.
	if len(h.inFlight) != 0 {
		h.mu.Unlock()
		return
	}
	if len(h.attempted) >= 128 {
		if _, existing := h.attempted[instance]; !existing {
			h.mu.Unlock()
			return
		}
	}
	h.attempted[instance] = key
	call := &haColdCall{key: key, done: make(chan struct{})}
	h.inFlight[instance] = call
	h.mu.Unlock()

	go func() {
		probeCtx, cancel := context.WithTimeout(h.ctx, 90*time.Second)
		defer cancel()
		if err := h.probe(probeCtx, instance); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("HA MASTER cold validation for %s failed: %v", instance, err)
		}
		h.mu.Lock()
		if h.inFlight[instance] == call {
			delete(h.inFlight, instance)
		}
		close(call.done)
		h.mu.Unlock()
	}()

	select {
	case <-call.done:
	case <-ctx.Done():
	case <-time.After(1500 * time.Millisecond):
	}
}

func (h *haMasterHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.Method != http.MethodGet || r.URL.Path != "/ha-master" {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	instances := r.URL.Query()["carp"]
	if len(instances) != 1 {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	instance := instances[0]
	iface, vhid, err := parseHAInstance(instance)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	state, err := h.platform.GetCARP(iface, vhid)
	if err != nil || state.State != "MASTER" {
		h.mu.Lock()
		delete(h.attempted, instance)
		h.mu.Unlock()
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	fingerprint, err := h.fingerprint(instance)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	epoch, err := h.epochValue(instance)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if !h.cachedReady(fingerprint, epoch) {
		h.validateOnce(r.Context(), instance, fingerprint)
		epoch, err = h.epochValue(instance)
		if err != nil || !h.cachedReady(fingerprint, epoch) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	// A role or config change during the read must fail closed.
	state, err = h.platform.GetCARP(iface, vhid)
	if err != nil || state.State != "MASTER" {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	second, err := h.fingerprint(instance)
	if err != nil || second != fingerprint {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	secondEpoch, err := h.epochValue(instance)
	if err != nil || secondEpoch != epoch || !h.cachedReady(fingerprint, epoch) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "master\n")
}

func phpHAMasterColdProbe(ctx context.Context, instance string) error {
	const script = `$_SERVER["REQUEST_METHOD"]="GET"; $_GET["carp"]=$argv[1]; require "` + haMasterPHPPath + `";`
	cmd := exec.CommandContext(ctx, haMasterPHPBinary, "-r", script, "--", instance)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run()
}

func serveHAMasterHTTP(ctx context.Context, socket string, handler http.Handler) error {
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket %s", socket)
		}
		if old, dialErr := net.DialTimeout("unix", socket, 150*time.Millisecond); dialErr == nil {
			_ = old.Close()
			return fmt.Errorf("refusing to replace active socket %s", socket)
		} else if !errors.Is(dialErr, os.ErrPermission) && !strings.Contains(dialErr.Error(), "connection refused") {
			return fmt.Errorf("cannot verify stale socket %s: %w", socket, dialErr)
		}
		if err := os.Remove(socket); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close(); _ = os.Remove(socket) }()
	group, err := user.LookupGroup("www")
	if err != nil {
		return fmt.Errorf("cannot find web UI group: %w", err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	if err := os.Chown(socket, os.Geteuid(), gid); err != nil {
		return err
	}
	if err := os.Chmod(socket, 0660); err != nil {
		return err
	}

	srv := &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
	}
	stopShutdown := make(chan struct{})
	defer close(stopShutdown)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdown)
		case <-stopShutdown:
		}
	}()
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
