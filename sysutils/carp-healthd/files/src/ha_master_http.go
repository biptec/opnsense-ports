package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeebo/xxh3"
	"golang.org/x/sys/unix"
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
	Expires     int64  `json:"expires"`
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
	hostname func() (string, error)

	mu         sync.Mutex
	retry      map[string]haRetry
	observed   map[string]bool
	freshStart bool
	now        func() time.Time
	pending    string
	inFlight   map[string]*haColdCall
}

func haMasterSocketPath(statusSocket string) string {
	return strings.TrimSuffix(statusSocket, ".sock") + "-http.sock"
}

func newHAMasterHandler(ctx context.Context, platform Platform, config, queue, ready, epoch string, probe func(context.Context, string) error) *haMasterHandler {
	return &haMasterHandler{
		platform: platform,
		ctx:      ctx,
		config:   config,
		queue:    queue,
		ready:    ready,
		epoch:    epoch,
		probe:    probe,
		hostname: os.Hostname,
		retry:    make(map[string]haRetry), observed: make(map[string]bool), now: time.Now, pending: filepath.Join(filepath.Dir(queue), "hasync_peer_pending"),
		inFlight: make(map[string]*haColdCall),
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

func (h *haMasterHandler) cachedReady(instance, fingerprint, epoch string) bool {
	if _, err := os.Stat(h.pending); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	f, err := os.Open(h.ready + "." + instance)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || len(data) > 512 {
		return false
	}
	record := haMasterCache{Expires: -1}
	if json.Unmarshal(data, &record) != nil {
		return false
	}
	now := h.now().Unix()
	return record.Ready && record.Fingerprint == fingerprint && record.Epoch == epoch &&
		(record.Expires == 0 || (record.Expires > now && record.Expires <= now+10))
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

// The CARP script may be queued behind other hooks. Once we have seen
// BACKUP, never admit the old decision, even on a very fast failback.
// File revocation uses the same lock as the PHP publisher. Never wait here.
func (h *haMasterHandler) owns(instance, iface string, vhid int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	state, err := h.platform.GetCARP(iface, vhid)
	if err != nil || state.State != "MASTER" {
		delete(h.retry, instance)
		if _, seen := h.observed[instance]; seen {
			h.observed[instance] = false
		}
		return false
	}
	active, seen := h.observed[instance]
	if !seen && len(h.observed) >= 256 {
		return false
	}
	if !active && (seen || h.freshStart) {
		// A probe that started under the previous role must finish before
		// we can revoke its decision and start a fresh handshake.
		if h.inFlight[instance] != nil {
			return false
		}
		lock, err := os.OpenFile(h.ready+".lock", os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return false
		}
		defer lock.Close()
		if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			return false
		}
		if err := os.Remove(h.ready + "." + instance); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false
		}
		// Rotate the listener epoch too, so another request already in
		// flight cannot accept a result spanning two ownership periods.
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return false
		}
		path := h.epoch + "." + instance
		f, err := os.CreateTemp(filepath.Dir(path), ".ha-epoch-*")
		if err != nil {
			return false
		}
		defer os.Remove(f.Name())
		_, err = fmt.Fprintf(f, "%x", b)
		if f.Close() != nil || err != nil || os.Rename(f.Name(), path) != nil {
			return false
		}
	}
	h.observed[instance] = true
	return true
}

type haRetry struct {
	key   string
	after time.Time
	delay time.Duration
}

type haColdCall struct {
	key    string
	done   chan struct{}
	legacy bool
}

var errLegacyCurrent = errors.New("legacy peer confirmed this request only")

// The handler shares one probe between IPv4 and IPv6. Back off only when
// validation produced no usable record. Never suppress retries permanently.
func (h *haMasterHandler) validateOnce(ctx context.Context, instance, fingerprint, epoch string) bool {
	if h.probe == nil {
		return false
	}
	key := fingerprint + "|" + epoch
	h.mu.Lock()
	call := h.inFlight[instance]
	if call == nil {
		previous := h.retry[instance]
		if len(h.inFlight) != 0 || !h.observed[instance] ||
			(previous.key == key && h.now().Before(previous.after)) || h.cachedReady(instance, fingerprint, epoch) {
			h.mu.Unlock()
			return false
		}
		call = &haColdCall{key: key, done: make(chan struct{})}
		h.inFlight[instance] = call
		go func() {
			probeCtx, cancel := context.WithTimeout(h.ctx, 8*time.Second)
			defer cancel()
			err := h.probe(probeCtx, instance)
			call.legacy = errors.Is(err, errLegacyCurrent)
			if err != nil && !call.legacy && !errors.Is(err, context.Canceled) {
				log.Printf("HA MASTER cold validation for %s failed: %v", instance, err)
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if !call.legacy && h.observed[instance] && !h.cachedReady(instance, fingerprint, epoch) {
				delay := time.Second
				if previous.key == key {
					delay = min(2*previous.delay, 10*time.Second)
				}
				h.retry[instance] = haRetry{key: key, delay: delay, after: h.now().Add(delay)}
			} else {
				delete(h.retry, instance)
			}
			delete(h.inFlight, instance)
			close(call.done)
		}()
	}
	h.mu.Unlock()
	if call.key != key {
		return false
	}
	select {
	case <-call.done:
		return call.legacy
	case <-ctx.Done():
	case <-time.After(1500 * time.Millisecond):
	}
	return false
}

// A durable local queue is the outbox. If the first notification was lost
// during a partition, repeat it until replay clears the queue. Healthy
// routers perform only a local stat, no periodic peer requests.
func retryPending(ctx context.Context, queue string, ticks <-chan time.Time, notify func(context.Context) error) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-ticks:
			if !open {
				return
			}
			if info, err := os.Stat(queue); err != nil || !info.Mode().IsRegular() {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := notify(attempt)
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Printf("HA pending notification: %v", err)
			}
		}
	}
}

func watchPending(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	retryPending(ctx, haMasterQueuePath, ticker.C, func(c context.Context) error {
		return exec.CommandContext(c, "/usr/local/sbin/configctl", "system", "ha", "exec", "notify_pending", "", "").Run()
	})
}

func haNodeFQDN(host string) string {
	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return strings.ToLower(name)
}

func (h *haMasterHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-CARP-Health", "go-v2")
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

	if !h.owns(instance, iface, vhid) {
		w.Header().Set("X-Carp-Owner", "no")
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
	legacy := false
	if !h.cachedReady(instance, fingerprint, epoch) {
		legacy = h.validateOnce(r.Context(), instance, fingerprint, epoch)
		if !legacy && !h.cachedReady(instance, fingerprint, epoch) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if !h.owns(instance, iface, vhid) {
		w.Header().Set("X-Carp-Owner", "no")
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	second, err := h.fingerprint(instance)
	if err != nil || second != fingerprint {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	secondEpoch, err := h.epochValue(instance)
	if err != nil || secondEpoch != epoch || (!legacy && !h.cachedReady(instance, fingerprint, epoch)) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	// Only advertise an identity on the verified writer path. A missing
	// FQDN must not bring down existing browser and HAProxy health checks.
	if name, err := h.hostname(); err == nil {
		if node := haNodeFQDN(name); node != "" {
			w.Header().Set("X-Carp-Node", node)
			// Listener ownership rotates independently of ordinary config
			// writes. Never expose the local writer readiness token.
			_, term, _ := strings.Cut(epoch, ":")
			w.Header().Set("X-Carp-Term", fmt.Sprintf("%x", sha256.Sum256([]byte(term))))
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "master\n")
}

func phpHAMasterColdProbe(ctx context.Context, instance string) error {
	return runHAProbe(ctx, haMasterPHPBinary, haMasterPHPPath, "", instance)
}

func runHAProbe(ctx context.Context, binary, endpoint, dir, instance string) error {
	const script = `$_SERVER["REQUEST_METHOD"]="GET"; $_GET["carp"]=$argv[1]; require $argv[2];
 if (http_response_code() === 200 && !empty($GLOBALS['ha_legacy_confirmed'])) {echo "legacy-current";}`
	cmd := exec.CommandContext(ctx, binary, "-r", script, "--", instance, endpoint)
	cmd.Dir = dir
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if err == nil && string(out) == "legacy-current" {
		return errLegacyCurrent
	}
	return err
}

// HTTP availability must not control the kernel CARP routing loop.
// A missing listener fails closed at the proxy while we retry locally.
func superviseHAMaster(ctx context.Context, serve func() error, delay time.Duration) {
	for ctx.Err() == nil {
		if err := serve(); err != nil && ctx.Err() == nil {
			log.Printf("HA MASTER socket unavailable: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func serveHAMasterHTTP(ctx context.Context, socket string, handler http.Handler) error {
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket %s", socket)
		}
		if old, dialErr := net.DialTimeout("unix", socket, 150*time.Millisecond); dialErr == nil {
			_ = old.Close()
			return fmt.Errorf("refusing to replace active socket %s", socket)
		} else if !errors.Is(dialErr, unix.ECONNREFUSED) {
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
	defer listener.Close()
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
