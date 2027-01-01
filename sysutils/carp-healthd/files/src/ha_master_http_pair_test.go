package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run with HA_CORE_SRC pointing at the matching OPNsense Core src directory
// in a disposable PHP CLI test environment. Keep real writer/queue decisions,
// hashing and file locks. Stub only kernel ownership and remote XML-RPC.
func TestHAWriterPair(t *testing.T) {
	src := os.Getenv("HA_CORE_SRC")
	if src == "" {
		t.Skip("requires Core sources and PHP CLI")
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal(err)
	}
	type node struct {
		dir string
		h   *haMasterHandler
		p   *haTestPlatform
		srv *httptest.Server
	}
	put := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	create := func() node {
		h, p := haFixture(t, nil)
		h.freshStart = true
		dir := filepath.Dir(h.config)
		const prelude = `<?php

class TestBackend {public function configdpRun(...$args){file_put_contents('wake','1');}}
class_alias(TestBackend::class, 'OPNsense\\Core\\Backend');
class SimpleXMLRPC_Client {
 public $mode;
 public function __construct(...$args){$this->mode=trim(file_get_contents('peer'));}
 public function setCredentials(...$args){}
 public function query($method,...$args){
  file_put_contents('calls', "1",FILE_APPEND);
  return in_array($this->mode,['current','pending'],true) ||
   ($this->mode==='legacy' && $method==='opnsense.hasync_pending');
 }
 public function methodNotFound(){return $this->mode==='legacy';}
 public function peerUnreachable(){return $this->mode==='offline';}
 public function getResponse(){
  if($this->mode==='legacy')return false;
  return ['version'=>1,'pending'=>$this->mode==='pending'];
 }
}
$config=['hasync'=>['pfsyncpeerip'=>'192.0.2.2','username'=>'test','password'=>'fixture']];
`
		put(dir+"/config.inc", prelude)
		put(dir+"/XMLRPC_Client.inc", "<?php")
		put(dir+"/ha_request.inc", strings.NewReplacer("/var/run/hasync_writer_ready.json", h.ready, "/var/run/hasync_writer_epoch", h.epoch, "/var/db/hasync_peer_pending", h.pending, "/var/db/hasync_deferred.json", h.queue, "/var/db/hasync_receiver_stage", dir+"/stage").Replace(read(src+"/etc/inc/ha_request.inc")))
		model := read(src + "/etc/inc/ha_master.inc")
		start := strings.Index(model, "function ha_listener_master(")
		end := strings.Index(model[start:], "\n}") + start + 2
		model = model[:start] + "function ha_listener_master(string $i): bool { return trim(file_get_contents('role'))==='MASTER'; }" + model[end:]
		put(dir+"/ha_master.inc", strings.ReplaceAll(model, "/conf/config.xml", h.config))
		endpoint := strings.ReplaceAll(read(src+"/www/ha_master.php"), "/usr/local/etc/inc/ha_master.inc", dir+"/ha_master.inc")
		put(dir+"/ha_master.php", endpoint)
		put(dir+"/peer", "current")
		put(dir+"/calls", "")
		h.probe = func(ctx context.Context, s string) error {
			return runHAProbe(ctx, php, dir+"/ha_master.php", dir, s)
		}
		srv := httptest.NewTLSServer(h)
		t.Cleanup(srv.Close)
		return node{dir, h, p, srv}
	}
	a, b := create(), create()
	role := func(n node, s string) { n.p.mu.Lock(); n.p.current = s; n.p.mu.Unlock(); put(n.dir+"/role", s) }
	check := func(n node, want int) {
		t.Helper()
		resp, err := n.srv.Client().Get(n.srv.URL + checkHA)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("status=%d want %d mode=%s", resp.StatusCode, want, read(n.dir+"/peer"))
		}
	}
	role(a, "MASTER")
	role(b, "BACKUP")
	for range 4 {
		check(a, 200)
		check(b, 503)
	}
	if read(a.dir+"/calls") != "1" || read(b.dir+"/calls") != "" {
		t.Fatal("stable polling")
	}
	role(a, "BACKUP")
	role(b, "MASTER")
	put(b.dir+"/peer", "slow")
	check(a, 503)
	check(b, 503)
	put(b.dir+"/peer", "current")
	time.Sleep(1100 * time.Millisecond)
	check(b, 200)
	check(a, 503)
	t.Log("A -> B, first connected timeout recovered without another role event")
	role(b, "BACKUP")
	role(a, "MASTER")
	put(a.dir+"/peer", "pending")
	check(b, 503)
	check(a, 503)
	if read(a.dir+"/wake") != "1" {
		t.Fatal("no replay requested")
	}
	put(a.dir+"/peer", "offline")
	put(a.h.epoch, "duringReplay")
	check(a, 503)
	put(a.dir+"/peer", "current")
	time.Sleep(1100 * time.Millisecond)
	check(a, 200)
	check(b, 503)
	t.Log("B -> A, stale approval rejected, peer failure while pending stayed fenced")
	put(a.dir+"/peer", "offline")
	put(a.h.epoch, "offline")
	check(a, 200)
	expire := func(n node) {
		path := n.h.ready + "." + primaryHA
		var r haMasterCache
		if err := json.Unmarshal([]byte(read(path)), &r); err != nil || r.Expires == 0 {
			t.Fatal("missing deadline")
		}
		r.Expires = time.Now().Unix() - 1
		data, _ := json.Marshal(r)
		put(path, string(data))
	}
	expire(a)
	put(a.dir+"/peer", "pending")
	check(a, 503)
	expire(a)
	put(a.dir+"/peer", "current")
	time.Sleep(1100 * time.Millisecond)
	check(a, 200)
	t.Log("lost enqueue and completion events recovered by expiry, no synthetic CARP event")
	put(a.dir+"/peer", "legacy")
	put(a.h.epoch, "old")
	check(a, 200)
	put(a.dir+"/peer", "slow")
	check(a, 503)
	put(a.h.epoch, "new")
	put(a.dir+"/peer", "current")
	check(a, 200)
	for i := range 6 {
		role(a, "BACKUP")
		role(b, "MASTER")
		check(a, 503)
		check(b, 200)
		role(b, "BACKUP")
		role(a, "MASTER")
		check(b, 503)
		check(a, 200)
		if i == 5 {
			t.Logf("%d additional round trips without hooks", i+1)
		}
	}
}
