//go:build freebsd

package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	bsdroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func replySocket(t *testing.T) (int, int) {
	t.Helper()
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd[0]); unix.Close(fd[1]) })
	return fd[0], fd[1]
}

func testReply(t *testing.T, pid, seq int) []byte {
	t.Helper()
	msg := &bsdroute.RouteMessage{Version: syscall.RTM_VERSION, Type: unix.RTM_GET, ID: uintptr(pid), Seq: seq, Addrs: []bsdroute.Addr{&bsdroute.Inet4Addr{IP: [4]byte{192, 0, 2, 1}}}}
	raw, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRouteReplyMatchesPIDAndSequence(t *testing.T) {
	r, w := replySocket(t)
	pid := os.Getpid()
	for _, raw := range [][]byte{testReply(t, pid+1, 3), testReply(t, pid, 2), testReply(t, pid, 3)} {
		if _, err := unix.Write(w, raw); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := readRouteReply(r, 3, time.Now().Add(time.Second))
	if err != nil || msg.ID != uintptr(pid) || msg.Seq != 3 {
		t.Fatalf("reply=%v err=%v", msg, err)
	}
}

func TestRouteReplyDeadlineDuringUnrelatedEvents(t *testing.T) {
	r, w := replySocket(t)
	if err := unix.SetNonblock(w, true); err != nil {
		t.Fatal(err)
	}
	raw := testReply(t, os.Getpid(), 1)
	if _, err := unix.Write(w, raw); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan int, 1)
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		sent := 0
		defer func() { done <- sent }()
		for i := 0; i < 120; i++ {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := unix.Write(w, raw); err == nil {
					sent++
				}
			}
		}
	}()
	start := time.Now()
	_, err := readRouteReply(r, 2, start.Add(routeReplyTimeout))
	elapsed := time.Since(start)
	close(stop)
	sent := <-done
	if !errors.Is(err, os.ErrDeadlineExceeded) || elapsed < routeReplyTimeout/2 || elapsed > 3*routeReplyTimeout || sent < 2 {
		t.Fatalf("unexpected reply wait %s, sent=%d, err=%v", elapsed, sent, err)
	}
}
