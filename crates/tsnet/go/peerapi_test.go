//go:build ctstest && ts_omit_netstack

package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/metacubex/tailscale/ipn/store/mem"
	"github.com/metacubex/tailscale/tsnet"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestAPeersPeerAPIRequestIsServedOnTheConnectionConcordHandsIn(t *testing.T) {
	testReset()
	harness, err := startExitFilterHarness("dropped.test", "kept.test", "100.64.0.2")
	if err != nil {
		t.Fatal(err)
	}
	defer harness.close()
	self := netip.MustParseAddr("100.64.0.1")
	// The harness's backend could listen in the kernel, where no tailnet packet would arrive.
	var port uint16
	for deadline := time.Now().Add(5 * time.Second); port == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		port, _ = harness.lb.GetPeerAPIPort(self)
	}
	if port != testPeerAPIPort {
		t.Fatalf("the node advertises PeerAPI port %d, and Concord listens on %d", port, testPeerAPIPort)
	}

	ctx, cancel := context.WithCancel(context.Background())
	g := newGate()
	n := &node{cb: testCallbacks(), gate: g, via: newVia(testCallbacks(), g), ctx: ctx, cancel: cancel, startDone: make(chan struct{}), started: true}
	close(n.startDone)
	n.server = &tsnet.Server{Dir: t.TempDir(), Store: new(mem.Store)}
	field := reflect.ValueOf(n.server).Elem().FieldByName("lb")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(harness.lb))
	h := nextID.Add(1)
	nodesMu.Lock()
	nodes[h] = n
	nodesMu.Unlock()
	defer func() {
		cancel()
		nodesMu.Lock()
		delete(nodes, h)
		nodesMu.Unlock()
	}()

	var mu sync.Mutex
	var once sync.Once
	request := "GET / HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n"
	var response strings.Builder
	closed := make(chan struct{})
	setTestViaOps(&testViaOps{
		read: func(_ int64, buf []byte) (int64, string) {
			mu.Lock()
			defer mu.Unlock()
			sent := copy(buf, request)
			request = request[sent:]
			return int64(sent), ""
		},
		write: func(_ int64, data []byte, _ string) int64 {
			mu.Lock()
			defer mu.Unlock()
			response.Write(data)
			return int64(len(data))
		},
		close: func(int64) { once.Do(func() { close(closed) }) },
	})
	defer setTestViaOps(nil)

	if got := testServePeerAPI(h, 7, "100.64.0.2:50000", "100.64.0.1:1"); got != 0 {
		t.Fatalf("the node refused the connection: %d", got)
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection was never closed")
	}
	mu.Lock()
	defer mu.Unlock()
	if got := response.String(); !strings.Contains(got, "200 OK") || !strings.Contains(got, "The Peer") {
		t.Fatalf("PeerAPI did not answer the peer: %q", got)
	}
}

// A request that waits on Concord holds OS threads, so the connections Concord bounds must not
// each carry many.
func TestAPeersPeerAPIConnectionServesOneRequestAtATime(t *testing.T) {
	testReset()
	harness, err := startExitFilterHarness("dropped.test", "kept.test", "100.64.0.2")
	if err != nil {
		t.Fatal(err)
	}
	defer harness.close()
	self := netip.MustParseAddr("100.64.0.1")
	var port uint16
	for deadline := time.Now().Add(5 * time.Second); port == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		port, _ = harness.lb.GetPeerAPIPort(self)
	}
	peer, node := net.Pipe()
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(10 * time.Second))
	harness.lb.ServePeerAPIConn(netip.MustParseAddrPort("100.64.0.2:50000"), netip.AddrPortFrom(self, port), node)

	var requests bytes.Buffer
	requests.WriteString(http2.ClientPreface)
	framer := http2.NewFramer(&requests, nil)
	framer.WriteSettings()
	var block bytes.Buffer
	for _, stream := range []uint32{1, 3} {
		block.Reset()
		encoder := hpack.NewEncoder(&block)
		for _, field := range [][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "peer"}, {":path", "/dns-query"}, {"content-type", "application/dns-message"}} {
			encoder.WriteField(hpack.HeaderField{Name: field[0], Value: field[1]})
		}
		// The body never ends, so the first request stays in flight.
		framer.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes(), EndHeaders: true})
	}
	go peer.Write(requests.Bytes())

	answers := http2.NewFramer(nil, peer)
	var limit uint32
	for {
		frame, err := answers.ReadFrame()
		if err != nil {
			t.Fatalf("the second request was not refused (limit %d): %v", limit, err)
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if v, ok := frame.Value(http2.SettingMaxConcurrentStreams); ok {
				limit = v
				if limit != 1 {
					t.Fatalf("the node takes %d requests at a time on one connection", limit)
				}
			}
		case *http2.RSTStreamFrame:
			if frame.StreamID != 3 || limit != 1 {
				t.Fatalf("stream %d was reset, limit %d", frame.StreamID, limit)
			}
			return
		}
	}
}
