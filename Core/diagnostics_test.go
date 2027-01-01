// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package core

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/iface/bind"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/pion/transport/v3/stdnet"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func testTunnel(t *testing.T, r *Router) wgbackend.TUN {
	t.Helper()
	fd, err := unix.Dup(int(r.peer.Fd()))
	check(t, err)
	check(t, unix.SetNonblock(fd, true))
	dev, err := r.newTun(os.NewFile(uintptr(fd), "test-tun"))
	check(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	return dev
}

func TestIsolateReturnQueues(t *testing.T) {
	r, err := NewRouter()
	check(t, err)
	defer r.Close()
	dev := testTunnel(t, r)
	public, private := packet("203.0.113.8"), packet("100.82.7.2")
	for range cap(r.proxy.tx.packets) + 1 {
		_, err = r.proxy.Write(public)
		check(t, err)
	}
	original := bytes.Clone(private)
	n, err := dev.Write([][]byte{append([]byte{7, 8}, private...)}, 2)
	check(t, err)
	if n != 1 || r.meshRX.Load() != uint64(len(private)) || r.returned.lost.Load() != 0 || r.proxy.tx.lost.Load() != 1 {
		t.Fatal("private return was starved by proxy output")
	}
	b := make([]byte, MTU)
	got := false
	for range cap(r.proxy.tx.packets) + 1 {
		n, mesh := r.readFrame(b)
		if mesh {
			got = bytes.Equal(b[:n], original)
			r.systemRejected(true)
		} else if !bytes.Equal(b[:n], public) {
			t.Fatal("corrupt proxy packet")
		}
	}
	if !got || r.diag.toSystem.Load() != 1 || r.diag.privateRejected.Load() != 1 || r.losses() != 2 {
		t.Fatal("incorrect delivery counters")
	}
	for range cap(r.returned.packets) + 1 {
		_, err = dev.Write([][]byte{private}, 0)
		check(t, err)
	}
	_, err = r.proxy.Write(public)
	check(t, err)
	if r.returned.lost.Load() != 1 || len(r.proxy.tx.packets) != 1 {
		t.Fatal("private return starved proxy")
	}
}

func TestTunReadAndReopen(t *testing.T) {
	r, err := NewRouter()
	check(t, err)
	defer r.Close()
	check(t, r.Configure("100.82.7.2/16", "", nil))
	r.ready.Store(true)
	dev := testTunnel(t, r)
	data := packet("100.82.7.3")
	r.Send(data)
	data[0] = 0
	dst := make([]byte, 40)
	sizes := make([]int, 1)
	n, err := dev.Read([][]byte{dst}, sizes, 12)
	check(t, err)
	if n != 1 || sizes[0] != 20 || dst[12] != 0x45 {
		t.Fatal("lost ownership or wrong offset")
	}
	// An oversized frame is dropped without terminating the reader.
	r.mesh.offer(make([]byte, 50))
	r.Send(packet("100.82.7.3"))
	n, err = dev.Read([][]byte{dst}, sizes, 12)
	check(t, err)
	if n != 1 || r.diag.tooLarge.Load() != 1 {
		t.Fatal("oversized frame stopped TUN")
	}
	finished := make(chan error, 1)
	go func() { _, e := dev.Read([][]byte{dst}, sizes, 0); finished <- e }()
	check(t, dev.Close())
	select {
	case e := <-finished:
		if e != net.ErrClosed {
			t.Fatal("unexpected TUN error")
		}
	case <-time.After(time.Second):
		t.Fatal("TUN reader leaked")
	}
	next := testTunnel(t, r)
	r.Send(packet("100.82.7.3"))
	n, err = next.Read([][]byte{dst}, sizes, 0)
	check(t, err)
	if n != 1 || r.diag.tunOpen.Load() != 2 || r.diag.tunClose.Load() != 1 {
		t.Fatal("second TUN not functional")
	}
	r.Close()
	if n, _ = next.Read([][]byte{dst}, sizes, 0); n != 0 {
		t.Fatal("packet after shutdown")
	}
}

func TestRelayFIFOPressureAndStop(t *testing.T) {
	for _, drain := range []bool{false, true} {
		d := &diagnostics{start: time.Now()}
		const total = relaySlots * 5
		var index int
		raw := func(bufs [][]byte, sizes []int, eps []wgbackend.Endpoint) (int, error) {
			if index >= total {
				return 0, net.ErrClosed
			}
			bufs[0][0], bufs[0][1] = byte(index>>8), byte(index)
			index++
			sizes[0] = 2
			return 1, nil
		}
		p := newRelayPump(raw, d)
		limit := time.Now().Add(2 * time.Second)
		for d.relayFull.Load() == 0 && time.Now().Before(limit) {
			time.Sleep(time.Millisecond)
		}
		if d.relayFull.Load() == 0 || d.relayIn.Load() > relaySlots+1 {
			t.Fatal("missing bounded pressure")
		}
		if drain {
			buf := [][]byte{make([]byte, MTU)}
			sizes := []int{0}
			eps := make([]wgbackend.Endpoint, 1)
			for seq := range total {
				n, e := p.receive(buf, sizes, eps)
				if e != nil || n != 1 || sizes[0] != 2 || (int(buf[0][0])<<8|int(buf[0][1])) != seq {
					t.Fatalf("bad relay ordering %d", seq)
				}
			}
			if d.relayTaken.Load() != total || d.relayIn.Load() != total {
				t.Fatal("unaccounted relay packets")
			}
		}
		close(p.done)
		select {
		case <-p.stopped:
		case <-time.After(time.Second):
			t.Fatal("full relay queue blocked cancellation")
		}
	}
}

func testICE(t *testing.T) *bind.ICEBind {
	network, err := stdnet.NewNet()
	check(t, err)
	ip := netip.MustParseAddr("100.82.7.2")
	return bind.NewICEBind(network, wgaddr.Address{IP: ip, Network: netip.PrefixFrom(ip, 16).Masked()}, MTU)
}

func TestRelayCloseReopen(t *testing.T) {
	for range 10 {
		d := &diagnostics{start: time.Now()}
		ice := testICE(t)
		b := measuredBind(ice, d)
		for range 2 {
			readers, _, err := b.Open(0)
			check(t, err)
			if len(readers) < 2 {
				t.Fatal("no relay reader")
			}
			done := make(chan error, 1)
			go func() {
				_, err := readers[len(readers)-1]([][]byte{make([]byte, MTU)}, []int{0}, make([]wgbackend.Endpoint, 1))
				done <- err
			}()
			check(t, b.Close())
			select {
			case e := <-done:
				if e != net.ErrClosed {
					t.Fatal("reader not closed")
				}
			case <-time.After(time.Second):
				t.Fatal("old generation stayed alive")
			}
		}
		if d.bindOpens.Load() != 2 {
			t.Fatal("missing bind reopen")
		}
	}
}

func TestReportDoesNotRetainInput(t *testing.T) {
	r, err := NewRouter()
	check(t, err)
	defer r.Close()
	hook := statusHook{active: func() *diagnostics { return &r.diag }}
	const marker = "sensitive-fixture.invalid"
	check(t, r.Configure("100.82.7.2/16", "", nil))
	r.Send(packet("100.82.7.3"))
	for _, line := range []string{"WireGuard handshake timeout detected, closing current connection", "first wg handshake detected within: ", "irrelevant"} {
		check(t, hook.Fire(&logrus.Entry{Message: line + marker, Data: logrus.Fields{"peer": marker}}))
	}
	var workers sync.WaitGroup
	for range 3 {
		workers.Go(func() {
			for range 72 {
				r.sample()
				r.diag.event(eventRelay)
				_, _ = json.Marshal(r.report())
			}
		})
	}
	workers.Wait()
	report := r.report()
	if report.Counts["timeouts"] != 1 || report.Counts["firstWG"] != 1 || report.Counts["blocked"] != 1 || len(report.Events) != eventCount || len(report.Samples) != traceCount {
		t.Fatal("wrong log limits or counters")
	}
	raw, err := json.Marshal(report)
	check(t, err)
	for _, text := range []string{marker, "100.82.", "timeout detected", "peer"} {
		if bytes.Contains(raw, []byte(text)) {
			t.Fatal("unsafe data retained")
		}
	}
	if len(raw) > 18000 {
		t.Fatal("oversized report")
	}
}

func TestInterfaceRoutes(t *testing.T) {
	routes := interfaceRoutes("100.82.7.2/16", "fd14:1111::1/64")
	if len(routes) != 2 || routes[0].Destination != "100.82.0.0" || routes[0].Mask != "255.255.0.0" || routes[1].Destination != "fd14:1111::" || routes[1].Bits != 64 || routes[1].Mask != "" {
		t.Fatalf("wrong system routes %v", routes)
	}
	if len(interfaceRoutes("0.0.0.0/0", "::/0")) != 0 || len(interfaceRoutes("100.82.7.2/32", "bad")) != 0 {
		t.Fatal("bad network hints")
	}
}
