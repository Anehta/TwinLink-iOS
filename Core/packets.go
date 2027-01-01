// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

const mobilePoolLimit = 1024

func configureMobileWireGuard() {
	// Use the same settings on the phone and in the relay integration tests.
	// One reader each for TUN, IPv4, IPv6 and NetBird relay can already hold
	// four buffers. A pool capped at four can block the next packet forever.
	// 1024 is wireguard-go's iOS default ceiling. Buffers are allocated on demand.
	wgbackend.SetMaxBatchSizeOverride(1)
	wgbackend.SetPreallocatedBuffersPerPool(mobilePoolLimit)
}

// The mobile SDK exposes time.Time.String(), with an optional zone name
// and monotonic suffix. Zero means no recorded handshake. Don't interpret
// an unrecognised timestamp as a successful handshake.
func handshakeUnix(s string) (int64, bool) {
	parts := strings.Fields(s)
	if len(parts) < 3 {
		return 0, false
	}
	t, err := time.Parse("2006-01-02 15:04:05 -0700", strings.Join(parts[:3], " "))
	if err != nil {
		return 0, false
	}
	if t.IsZero() || t.Unix() <= 0 {
		return 0, true
	}
	return t.Unix(), true
}

// There is exactly one owner of NEPacketTunnelFlow. Classification happens on the
// original IP packet, before sniffing, fake DNS, proxy groups or a MATCH rule.
type Path uint8

const (
	Drop Path = iota
	Mesh
	Internet
)

type policy struct {
	prefixes         []netip.Prefix
	source4, source6 netip.Addr
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
var fakeRange = netip.MustParsePrefix("198.18.0.0/16")
var dnsV6Range = netip.MustParsePrefix("fdfe:dcba:9876::/64")

func newPolicy(v4, v6 string, extra []string) (policy, error) {
	p := policy{}
	if v4 == "" {
		return p, errors.New("NetBird 尚未分配 IPv4 地址")
	}
	for i, s := range append([]string{v4, v6}, extra...) {
		if s == "" {
			continue
		}
		r, e := netip.ParsePrefix(s)
		if e != nil || r.Bits() == 0 || r.Overlaps(fakeRange) || r.Overlaps(dnsV6Range) || r.Addr().IsMulticast() || r.Addr().IsLoopback() || r.Addr().IsUnspecified() || r.Addr().Is4In6() || (i == 0 && !r.Addr().Is4()) || (i == 1 && !r.Addr().Is6()) {
			return policy{}, errors.New("NetBird 路由无效或与虚拟 DNS 地址重叠")
		}
		if i == 0 {
			p.source4 = r.Addr()
		} else if i == 1 {
			p.source6 = r.Addr()
		}
		p.prefixes = append(p.prefixes, r.Masked())
	}
	return p, nil
}

// Register the assigned overlay subnets alongside the full-tunnel defaults.
// Do not broaden these hints to the operator's entire shared address space.
type interfaceRoute struct {
	Destination string `json:"destination"`
	Mask        string `json:"mask"`
	Bits        int    `json:"bits"`
}

func interfaceRoutes(v4, v6 string) []interfaceRoute {
	routes := make([]interfaceRoute, 0, 2)
	for i, s := range []string{v4, v6} {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Bits() < 2 || p.Bits() == p.Addr().BitLen() || p.Addr().Is4In6() || p.Addr().Is4() != (i == 0) {
			continue
		}
		item := interfaceRoute{Destination: p.Masked().Addr().String(), Bits: p.Bits()}
		if i == 0 {
			item.Mask = net.IP(net.CIDRMask(p.Bits(), 32)).String()
		}
		routes = append(routes, item)
	}
	return routes
}
func packetDestination(buf []byte) (netip.Addr, bool) {
	if len(buf) < 20 || len(buf) > 65535 {
		return netip.Addr{}, false
	}
	switch buf[0] >> 4 {
	case 4:
		hdr := int(buf[0]&15) * 4
		if hdr < 20 || hdr > len(buf) || int(binary.BigEndian.Uint16(buf[2:4])) != len(buf) {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(buf[16:20])), true
	case 6:
		if len(buf) < 40 || 40+int(binary.BigEndian.Uint16(buf[4:6])) != len(buf) {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(buf[24:40])).Unmap(), true
	}
	return netip.Addr{}, false
}

// Caller has already validated the complete IP header.
func packetSource(b []byte) netip.Addr {
	if b[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(b[12:16]))
	}
	return netip.AddrFrom16([16]byte(b[8:24])).Unmap()
}

func (p policy) pick(b []byte, ready bool) Path {
	dst, ok := packetDestination(b)
	if !ok || dst.IsUnspecified() || dst.IsMulticast() || dst.IsLoopback() || dst.IsLinkLocalUnicast() {
		return Drop
	}
	for _, r := range p.prefixes {
		if r.Contains(dst) {
			if ready {
				return Mesh
			}
			return Drop
		}
	}
	// Never send a stale CGNAT destination to a commercial proxy after
	// changing NetBird networks. A DNS server at 198.18.0.2 is handled locally.
	if cgnat.Contains(dst) {
		return Drop
	}
	return Internet
}

type queue struct {
	done    chan struct{}
	packets chan []byte
	once    sync.Once
	lost    atomic.Uint64
}

func newQueue() *queue  { return &queue{done: make(chan struct{}), packets: make(chan []byte, 128)} }
func (q *queue) close() { q.once.Do(func() { close(q.done) }) }
func (q *queue) offer(b []byte) bool {
	select {
	case <-q.done:
		return false
	default:
	}
	select {
	case q.packets <- append([]byte(nil), b...):
		return true
	default:
		q.lost.Add(1)
		return false
	}
}
func (q *queue) read(b []byte) (int, error) {
	select {
	case <-q.done:
		return 0, net.ErrClosed
	case pkt := <-q.packets:
		if len(pkt) > len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, pkt), nil
	}
}

type proxyTun struct{ rx, tx *queue }

func (t *proxyTun) Read(b []byte) (int, error)  { return t.rx.read(b) }
func (t *proxyTun) Write(b []byte) (int, error) { t.tx.offer(b); return len(b), nil }
func (t *proxyTun) Close() error                { t.rx.close(); return nil }

// The NetBird iOS SDK duplicates a descriptor for each device lifetime. It
// never needs the system utun: PacketTunnelProvider owns NEPacketTunnelFlow.
// Keep a real descriptor for SDK ownership and cancellation, but pass packets
// through bounded queues directly, without a second datagram socket backlog.
type meshTun struct {
	file   *os.File
	router *Router
	events chan wgbackend.TUNEvent
	done   chan struct{}
	once   sync.Once
}

func (r *Router) newTun(f *os.File) (wgbackend.TUN, error) {
	if f == nil || r.closed.Load() {
		return nil, os.ErrInvalid
	}
	r.diag.tunOpen.Add(1)
	return &meshTun{file: f, router: r, events: make(chan wgbackend.TUNEvent), done: make(chan struct{})}, nil
}
func (t *meshTun) File() *os.File                    { return t.file }
func (t *meshTun) Name() (string, error)             { return "twinlink0", nil }
func (t *meshTun) MTU() (int, error)                 { return MTU, nil }
func (t *meshTun) BatchSize() int                    { return 1 }
func (t *meshTun) Events() <-chan wgbackend.TUNEvent { return t.events }
func (t *meshTun) Close() error {
	t.once.Do(func() {
		close(t.done)
		close(t.events)
		_ = t.file.Close()
		t.router.diag.tunClose.Add(1)
	})
	return nil
}
func (t *meshTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset >= len(bufs[0]) {
		return 0, io.ErrShortBuffer
	}
	r := t.router
	for {
		select {
		case <-t.done:
			return 0, net.ErrClosed
		case <-r.mesh.done:
			return 0, net.ErrClosed
		case pkt := <-r.mesh.packets:
			select {
			case <-t.done:
				return 0, net.ErrClosed
			default:
			}
			if r.closed.Load() {
				return 0, net.ErrClosed
			}
			if !r.ready.Load() {
				r.diag.notReady.Add(1)
				r.dropped.Add(1)
				continue
			}
			// A large datagram must not kill the WireGuard read loop.
			if len(pkt) > len(bufs[0])-offset {
				r.diag.tooLarge.Add(1)
				r.dropped.Add(1)
				continue
			}
			sizes[0] = copy(bufs[0][offset:], pkt)
			r.diag.tunRead.Add(1)
			return 1, nil
		}
	}
}
func (t *meshTun) Write(bufs [][]byte, offset int) (int, error) {
	r := t.router
	for i, buf := range bufs {
		select {
		case <-t.done:
			return i, net.ErrClosed
		default:
		}
		if r.closed.Load() {
			return i, net.ErrClosed
		}
		if offset < 0 || offset >= len(buf) {
			return i, io.ErrShortBuffer
		}
		pkt := buf[offset:]
		r.diag.tunWrite.Add(1)
		if _, ok := packetDestination(pkt); !ok {
			r.diag.invalidReturn.Add(1)
			r.dropped.Add(1)
			continue
		}
		if r.returned.offer(pkt) {
			r.meshRX.Add(uint64(len(pkt)))
		}
	}
	return len(bufs), nil
}

type Router struct {
	peers                                   peerIndex
	routes                                  atomic.Pointer[policy]
	mesh, returned                          *queue
	proxy                                   *proxyTun
	peer                                    *os.File
	ready, closed                           atomic.Bool
	internetTX, meshTX, meshRX, rx, dropped atomic.Uint64
	diag                                    diagnostics
}

func NewRouter() (*Router, error) {
	fd, other, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_ = other.Close()
	r := &Router{peer: fd, mesh: newQueue(), returned: newQueue(), proxy: &proxyTun{rx: newQueue(), tx: newQueue()}}
	r.diag.start = time.Now()
	return r, nil
}
func (r *Router) Configure(ip4, ip6 string, extra []string) error {
	p, e := newPolicy(ip4, ip6, extra)
	if e == nil {
		r.routes.Store(&p)
	}
	return e
}
func (r *Router) Send(b []byte) {
	if r.closed.Load() {
		return
	}
	r.diag.systemIn.Add(1)
	routes := r.routes.Load()
	if routes == nil {
		r.dropped.Add(1)
		return
	}
	switch routes.pick(b, true) {
	case Mesh:
		r.diag.privateIn.Add(1)
		dst, _ := packetDestination(b)
		r.peers.count(dst, true)
		if !r.ready.Load() {
			r.diag.notReady.Add(1)
			r.dropped.Add(1)
			return
		}
		// Compare only, never store or rewrite the source address.
		if b[0]>>4 == 4 && routes.source4.IsValid() && netip.AddrFrom4([4]byte(b[12:16])) != routes.source4 {
			r.diag.sourceMismatch.Add(1)
		}
		if b[0]>>4 == 6 && routes.source6.IsValid() && netip.AddrFrom16([16]byte(b[8:24])) != routes.source6 {
			r.diag.sourceMismatch.Add(1)
		}
		if r.mesh.offer(b) {
			r.meshTX.Add(uint64(len(b)))
		}
	case Internet:
		if r.proxy.rx.offer(b) {
			r.internetTX.Add(uint64(len(b)))
		}
	default:
		r.diag.policyDrop.Add(1)
		r.dropped.Add(1)
	}
}

// Separate return queues reserve capacity for each path. When both contain
// data, select gives both producers a chance rather than starving either.
func (r *Router) readFrame(b []byte) (int, bool) {
	for !r.closed.Load() {
		var pkt []byte
		private := false
		select {
		case <-r.returned.done:
			return 0, false
		case pkt = <-r.returned.packets:
			private = true
		case pkt = <-r.proxy.tx.packets:
		}
		if len(pkt) == 0 || len(pkt) > len(b) {
			r.diag.tooLarge.Add(1)
			r.dropped.Add(1)
			continue
		}
		if private {
			r.diag.toSystem.Add(1)
			r.peers.count(packetSource(pkt), false)
		}
		r.rx.Add(uint64(len(pkt)))
		return copy(b, pkt), private
	}
	return 0, false
}
func (r *Router) Receive(b []byte) int { n, _ := r.readFrame(b); return n }
func (r *Router) systemRejected(private bool) {
	if private {
		r.diag.privateRejected.Add(1)
	}
	r.diag.rejected.Add(1)
	r.dropped.Add(1)
}
func (r *Router) losses() uint64 {
	return r.dropped.Load() + r.returned.lost.Load() + r.mesh.lost.Load() + r.proxy.rx.lost.Load() + r.proxy.tx.lost.Load()
}
func (r *Router) Close() {
	if r.closed.Swap(true) {
		return
	}
	r.ready.Store(false)
	r.returned.close()
	r.mesh.close()
	r.proxy.tx.close()
	_ = r.proxy.Close()
	_ = r.peer.Close()
}
