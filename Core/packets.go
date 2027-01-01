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
	"golang.org/x/sys/unix"
)

func configureMobileWireGuard() {
	// Use the same settings on the phone and in the relay integration tests.
	// One reader each for TUN, IPv4, IPv6 and NetBird relay can already hold
	// four buffers. A pool capped at four can block the next packet forever.
	// 1024 is wireguard-go's iOS default ceiling. Buffers are allocated on demand.
	wgbackend.SetMaxBatchSizeOverride(1)
	wgbackend.SetPreallocatedBuffersPerPool(1024)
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

type policy struct{ prefixes []netip.Prefix }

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
		p.prefixes = append(p.prefixes, r.Masked())
	}
	return p, nil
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

// The iOS NetBird SDK duplicates its input descriptor on every engine start.
// Supply a real datagram socket, not a second system VPN or a private utun API.
// One datagram always carries one unmodified layer-3 packet.
type socketTun struct {
	file   *os.File
	events chan wgbackend.TUNEvent
	once   sync.Once
}

func newSocketTun(f *os.File, _ int) (wgbackend.TUN, error) {
	if f == nil {
		return nil, os.ErrInvalid
	}
	return &socketTun{file: f, events: make(chan wgbackend.TUNEvent)}, nil
}
func (t *socketTun) File() *os.File                    { return t.file }
func (t *socketTun) Name() (string, error)             { return "twinlink0", nil }
func (t *socketTun) MTU() (int, error)                 { return MTU, nil }
func (t *socketTun) BatchSize() int                    { return 1 }
func (t *socketTun) Events() <-chan wgbackend.TUNEvent { return t.events }
func (t *socketTun) Close() error {
	t.once.Do(func() { _ = t.file.Close(); close(t.events) })
	return nil
}
func (t *socketTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset >= len(bufs[0]) {
		return 0, io.ErrShortBuffer
	}
	n, err := t.file.Read(bufs[0][offset:])
	if n > 0 {
		sizes[0] = n
		return 1, err
	}
	return 0, err
}
func (t *socketTun) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		if offset < 0 || offset >= len(b) {
			return i, io.ErrShortBuffer
		}
		n, err := t.file.Write(b[offset:])
		if err != nil {
			return i, err
		}
		if n != len(b)-offset {
			return i, io.ErrShortWrite
		}
	}
	return len(bufs), nil
}
func socketPair() (*os.File, *os.File, error) {
	fd, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if e != nil {
		return nil, nil, e
	}
	for _, n := range fd {
		unix.CloseOnExec(n)
		if e = unix.SetNonblock(n, true); e != nil {
			unix.Close(fd[0])
			unix.Close(fd[1])
			return nil, nil, e
		}
		_ = unix.SetsockoptInt(n, unix.SOL_SOCKET, unix.SO_SNDBUF, 128<<10)
		_ = unix.SetsockoptInt(n, unix.SOL_SOCKET, unix.SO_RCVBUF, 128<<10)
	}
	return os.NewFile(uintptr(fd[0]), "mesh-router"), os.NewFile(uintptr(fd[1]), "mesh-netbird"), nil
}

type Router struct {
	routes                                  atomic.Pointer[policy]
	mesh                                    *queue
	proxy                                   *proxyTun
	output                                  *queue
	side, peer                              *os.File
	ready                                   atomic.Bool
	closed                                  atomic.Bool
	internetTX, meshTX, meshRX, rx, dropped atomic.Uint64
}

func NewRouter() (*Router, error) {
	a, b, err := socketPair()
	if err != nil {
		return nil, err
	}
	out := newQueue()
	r := &Router{side: a, peer: b, mesh: newQueue(), output: out, proxy: &proxyTun{rx: newQueue(), tx: out}}
	go r.writeMesh()
	go r.readMesh()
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
	routes := r.routes.Load()
	if routes == nil {
		r.dropped.Add(1)
		return
	}
	switch routes.pick(b, r.ready.Load()) {
	case Mesh:
		if r.mesh.offer(b) {
			r.meshTX.Add(uint64(len(b)))
		}
	case Internet:
		if r.proxy.rx.offer(b) {
			r.internetTX.Add(uint64(len(b)))
		}
	default:
		r.dropped.Add(1)
	}
}
func (r *Router) writeMesh() {
	for {
		select {
		case <-r.mesh.done:
			return
		case pkt := <-r.mesh.packets:
			if !r.ready.Load() {
				r.dropped.Add(1)
				continue
			}
			if _, e := r.side.Write(pkt); e != nil {
				if r.closed.Load() {
					return
				}
				r.dropped.Add(1)
			}
		}
	}
}
func (r *Router) readMesh() {
	b := make([]byte, 65535)
	for {
		n, e := r.side.Read(b)
		if e != nil {
			return
		}
		if _, ok := packetDestination(b[:n]); ok && r.output.offer(b[:n]) {
			r.meshRX.Add(uint64(n))
		}
	}
}
func (r *Router) Receive(b []byte) int {
	n, e := r.output.read(b)
	if e != nil {
		return 0
	}
	r.rx.Add(uint64(n))
	return n
}
func (r *Router) Close() {
	if r.closed.Swap(true) {
		return
	}
	r.ready.Store(false)
	r.output.close()
	r.mesh.close()
	_ = r.proxy.Close()
	_ = r.side.Close()
	_ = r.peer.Close()
}
