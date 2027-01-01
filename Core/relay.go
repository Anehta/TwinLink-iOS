// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"errors"
	"net"
	"sync"

	"github.com/netbirdio/netbird/client/iface/bind"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

// NetBird v0.86.1 appends one relay reader to ICEBind.Open after the UDP
// readers. Only that reader needs decoupling from WireGuard's receive pool.
// Keep this adapter covered by a real ICEBind + USP relay test on upgrades.
const relaySlots = 64
const relayFrameSize = 2048 // exceeds the mobile MTU plus WireGuard framing

type wireBind struct {
	wgbackend.Bind
	d    *diagnostics
	mu   sync.Mutex
	pump *relayPump
}

func measuredBind(b wgbackend.Bind, d *diagnostics) wgbackend.Bind {
	if _, ok := b.(*bind.ICEBind); !ok {
		return b
	}
	return &wireBind{Bind: b, d: d}
}

func (b *wireBind) Open(port uint16) ([]wgbackend.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		b.d.bindErrors.Add(1)
		return fns, actual, err
	}
	b.d.bindOpens.Add(1)
	if len(fns) == 0 {
		return fns, actual, nil
	}
	last := len(fns) - 1
	for i := 0; i < last; i++ {
		receive := fns[i]
		fns[i] = func(bufs [][]byte, sizes []int, eps []wgbackend.Endpoint) (int, error) {
			n, e := receive(bufs, sizes, eps)
			if e != nil && !errors.Is(e, net.ErrClosed) {
				b.d.readErrors.Add(1)
			}
			for i := 0; i < n && i < len(sizes); i++ {
				if sizes[i] > 0 {
					b.d.directIn.Add(1)
				}
			}
			return n, e
		}
	}
	b.pump = newRelayPump(fns[last], b.d)
	fns[last] = b.pump.receive
	return fns, actual, nil
}

func (b *wireBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.pump
	b.pump = nil
	if p != nil {
		close(p.done)
	}
	// The underlying Close also releases a read parked inside ICEBind.
	err := b.Bind.Close()
	if p != nil {
		<-p.stopped
	}
	return err
}

func (b *wireBind) Send(bufs [][]byte, ep wgbackend.Endpoint) error {
	err := b.Bind.Send(bufs, ep)
	if err != nil {
		b.d.sendErrors.Add(1)
	} else {
		b.d.wireOut.Add(uint64(len(bufs)))
	}
	return err
}

type wireFrame struct {
	data [relayFrameSize]byte
	size int
	ep   wgbackend.Endpoint
	err  error
}

type relayPump struct {
	free, ready   chan *wireFrame
	done, stopped chan struct{}
	d             *diagnostics
}

func newRelayPump(read wgbackend.ReceiveFunc, d *diagnostics) *relayPump {
	p := &relayPump{free: make(chan *wireFrame, relaySlots+1), ready: make(chan *wireFrame, relaySlots),
		done: make(chan struct{}), stopped: make(chan struct{}), d: d}
	for range cap(p.free) {
		p.free <- new(wireFrame)
	}
	go p.run(read)
	return p
}

// All datagrams stay opaque. The fixed-size slab bounds memory. When full,
// wait for a slot or cancellation instead of growing or discarding packets.
func (p *relayPump) run(read wgbackend.ReceiveFunc) {
	defer close(p.stopped)
	defer close(p.ready)
	bufs := make([][]byte, 1)
	sizes := make([]int, 1)
	eps := make([]wgbackend.Endpoint, 1)
	for {
		var f *wireFrame
		select {
		case <-p.done:
			return
		case f = <-p.free:
		}
		select {
		case <-p.done:
			return
		default:
		}
		bufs[0] = f.data[:]
		sizes[0], eps[0] = 0, nil
		n, err := read(bufs, sizes, eps)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			p.d.readErrors.Add(1)
		} else if n != 1 || sizes[0] <= 0 || sizes[0] > len(f.data) {
			p.d.badWire.Add(1)
			p.free <- f
			continue
		} else {
			p.d.relayIn.Add(1)
		}
		f.size, f.ep, f.err = sizes[0], eps[0], err
		if len(p.ready) == cap(p.ready) {
			p.d.relayFull.Add(1)
		}
		select {
		case <-p.done:
			return
		case p.ready <- f:
		}
	}
}

func (p *relayPump) receive(bufs [][]byte, sizes []int, eps []wgbackend.Endpoint) (int, error) {
	for {
		select {
		case <-p.done:
			return 0, net.ErrClosed
		default:
		}
		select {
		case <-p.done:
			return 0, net.ErrClosed
		case f, ok := <-p.ready:
			if !ok {
				return 0, net.ErrClosed
			}
			err := f.err
			if err == nil && (len(bufs) == 0 || len(sizes) == 0 || len(eps) == 0 || f.size > len(bufs[0])) {
				p.d.badWire.Add(1)
				f.ep = nil
				p.free <- f
				continue
			}
			if err == nil {
				sizes[0] = copy(bufs[0], f.data[:f.size])
				eps[0] = f.ep
				p.d.relayTaken.Add(1)
			}
			f.ep, f.err = nil, nil
			p.free <- f
			if err != nil {
				return 0, err
			}
			return 1, nil
		}
	}
}
