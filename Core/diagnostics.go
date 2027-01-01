// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

const traceCount = 60
const eventCount = 48
const trackedPeers = 256

// Diagnostic storage is numbers only. Never put an SDK message, a peer
// identifier, endpoint, traffic content or subscription in the ring.
// Only addresses already present in NetBird's peer list are indexed. The
// address-to-counter map stays in the running router, outside the export.
type peerFlow struct{ sent, received atomic.Uint64 }
type peerIndex struct {
	mu    sync.RWMutex
	flows map[netip.Addr]*peerFlow
}

func (p *peerIndex) track(ip netip.Addr) *peerFlow {
	if !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry := p.flows[ip]; entry != nil {
		return entry
	}
	if len(p.flows) >= 2*trackedPeers {
		return nil
	}
	if p.flows == nil {
		p.flows = make(map[netip.Addr]*peerFlow)
	}
	entry := &peerFlow{}
	p.flows[ip] = entry
	return entry
}

func (p *peerIndex) count(ip netip.Addr, outbound bool) {
	p.mu.RLock()
	flow := p.flows[ip.Unmap()]
	p.mu.RUnlock()
	if flow != nil {
		if outbound {
			flow.sent.Add(1)
		} else {
			flow.received.Add(1)
		}
	}
}

type diagnostics struct {
	start                                                                                    time.Time
	systemIn, privateIn, notReady, policyDrop, sourceMismatch, tooLarge                      atomic.Uint64
	tunOpen, tunClose, tunRead, tunWrite, invalidReturn, toSystem, rejected, privateRejected atomic.Uint64
	wireOut, relayIn, relayTaken, relayFull, directIn, badWire, readErrors, sendErrors       atomic.Uint64
	bindOpens, bindErrors, handshakes, timeouts, relayErrors, refreshErrors                  atomic.Uint64
	mu                                                                                       sync.Mutex
	events                                                                                   [][2]uint64
	samples                                                                                  []map[string]uint64
}

const (
	eventStart uint64 = iota + 1
	eventReady
	eventConnecting
	eventOffline
	eventNoNetwork
	eventPathChange
	eventPathDown
	eventPathUp
	eventRelay
	eventHandshake
	eventTimeout
	eventRelayError
	eventRefreshError
	eventStatsBusy
	eventTunnelEnded
	eventRouteChange
)

func (d *diagnostics) age() uint64 { return uint64(time.Since(d.start) / time.Second) }
func (d *diagnostics) event(code uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.events) >= eventCount {
		d.events = append(d.events[:0], d.events[1:]...)
	}
	d.events = append(d.events, [2]uint64{d.age(), code})
}

// Keep a fixed allowlist of SDK event types. The log output remains discarded.
type statusHook struct{ active func() *diagnostics }

func (h statusHook) Levels() []logrus.Level {
	return []logrus.Level{logrus.InfoLevel, logrus.WarnLevel, logrus.ErrorLevel}
}
func (h statusHook) Fire(e *logrus.Entry) error {
	d := h.active()
	if d == nil {
		return nil
	}
	switch {
	case strings.HasPrefix(e.Message, "WireGuard handshake timeout detected"):
		d.timeouts.Add(1)
		d.event(eventTimeout)
	case strings.HasPrefix(e.Message, "first wg handshake detected within"):
		d.handshakes.Add(1)
		d.event(eventHandshake)
	case strings.HasPrefix(e.Message, "start to communicate with peer via relay"):
		d.event(eventRelay)
	case strings.HasPrefix(e.Message, "failed to read from remote conn"):
		d.relayErrors.Add(1)
		d.event(eventRelayError)
	}
	return nil
}

type phoneReport struct {
	Counts  map[string]uint64   `json:"counts"`
	Samples []map[string]uint64 `json:"samples"`
	Events  [][2]uint64         `json:"events"`
}

func (r *Router) point() map[string]uint64 {
	d := &r.diag
	p := map[string]uint64{
		"t": d.age(), "ok": 0, "in": d.privateIn.Load(), "take": d.tunRead.Load(), "tx": d.wireOut.Load(),
		"relay": d.relayIn.Load(), "wg": d.relayTaken.Load(), "udp": d.directIn.Load(),
		"out": d.tunWrite.Load(), "ios": d.toSystem.Load(), "lost": r.losses(), "timeouts": d.timeouts.Load(),
		"qIn": uint64(len(r.mesh.packets)), "qOut": uint64(len(r.returned.packets)),
	}
	if r.ready.Load() {
		p["ok"] = 1
	}
	return p
}

// Called by the extension's existing liveness check, including while Safari
// is foregrounded. Sampling never polls the network or takes an SDK lock.
func (r *Router) sample() {
	d := &r.diag
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.samples) >= traceCount {
		d.samples = append(d.samples[:0], d.samples[1:]...)
	}
	d.samples = append(d.samples, r.point())
}

func (r *Router) report() phoneReport {
	d := &r.diag
	c := r.point()
	c["format"] = 1
	c["system"] = d.systemIn.Load()
	c["policy"] = d.policyDrop.Load()
	c["blocked"] = d.notReady.Load()
	c["source"] = d.sourceMismatch.Load()
	c["oversize"] = d.tooLarge.Load()
	c["badReturn"] = d.invalidReturn.Load()
	c["tunOpen"] = d.tunOpen.Load()
	c["tunClose"] = d.tunClose.Load()
	c["reject"] = d.rejected.Load()
	c["privateReject"] = d.privateRejected.Load()
	c["fullIn"] = r.mesh.lost.Load()
	c["fullOut"] = r.returned.lost.Load()
	c["fullProxy"] = r.proxy.rx.lost.Load() + r.proxy.tx.lost.Load()
	c["capacity"] = uint64(cap(r.mesh.packets))
	c["relayCap"] = relaySlots
	c["poolLimit"] = mobilePoolLimit
	c["pressure"] = d.relayFull.Load()
	c["wireInvalid"] = d.badWire.Load()
	c["writeErr"] = d.sendErrors.Load()
	c["readErr"] = d.readErrors.Load()
	c["bindOpen"] = d.bindOpens.Load()
	c["bindErr"] = d.bindErrors.Load()
	c["firstWG"] = d.handshakes.Load()
	c["relayErr"] = d.relayErrors.Load()
	c["statsErr"] = d.refreshErrors.Load()
	d.mu.Lock()
	defer d.mu.Unlock()
	return phoneReport{Counts: c, Samples: append([]map[string]uint64{}, d.samples...), Events: append([][2]uint64{}, d.events...)}
}
