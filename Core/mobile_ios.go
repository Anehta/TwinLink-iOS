// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
	nb "github.com/netbirdio/netbird/client/ios/NetBirdSDK"
	"github.com/netbirdio/wireguard-go/device"
	"github.com/sirupsen/logrus"
)

func init() {
	logrus.SetOutput(io.Discard)
	runtime.GOMAXPROCS(2)
	debug.SetMemoryLimit(31 << 20)
	configureMobileWireGuard()
	wgbackend.CreateTUNFromFile = func(f *os.File, _ int) (wgbackend.TUN, error) {
		if c := current.Load(); c != nil && !c.bad() {
			return c.router.newTun(f)
		}
		return nil, os.ErrClosed
	}
	build := wgbackend.NewDevice
	wgbackend.NewDevice = func(t wgbackend.TUN, b wgbackend.Bind, l *device.Logger) *wgbackend.Device {
		if c := current.Load(); c != nil && !c.bad() {
			b = measuredBind(b, &c.router.diag)
		}
		return build(t, b, l)
	}
	logrus.AddHook(statusHook{active: func() *diagnostics {
		if c := current.Load(); c != nil {
			return &c.router.diag
		}
		return nil
	}})
}

type fields map[string]any
type Request struct {
	Op         string   `json:"op"`
	Settings   Settings `json:"settings"`
	Identity   string   `json:"identity"`
	Device     string   `json:"device"`
	Management string   `json:"management"`
	Key        string   `json:"key"`
	Method     string   `json:"method"`
	Directory  string   `json:"directory"`
	Version    string   `json:"version"`
	Available  bool     `json:"available"`
	Changed    bool     `json:"changed"`
}

type engine struct {
	mu       sync.Mutex
	router   *Router
	client   *nb.Client
	internet *internet
	v4, v6   string
	extra    map[string]bool
	finished chan struct{}
	abort    chan struct{}
	halt     sync.Once
	invalid  atomic.Bool
	probing  atomic.Bool
}

var current atomic.Pointer[engine]
var control sync.Mutex
var activePackets atomic.Pointer[Router]

func (c *engine) OnConnected()                    {}
func (c *engine) OnDisconnected()                 {}
func (c *engine) OnConnecting()                   {}
func (c *engine) OnDisconnecting()                {}
func (c *engine) OnAddressChanged(string, string) {}
func (c *engine) OnPeersListChanged(int)          {}
func (c *engine) OnStateChanged(state int) {
	switch state {
	case nb.ClientStateConnected:
		c.router.diag.event(eventReady)
	case nb.ClientStateConnecting:
		c.router.diag.event(eventConnecting)
	case nb.ClientStateNoNetwork:
		c.router.diag.event(eventNoNetwork)
	default:
		c.router.diag.event(eventOffline)
	}
	c.router.ready.Store(state == nb.ClientStateConnected && !c.invalid.Load() && !c.router.closed.Load())
}
func (c *engine) ApplyDns(string) {} // The one local resolver owns both DNS families.
func (c *engine) rebuildLocked() {
	if c.v4 == "" {
		return
	}
	extra := make([]string, 0, len(c.extra))
	for k := range c.extra {
		extra = append(extra, k)
	}
	if c.router.Configure(c.v4, c.v6, extra) != nil {
		c.invalid.Store(true)
		c.router.ready.Store(false)
	}
}
func (c *engine) SetInterfaceIP(v4, v6 string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.v4 != "" && (c.v4 != v4 || c.v6 != v6) {
		// Do not keep the old virtual interface after re-addressing.
		c.invalid.Store(true)
		c.router.ready.Store(false)
		return
	}
	c.v4, c.v6 = v4, v6
	c.router.diag.event(eventRouteChange)
	c.rebuildLocked()
}
func (c *engine) OnNetworkChanged(csv string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Remember previously advertised routes until teardown. Losing a subnet
	// should not silently hand its traffic to a subscription proxy.
	for _, s := range strings.Split(csv, ",") {
		p, e := netip.ParsePrefix(strings.TrimSpace(s))
		if e != nil || p.Bits() < 2 || p.Overlaps(fakeRange) || p.Overlaps(dnsV6Range) || p.Addr().IsUnspecified() {
			continue
		}
		if len(c.extra) > 2048 {
			c.invalid.Store(true)
			c.router.ready.Store(false)
			return
		}
		c.extra[p.Masked().String()] = true
	}
	c.rebuildLocked()
}
func (c *engine) addresses() (string, string) { c.mu.Lock(); defer c.mu.Unlock(); return c.v4, c.v6 }
func address(s string) string {
	if p, e := netip.ParsePrefix(s); e == nil {
		return p.Addr().String()
	}
	if a, e := netip.ParseAddr(s); e == nil {
		return a.String()
	}
	return ""
}
func (c *engine) hostMap() (HostTable, string) {
	d := c.client.GetStatusDetails()
	h := HostTable{}
	_, suffix, _ := strings.Cut(strings.Trim(d.GetFQDN(), "."), ".")
	for i := 0; i < d.Size(); i++ {
		p := d.Get(i)
		if p == nil {
			continue
		}
		c.flows(p)
		name := strings.ToLower(strings.Trim(p.FQDN, "."))
		if name == "" || strings.ContainsAny(name, "+/* \r\n") {
			continue
		}
		if suffix == "" {
			_, suffix, _ = strings.Cut(name, ".")
		}
		for _, s := range []string{p.IP, p.IPv6} {
			if ip := address(s); ip != "" {
				h[name] = append(h[name], ip)
			}
		}
	}
	return h, strings.ToLower(suffix)
}
func (c *engine) shutdown() {
	c.halt.Do(func() {
		close(c.abort)
		activePackets.CompareAndSwap(c.router, nil)
		c.router.ready.Store(false)
		c.client.StopWithoutWait()
		c.router.Close()
	})
}
func (c *engine) dispose() {
	c.shutdown()
	if c.internet != nil {
		c.internet.close()
	}
	c.client.StopWithoutWait()
	select {
	case <-c.finished:
	case <-time.After(2 * time.Second):
		// SDK constructors use the current router. Do not expose another
		// generation until this client can no longer create devices.
		go func() { <-c.finished; current.CompareAndSwap(c, nil) }()
		return
	}
	current.CompareAndSwap(c, nil)
}
func (c *engine) bad() bool {
	if c.invalid.Load() {
		return true
	}
	select {
	case <-c.finished:
		return true
	case <-c.abort:
		return true
	default:
		return false
	}
}
func start(q Request) (result fields, problem error) {
	control.Lock()
	defer control.Unlock()
	if current.Load() != nil {
		return nil, errors.New("已有连接，请先断开")
	}
	if q.Identity == "" || !filepath.IsAbs(q.Directory) {
		return nil, errors.New("请先登录 NetBird")
	}
	if e := os.MkdirAll(q.Directory, 0700); e != nil {
		return nil, errors.New("VPN 缓存不可写")
	}
	if _, e := newPolicy("100.64.0.1/32", "", q.Settings.PrivateRoutes); e != nil {
		return nil, e
	}
	router, e := NewRouter()
	if e != nil {
		return nil, errors.New("无法初始化数据通道")
	}
	c := &engine{router: router, finished: make(chan struct{}), abort: make(chan struct{}), extra: map[string]bool{}}
	for _, v := range q.Settings.PrivateRoutes {
		c.extra[v] = true
	}
	c.client = nb.NewClient("", filepath.Join(q.Directory, "state.json"), q.Directory, "", q.Device, q.Version, "iOS", c, c)
	if c.client.SetConfigFromJSON(q.Identity) != nil {
		router.Close()
		return nil, errors.New("请重新登录 NetBird")
	}
	c.client.SetConnectionListener(c)
	router.diag.event(eventStart)
	current.Store(c)
	defer func() {
		if result == nil {
			c.dispose()
		}
	}()
	fd := int32(router.peer.Fd())
	go func() {
		defer close(c.finished)
		_ = c.client.Run(fd, "twinlink0", nb.NewEnvList())
		c.router.diag.event(eventTunnelEnded)
		router.ready.Store(false)
	}()
	deadline := time.NewTimer(28 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(120 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-c.abort:
			return nil, errors.New("连接已取消")
		case <-c.finished:
			return nil, errors.New("NetBird 已退出，请检查服务器或重新登录")
		case <-deadline.C:
			return nil, errors.New("连接超时，请检查 NetBird 管理服务和信令服务")
		case <-tick.C:
			if c.invalid.Load() {
				return nil, errors.New("私网路由冲突或地址已变更，请重新连接")
			}
			v4, v6 := c.addresses()
			if v4 == "" || !router.ready.Load() {
				continue
			}
			h, suffix := c.hostMap()
			c.internet, e = startInternet(router, q.Settings, h, suffix, filepath.Join(q.Directory, "mihomo"))
			if e != nil {
				return nil, e
			}
			if c.bad() {
				return nil, errors.New("启动期间网络已变更，请重新连接")
			}
			activePackets.Store(router)
			router.sample()
			return fields{"ip": address(v4), "ipv6": address(v6), "routes": interfaceRoutes(v4, v6)}, nil
		}
	}
}

func stop() {
	c := current.Load()
	if c != nil {
		c.shutdown()
	}
	control.Lock()
	defer control.Unlock()
	if c != nil && current.Load() == c {
		c.dispose()
	}
}
func (c *engine) flows(p *nb.PeerInfo) (tx, rx uint64) {
	for _, s := range []string{p.IP, p.IPv6} {
		if ip, err := netip.ParseAddr(address(s)); err == nil {
			if flow := c.router.peers.track(ip); flow != nil {
				tx += flow.sent.Load()
				rx += flow.received.Load()
			}
		}
	}
	return
}

func (c *engine) samplePeers() (peers []fields, fresh bool) {
	fresh = c.client.RefreshWireGuardStats() == nil
	d := c.client.GetStatusDetails()
	peers = make([]fields, 0, min(d.Size(), 200))
	for i := 0; i < d.Size() && i < 200; i++ {
		if p := d.Get(i); p != nil {
			peer := fields{"name": strings.TrimSuffix(p.FQDN, "."), "ip": address(p.IP), "state": strings.ToLower(p.ConnStatus), "relayed": p.Relayed}
			peer["appTx"], peer["appRx"] = c.flows(p)
			if fresh {
				peer["wgRx"] = p.BytesRx
				peer["wgTx"] = p.BytesTx
				if at, ok := handshakeUnix(p.LastWireguardHandshake); ok {
					peer["lastHandshake"] = at
				}
			}
			peers = append(peers, peer)
		}
	}
	// Keep the anonymous P numbers consistent between onscreen refreshes.
	sort.SliceStable(peers, func(i, j int) bool { return peers[i]["ip"].(string) < peers[j]["ip"].(string) })
	return
}

func statistics() fields {
	c := current.Load()
	if c == nil || c.bad() {
		return fields{"ended": true}
	}
	r := c.router
	v4, _ := c.addresses()
	reply := fields{"online": r.ready.Load(), "ip": address(v4), "meshTx": r.meshTX.Load(), "meshRx": r.meshRX.Load(), "internetTx": r.internetTX.Load(), "rx": r.rx.Load(), "dropped": r.losses()}
	// A stalled SDK lock must not hide the very counters needed to diagnose it.
	// At most one refresh may be outstanding, including after the UI times out.
	var peers []fields
	var fresh bool
	if c.probing.CompareAndSwap(false, true) {
		type result struct {
			peers []fields
			fresh bool
		}
		done := make(chan result, 1)
		go func() {
			defer c.probing.Store(false)
			defer func() {
				if recover() != nil {
					done <- result{}
				}
			}()
			items, ok := c.samplePeers()
			done <- result{items, ok}
		}()
		select {
		case status := <-done:
			peers, fresh = status.peers, status.fresh
			if !fresh {
				r.diag.event(eventRefreshError)
			}
		case <-time.After(900 * time.Millisecond):
			r.diag.event(eventStatsBusy)
		}
	}
	if !fresh {
		r.diag.refreshErrors.Add(1)
	}
	reply["peers"] = peers
	reply["fresh"] = fresh
	reply["diagnostics"] = r.report()
	return reply
}

func request(q Request) (fields, error) {
	switch q.Op {
	case "inspect":
		v, e := Inspect(q.Settings.YAML)
		return fields{"summary": v}, e
	case "validate":
		if _, e := newPolicy("100.64.0.1/32", "", q.Settings.PrivateRoutes); e != nil {
			return nil, e
		}
		_, e := prepare(q.Settings, nil, "")
		return fields{}, e
	case "login":
		return beginLogin(q)
	case "status":
		return pollLogin(false)
	case "cancel":
		return pollLogin(true)
	case "start":
		return start(q)
	case "stop":
		stop()
		return fields{}, nil
	case "stats":
		return statistics(), nil
	case "alive":
		c := current.Load()
		if c == nil || c.bad() {
			return fields{"ended": true}, nil
		}
		c.router.sample()
		return fields{"ended": false}, nil
	case "network":
		if c := current.Load(); c != nil && !c.bad() {
			if !q.Available {
				c.router.diag.event(eventPathDown)
			} else if q.Changed {
				c.router.diag.event(eventPathChange)
			} else {
				c.router.diag.event(eventPathUp)
			}
			c.client.SetNetworkAvailable(q.Available)
			if q.Available && q.Changed {
				c.client.NotifyNetworkChange()
			}
		}
		return fields{}, nil
	}
	return nil, errors.New("未知请求")
}
func Call(raw string) (reply string) {
	defer func() {
		if recover() != nil {
			reply = `{"error":"网络核心处理失败，请检查配置"}`
		}
	}()
	var q Request
	if json.Unmarshal([]byte(raw), &q) != nil {
		return `{"error":"请求格式错误"}`
	}
	fieldsOut, e := request(q)
	if e != nil {
		fieldsOut = fields{"error": e.Error()}
	}
	b, _ := json.Marshal(fieldsOut)
	return string(b)
}
func SendPacket(buf []byte) {
	if r := activePackets.Load(); r != nil {
		r.Send(buf)
	}
}
func ReadPacket(buf []byte) (int, bool) {
	if r := activePackets.Load(); r != nil {
		return r.readFrame(buf)
	}
	return 0, false
}
func RejectPacket(private bool) {
	if r := activePackets.Load(); r != nil {
		r.systemRejected(private)
	}
}
