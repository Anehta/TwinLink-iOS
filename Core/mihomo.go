// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener/sing"
	st "github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
	tun "github.com/metacubex/sing-tun"
)

// Mihomo has process-global resolver and tunnel state. The Network Extension
// owns one engine; the settings app only inspects the YAML.
type internet struct {
	cancel  context.CancelFunc
	stack   tun.Stack
	device  *proxyTun
	proxies map[string]C.Proxy
	once    sync.Once
}

// Explicitly release adapters before the next start. Otherwise a Go finalizer
// may log a closed connection while the next engine is setting its log level.
func closeAdapters(proxies map[string]C.Proxy) {
	for _, proxy := range proxies {
		if proxy != nil {
			_ = proxy.Close()
		}
	}
}

func startInternet(router *Router, settings Settings, hosts HostTable, suffix, dir string) (*internet, error) {
	cfg, e := prepare(settings, hosts, suffix)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, errors.New("无法创建代理缓存")
	}
	C.SetHomeDir(dir)
	log.SetLevel(log.SILENT)
	conf, e := executor.ParseWithBytes(cfg)
	if e != nil {
		return nil, errors.New("Mihomo 拒绝了配置，请检查节点类型、证书及分流规则，或改选单个节点")
	}
	initialized := false
	defer func() {
		if !initialized {
			closeAdapters(conf.Proxies)
		}
	}()
	if settings.Mode == "rules" {
		for k, v := range settings.Selection {
			p, ok := conf.Proxies[k]
			if !ok {
				continue
			}
			if group, ok := p.Adapter().(outboundgroup.SelectAble); ok {
				if group.Set(v) != nil {
					return nil, errors.New("策略组选择已失效，请重新选择")
				}
			}
		}
	}
	executor.ApplyConfig(conf, true)
	h, e := sing.NewListenerHandler(sing.ListenerConfig{Tunnel: tunnel.Tunnel, Type: C.TUN})
	if e != nil {
		return nil, errors.New("无法初始化分流处理器")
	}
	ctx, cancel := context.WithCancel(context.Background())
	v4 := []netip.Prefix{netip.MustParsePrefix("198.18.0.1/16")}
	v6 := []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/64")}
	handler := &st.ListenerHandler{ListenerHandler: h, Inet4Address: v4, Inet6Address: v6,
		DnsAddrPorts: []netip.AddrPort{netip.MustParseAddrPort(DNS4 + ":53"), netip.MustParseAddrPort("[" + DNS6 + "]:53")}}
	stack, e := tun.NewStack("mips", tun.StackOptions{
		Context: ctx, Tun: router.proxy, Handler: handler, Logger: log.SingLogger, UDPTimeout: 2 * time.Minute,
		ICMPTimeout: 10 * time.Second, TunOptions: tun.Options{MTU: MTU, Inet4Address: v4, Inet6Address: v6, Name: "TwinLink"},
	})
	if e != nil {
		cancel()
		return nil, errors.New("无法建立用户态网络栈")
	}
	if e = stack.Start(); e != nil {
		cancel()
		_ = stack.Close()
		return nil, errors.New("无法启动用户态网络栈")
	}
	initialized = true
	return &internet{stack: stack, cancel: cancel, device: router.proxy, proxies: conf.Proxies}, nil
}
func (c *internet) close() {
	c.once.Do(func() {
		c.cancel()
		_ = c.device.Close()
		_ = c.stack.Close()
		closeAdapters(c.proxies)
		executor.Shutdown()
	})
}
