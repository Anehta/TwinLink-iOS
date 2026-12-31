// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestSubscriptionBoundary(t *testing.T) {
	const raw = `
mixed-port: 8080
allow-lan: true
external-controller: localhost:9999
tun: {enable: true}
hosts: {my-device.test: 192.0.2.19}
proxies:
  - &base {name: Alpha, type: anytls, server: node.test, port: 443, password: example, sni: node.test, udp: true}
  - {<<: *base, name: Beta, skip-cert-verify: true}
proxy-groups:
  - {name: Select, type: select, proxies: [Alpha, Beta]}
rules: [ "MATCH,Select" ]
dns: {listen: localhost:15353}
`
	view, e := Inspect(raw)
	if e != nil || view.AnyTLS != 2 || view.Rules != 1 || len(view.Groups) != 1 || !view.Nodes[1].Unverified {
		t.Fatalf("invalid preview: %v", e)
	}
	preview, _ := json.Marshal(view)
	if strings.Contains(string(preview), "example") || strings.Contains(string(preview), "node.test") {
		t.Fatal("preview revealed credentials or server")
	}
	b, e := prepare(Settings{Mode: "node", Node: "Alpha", YAML: raw}, nil, "office.test")
	if e != nil {
		t.Fatal(e)
	}
	var cfg YAMLMap
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("invalid config")
	}
	if cfg["mixed-port"] != nil || cfg["external-controller"] != nil || cfg["tun"] != nil || cfg["allow-lan"] != false || cfg["hosts"] != nil || cfg["dns"].(YAMLMap)["listen"] != "" {
		t.Fatal("local settings escaped the subscription filter")
	}
	n := cfg["proxies"].([]any)
	if len(n) != 1 || n[0].(YAMLMap)["sni"] != "node.test" || n[0].(YAMLMap)["udp"] != true || cfg["rules"].([]any)[0] != "MATCH,Alpha" {
		t.Fatal("node options missing")
	}
	b, e = prepare(Settings{Mode: "rules", YAML: raw}, HostTable{}, "")
	if e != nil || !strings.Contains(string(b), "MATCH,Select") {
		t.Fatal("rules missing")
	}
	for _, bad := range []string{"", "proxies: []", "proxies: [{name: x, type: anytls}]", strings.Repeat("a", MaxSubscription+1)} {
		if _, e := Inspect(bad); e == nil {
			t.Fatal("unsafe profile accepted")
		}
	}
	for _, bad := range []string{
		strings.Replace(raw, "udp: true", "certificate: /tmp/private", 1),
		strings.Replace(raw, "udp: true", "plugin-opts: {Private_Key: local-file}", 1),
		strings.Replace(raw, "type: anytls", "type: ssh", 1),
		strings.Replace(raw, "udp: true", "dialer-proxy: Alpha", 1),
		strings.Replace(raw, "server: node.test", "server: 127.0.0.1", 1),
		strings.Replace(raw, "port: 443", "port: 70000", 1),
	} {
		if _, e := prepare(Settings{Mode: "node", YAML: bad, Node: "Alpha"}, nil, ""); e == nil {
			t.Fatal("unsafe node accepted")
		}
	}
	withProvider := raw + "rule-providers:\n  remote: {type: http, behavior: classical, url: https://rules.example.invalid/set, Path: bad-local-file, Header: {X-Test: [test-value]}}\n"
	b, e = prepare(Settings{Mode: "rules", YAML: withProvider}, HostTable{}, "")
	if e != nil || strings.Contains(string(b), "bad-local-file") || strings.Contains(string(b), "test-value") || !strings.Contains(string(b), "./rules/rule-0.dat") {
		t.Fatal("provider was not isolated")
	}
	mixed, e := Inspect(strings.Replace(raw, "skip-cert-verify", "Skip_Cert_Verify", 1))
	if e != nil || !mixed.Nodes[1].Unverified {
		t.Fatal("missing certificate warning")
	}
}

func TestRouterFailsClosedOnReconnect(t *testing.T) {
	r, e := NewRouter()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	private := packet("100.82.7.22")
	r.Send(private)
	if e = r.Configure("100.82.7.2/16", "", nil); e != nil {
		t.Fatal(e)
	}
	r.Send(private)
	r.ready.Store(true)
	r.Send(private)
	r.ready.Store(false)
	r.Send(private)
	if r.internetTX.Load() != 0 || len(r.proxy.rx.packets) != 0 || r.dropped.Load() < 3 {
		t.Fatal("private packet leaked into internet queue")
	}
	r.Send(packet("203.0.113.8"))
	if len(r.proxy.rx.packets) != 1 {
		t.Fatal("unrelated destination unusable during reconnect")
	}
	r.Close()
	r.Close()
	if n := r.Receive(make([]byte, 2048)); n != 0 {
		t.Fatal("reader did not stop")
	}
}

func packet(ip string) []byte {
	a := netip.MustParseAddr(ip)
	if a.Is4() {
		p := make([]byte, 20)
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], 20)
		copy(p[16:], a.AsSlice())
		return p
	}
	p := make([]byte, 40)
	p[0] = 0x60
	copy(p[24:], a.AsSlice())
	return p
}

func TestPrivateNetworkTakesPrecedence(t *testing.T) {
	p, e := newPolicy("100.82.7.2/16", "fd14:1111::1/64", []string{"192.0.2.0/24"})
	if e != nil {
		t.Fatal(e)
	}
	for _, ip := range []string{"100.82.7.3", "fd14:1111::100", "192.0.2.34", "::ffff:100.82.7.3"} {
		if p.pick(packet(ip), true) != Mesh || p.pick(packet(ip), false) != Drop {
			t.Fatal("private address escaped")
		}
	}
	for _, ip := range []string{"203.0.113.8", "2001:db8::8", DNS4, DNS6} {
		if p.pick(packet(ip), true) != Internet {
			t.Fatal("internet path blocked")
		}
	}
	for _, ip := range []string{"100.83.7.3", "127.0.0.1", "::1", "ff02::1", "169.254.2.4"} {
		if p.pick(packet(ip), true) != Drop {
			t.Fatal("stale or invalid destination escaped")
		}
	}
	for _, bad := range [][]byte{nil, {0x50}, packet("203.0.113.5")[:19], append(packet("::2"), 1)} {
		if p.pick(bad, true) != Drop {
			t.Fatal("invalid packet accepted")
		}
	}
	for _, route := range []string{"0.0.0.0/0", "::/0", "198.18.0.1/16", "bad"} {
		if _, e := newPolicy("100.82.7.2/16", "", []string{route}); e == nil {
			t.Fatal("unsafe route accepted")
		}
	}
}
