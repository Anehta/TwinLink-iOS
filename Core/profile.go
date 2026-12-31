// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const MaxSubscription = 4 << 20
const DNS4 = "198.18.0.2"
const DNS6 = "fdfe:dcba:9876::2"
const MTU = 1280

type Settings struct {
	YAML          string            `json:"yaml"`
	Mode          string            `json:"mode"` // node, rules, direct
	Node          string            `json:"node"`
	Selection     map[string]string `json:"selection"`
	PrivateRoutes []string          `json:"privateRoutes"`
}

type Node struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Unverified bool   `json:"unverified"`
}
type Group struct {
	Name    string   `json:"name"`
	Choices []string `json:"choices"`
}
type Summary struct {
	Nodes     []Node  `json:"nodes"`
	Groups    []Group `json:"groups"`
	Rules     int     `json:"rules"`
	AnyTLS    int     `json:"anytls"`
	RuleError string  `json:"ruleError"`
}
type YAMLMap = map[string]any
type profile struct {
	Nodes          []YAMLMap `yaml:"proxies"`
	Groups         []YAMLMap `yaml:"proxy-groups"`
	Rules          []string  `yaml:"rules"`
	RuleProviders  YAMLMap   `yaml:"rule-providers"`
	ProxyProviders YAMLMap   `yaml:"proxy-providers"`
	Subrules       YAMLMap   `yaml:"sub-rules"`
	DNS            YAMLMap   `yaml:"dns"`
	Fingerprint    string    `yaml:"global-client-fingerprint"`
}

func str(v any) string { s, _ := v.(string); return s }
func yes(v any) bool   { return strings.EqualFold(fmt.Sprint(v), "true") || fmt.Sprint(v) == "1" }
func inspect(raw string) (*profile, Summary, error) {
	view := Summary{Nodes: []Node{}, Groups: []Group{}}
	if len(raw) == 0 || len(raw) > MaxSubscription || !utf8.ValidString(raw) {
		return nil, view, errors.New("订阅必须为 4 MiB 以内的 UTF-8 YAML")
	}
	var p profile
	if yaml.Unmarshal([]byte(raw), &p) != nil {
		return nil, view, errors.New("无法解析 Clash YAML，请检查链接返回的格式")
	}
	if len(p.Nodes) == 0 {
		return nil, view, errors.New("订阅没有内联 proxies 节点，请选择 Clash Meta 完整订阅")
	}
	if len(p.Nodes) > 2048 || len(p.Rules) > 65000 {
		return nil, view, errors.New("配置过大，请在订阅中精简节点或规则")
	}
	used := map[string]bool{"DIRECT": true, "REJECT": true, "PASS": true, "GLOBAL": true, "REJECT-DROP": true, "COMPATIBLE": true}
	for i, n := range p.Nodes {
		name := str(n["name"])
		kind := strings.ToLower(str(n["type"]))
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\n\r\x00") || kind == "" || used[name] {
			return nil, view, fmt.Errorf("第 %d 个节点的名称或类型无效，或名称重复", i+1)
		}
		used[name] = true
		n["type"] = kind
		if kind == "anytls" {
			if str(n["server"]) == "" || n["port"] == nil || n["password"] == nil || fmt.Sprint(n["password"]) == "" {
				return nil, view, fmt.Errorf("第 %d 个 AnyTLS 节点缺少服务器、端口或密码", i+1)
			}
			view.AnyTLS++
		}
		view.Nodes = append(view.Nodes, Node{name, kind, yes(n["skip-cert-verify"])})
	}
	view.Rules = len(p.Rules)
	if len(p.Rules) == 0 {
		view.RuleError = "订阅没有规则，可直接选择节点"
	}
	if len(p.ProxyProviders) != 0 {
		view.RuleError = "订阅引用了外部节点提供者，请使用内联订阅或单节点模式"
	}
	for _, g := range p.Groups {
		if str(g["type"]) != "select" {
			continue
		}
		a, _ := g["proxies"].([]any)
		grp := Group{Name: str(g["name"]), Choices: []string{}}
		for _, v := range a {
			if s := str(v); s != "" {
				grp.Choices = append(grp.Choices, s)
			}
		}
		if len(grp.Choices) > 0 {
			view.Groups = append(view.Groups, grp)
		}
	}
	for _, v := range p.RuleProviders {
		m, _ := v.(YAMLMap)
		if str(m["type"]) != "inline" && !(str(m["type"]) == "http" && httpsURL(str(m["url"]))) {
			view.RuleError = "规则集须为内联或 HTTPS 资源，请改选单节点模式"
		}
	}
	return &p, view, nil
}

func Inspect(raw string) (Summary, error) { _, v, e := inspect(raw); return v, e }
func httpsURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}
func safeNode(n YAMLMap) error {
	for _, key := range []string{"certificate", "private-key", "ca", "ca-str", "client-cert", "client-key", "routing-mark", "interface-name", "iptable", "external-controller"} {
		if _, ok := n[key]; ok {
			return fmt.Errorf("节点包含本地敏感选项 %s，请使用普通客户端订阅", key)
		}
	}
	switch str(n["type"]) {
	case "direct", "reject", "pass", "dns", "ssh", "wireguard", "tailscale", "relay", "tor", "script":
		return errors.New("该节点类型不适用于此客户端")
	}
	if ip, err := netip.ParseAddr(strings.Trim(str(n["server"]), "[]")); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			return errors.New("订阅节点包含无效的本机或链路地址")
		}
	}
	return nil
}

type HostTable map[string][]string

// Construct a new allowlisted document. The remote provider never controls listeners,
// system tunnels, controller endpoints, TLS trust anchors or filesystem paths.
func prepare(s Settings, hosts HostTable, suffix string) ([]byte, error) {
	dns := YAMLMap{"enable": true, "ipv6": true, "listen": "", "enhanced-mode": "fake-ip",
		"fake-ip-range": "198.18.0.1/16", "default-nameserver": []string{"1.1.1.1", "223.5.5.5"},
		"nameserver": []string{"https://1.1.1.1/dns-query", "https://dns.alidns.com/dns-query"},
		"use-hosts":  true, "use-system-hosts": false, "fake-ip-filter-mode": "blacklist"}
	cfg := YAMLMap{"mode": "rule", "log-level": "silent", "ipv6": true, "allow-lan": false,
		"find-process-mode": "off", "tcp-concurrent": true, "dns": dns, "hosts": hosts,
		"profile": YAMLMap{"store-selected": false, "store-fake-ip": false}, "geodata-loader": "memconservative",
		"rules": []string{"MATCH,DIRECT"}}
	domains := []string{"+.netbird.selfhosted", "+.netbird.cloud"}
	if suffix != "" {
		domains = append(domains, "+."+strings.Trim(suffix, "."))
	}
	privateDns := YAMLMap{}
	for _, v := range domains {
		privateDns[v] = []string{"rcode://name_error"}
	}
	dns["fake-ip-filter"] = domains
	dns["nameserver-policy"] = privateDns
	if s.Mode == "direct" {
		return json.Marshal(cfg)
	}
	p, v, e := inspect(s.YAML)
	if e != nil {
		return nil, e
	}
	if p.Fingerprint != "" {
		cfg["global-client-fingerprint"] = p.Fingerprint
	}
	// Keep upstream resolvers but never accept a DNS listening address or an override for NetBird.
	for _, k := range []string{"nameserver", "default-nameserver", "proxy-server-nameserver", "direct-nameserver"} {
		a, ok := p.DNS[k].([]any)
		if !ok || len(a) == 0 {
			continue
		}
		clean := []string{}
		for _, val := range a {
			addr := str(val)
			if httpsURL(addr) || strings.HasPrefix(addr, "tls://") || strings.HasPrefix(addr, "quic://") {
				clean = append(clean, addr)
			} else if ip, err := netip.ParseAddr(addr); err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				clean = append(clean, addr)
			}
		}
		if len(clean) > 0 {
			dns[k] = clean
		}
	}
	switch s.Mode {
	case "node":
		byName := map[string]YAMLMap{}
		for _, n := range p.Nodes {
			byName[str(n["name"])] = n
		}
		chain := []YAMLMap{}
		seen := map[string]bool{}
		for name := s.Node; name != ""; {
			n, ok := byName[name]
			if !ok || seen[name] {
				return nil, errors.New("节点已失效或代理链不完整，请重新选择")
			}
			if err := safeNode(n); err != nil {
				return nil, err
			}
			seen[name] = true
			chain = append(chain, n)
			name = str(n["dialer-proxy"])
		}
		if len(chain) == 0 || strings.Contains(s.Node, ",") {
			return nil, errors.New("请选择名称中不含英文逗号的节点")
		}
		cfg["proxies"] = chain
		cfg["rules"] = []string{"MATCH," + s.Node}
	case "rules":
		if v.RuleError != "" {
			return nil, errors.New(v.RuleError)
		}
		for _, n := range p.Nodes {
			if err := safeNode(n); err != nil {
				return nil, err
			}
		}
		cfg["proxies"] = p.Nodes
		cfg["proxy-groups"] = p.Groups
		cfg["rules"] = p.Rules
		if len(p.Subrules) > 0 {
			cfg["sub-rules"] = p.Subrules
		}
		if len(p.RuleProviders) > 0 {
			keys := []string{}
			for k := range p.RuleProviders {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for i, k := range keys {
				r := p.RuleProviders[k].(YAMLMap)
				delete(r, "path")
				delete(r, "header")
				if str(r["type"]) == "http" {
					r["path"] = fmt.Sprintf("./rules/rule-%d.dat", i)
				}
			}
			cfg["rule-providers"] = p.RuleProviders
		}
	default:
		return nil, errors.New("未识别的分流模式")
	}
	return json.Marshal(cfg)
}
