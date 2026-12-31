// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/anytls"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/miekg/dns"
	"github.com/netbirdio/wireguard-go/conn"
	"github.com/netbirdio/wireguard-go/device"
	"github.com/netbirdio/wireguard-go/tun"
	"github.com/netbirdio/wireguard-go/tun/netstack"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A loopback-only AnyTLS peer terminates the test stream without forwarding it.
type echoServer struct {
	C.Tunnel
	arrived chan string
}

func (s *echoServer) HandleTCPConn(c net.Conn, m *C.Metadata) {
	defer c.Close()
	select {
	case s.arrived <- m.RemoteAddress():
	default:
	}
	_, _ = io.Copy(c, c)
}
func (s *echoServer) HandleUDPPacket(p C.UDPPacket, m *C.Metadata) {
	defer p.Drop()
	select {
	case s.arrived <- "udp:" + m.RemoteAddress():
	default:
	}
	_, _ = p.WriteBack(p.Data(), m.UDPAddr())
}
func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func makeNode(t *testing.T) (Settings, string, chan string) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, e)
	cert := x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{"node.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, &cert, &cert, k.Public(), k)
	check(t, e)
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	pk, e := x509.MarshalPKCS8PrivateKey(k)
	check(t, e)
	private := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	ec := &echoServer{tunnel.Tunnel, make(chan string, 4)}
	password := rand.Text()
	l, e := anytls.New(LC.AnyTLSServer{Enable: true, Listen: "127.0.0.1:0", Users: map[string]string{"test": password}, Certificate: leaf, PrivateKey: private}, &net.ListenConfig{}, ec)
	check(t, e)
	t.Cleanup(func() { _ = l.Close() })
	port := l.AddrList()[0].(*net.TCPAddr).Port
	y := fmt.Sprintf("proxies:\n  - {type: anytls, name: LocalTest, server: node.test, port: %d, sni: node.test, password: '%s', udp: true}\n", port, password)
	return Settings{Mode: "node", Node: "LocalTest", YAML: y}, leaf, ec.arrived
}

func peer(t *testing.T, dev tun.Device) (*device.Device, wgtypes.Key, string) {
	key, e := wgtypes.GeneratePrivateKey()
	check(t, e)
	d := device.NewDevice(dev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(d.Close)
	if d.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\n", key[:])) != nil {
		t.Fatal("peer setup failed")
	}
	check(t, d.Up())
	str, e := d.IpcGet()
	check(t, e)
	for _, l := range strings.Split(str, "\n") {
		if port, ok := strings.CutPrefix(l, "listen_port="); ok && port != "0" {
			return d, key.PublicKey(), port
		}
	}
	t.Fatal("no ephemeral test endpoint")
	return nil, wgtypes.Key{}, ""
}

func attachMesh(t *testing.T, r *Router, local, remote netip.Addr) {
	// Use the exact descriptor duplication path used by the iOS SDK.
	n, e := unix.Dup(int(r.peer.Fd()))
	check(t, e)
	check(t, unix.SetNonblock(n, true))
	a, e := newSocketTun(os.NewFile(uintptr(n), "mesh-test"), MTU)
	check(t, e)
	b, server, e := netstack.CreateNetTUN([]netip.Addr{remote}, nil, MTU)
	check(t, e)
	left, lkey, _ := peer(t, a)
	right, rkey, port := peer(t, b)
	if right.IpcSet(fmt.Sprintf("public_key=%x\nallowed_ip=%s/32\n", lkey[:], local)) != nil || left.IpcSet(fmt.Sprintf("public_key=%x\nallowed_ip=%s/32\nendpoint=127.0.0.1:%s\n", rkey[:], remote, port)) != nil {
		t.Fatal("pairing failed")
	}
	listener, e := server.ListenTCPAddrPort(netip.AddrPortFrom(remote, 8080))
	check(t, e)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
}

func attachPhone(t *testing.T, r *Router, local netip.Addr) *netstack.Net {
	phone, client, e := netstack.CreateNetTUN([]netip.Addr{local}, nil, MTU)
	check(t, e)
	t.Cleanup(func() { r.Close(); _ = phone.Close() })
	go func() {
		b := make([]byte, 65535)
		sz := []int{0}
		for {
			n, e := phone.Read([][]byte{b}, sz, 0)
			if e != nil {
				return
			}
			if n == 1 {
				r.Send(b[:sz[0]])
			}
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n := r.Receive(b)
			if n < 1 {
				return
			}
			if _, e := phone.Write([][]byte{b[:n]}, 0); e != nil {
				return
			}
		}
	}()
	return client
}
func roundtrip(client *netstack.Net, addr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, e := client.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(addr))
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	payload := rand.Text()
	if _, e = io.WriteString(c, payload); e != nil {
		return e
	}
	response := make([]byte, len(payload))
	if _, e = io.ReadFull(c, response); e != nil {
		return e
	}
	if string(response) != payload {
		return fmt.Errorf("echo integrity failure")
	}
	return nil
}

func resolve(t *testing.T, client *netstack.Net, name string) *dns.Msg {
	c, e := client.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(DNS4+":53"))
	check(t, e)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	var q, res dns.Msg
	raw, e := q.SetQuestion(name, dns.TypeA).Pack()
	check(t, e)
	_, e = c.Write(raw)
	check(t, e)
	b := make([]byte, 2048)
	n, e := c.Read(b)
	check(t, e)
	check(t, res.Unpack(b[:n]))
	return &res
}

// Both TCP flows begin at a virtual IP stack. Nothing connects to a real
// control plane, subscription provider, public DNS server or user machine.
func TestOneTunnelWithAnyTLSAndWireGuard(t *testing.T) {
	for _, mode := range []string{"node", "rules"} {
		t.Run(mode, func(t *testing.T) { exercisePaths(t, mode) })
	}
}
func exercisePaths(t *testing.T, mode string) {
	local := netip.MustParseAddr("100.82.7.2")
	remote := netip.MustParseAddr("100.82.7.3")
	r, e := NewRouter()
	check(t, e)
	t.Cleanup(r.Close)
	check(t, r.Configure(local.String()+"/16", "", nil))
	attachMesh(t, r, local, remote)
	settings, cert, arrived := makeNode(t)
	if mode == "rules" {
		settings.Mode = "rules"
		settings.YAML += "proxy-groups:\n  - {type: select, name: Switch, proxies: [REJECT, LocalTest]}\nrules: ['MATCH,Switch']\n"
		settings.Selection = map[string]string{"Switch": "LocalTest"}
	}
	hosts := HostTable{"node.test": {"127.0.0.1"}, "terminal.mesh.test": {remote.String()}}
	internet, e := startInternet(r, settings, hosts, "mesh.test", t.TempDir())
	check(t, e)
	t.Cleanup(internet.close)
	check(t, ca.AddCertificate(cert))
	t.Cleanup(ca.ResetCertificate)
	r.ready.Store(true)
	client := attachPhone(t, r, local)
	const public = "203.0.113.8:443"
	private := remote.String() + ":8080"
	done := make(chan error, 2)
	for _, addr := range []string{private, public} {
		go func() {
			e := roundtrip(client, addr)
			if e != nil {
				e = fmt.Errorf("destination %s: %w", addr, e)
			}
			done <- e
		}()
	}
	for i := 0; i < 2; i++ {
		if e := <-done; e != nil {
			t.Error(e)
		}
	}
	select {
	case v := <-arrived:
		if v != public {
			t.Fatalf("unexpected proxy destination %s", v)
		}
	default:
		t.Error("no AnyTLS stream")
	}
	if len(arrived) != 0 || r.meshTX.Load() == 0 || r.internetTX.Load() == 0 || r.rx.Load() == 0 {
		t.Fatal("missing or misrouted packet stream")
	}
	udp, e := client.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(public))
	check(t, e)
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(4 * time.Second))
	payload := rand.Text()
	_, e = udp.Write([]byte(payload))
	check(t, e)
	buf := make([]byte, 256)
	n, e := udp.Read(buf)
	check(t, e)
	if string(buf[:n]) != payload {
		t.Fatal("UDP echo integrity failure")
	}
	select {
	case v := <-arrived:
		if v != "udp:"+public {
			t.Fatal("unexpected UDP target", v)
		}
	default:
		t.Fatal("no AnyTLS UDP stream")
	}
	res := resolve(t, client, "terminal.mesh.test.")
	if len(res.Answer) != 1 || !strings.Contains(res.Answer[0].String(), remote.String()) {
		t.Errorf("private DNS: %v", res.Answer)
	}
	res = resolve(t, client, "missing.mesh.test.")
	if res.Rcode != dns.RcodeNameError {
		t.Errorf("private DNS fallback: %v", res.Rcode)
	}
}
