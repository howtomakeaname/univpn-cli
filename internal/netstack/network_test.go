package netstack

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestConcurrentTCPWithPacketLoss(t *testing.T) {
	a, err := New(netip.MustParseAddr("10.44.0.1"), 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(netip.MustParseAddr("10.44.0.2"), 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var pumps sync.WaitGroup
	for _, pair := range [][2]*Network{{a, b}, {b, a}} {
		pair := pair
		pumps.Add(1)
		go func() {
			defer pumps.Done()
			drop := pair[0] == a
			for {
				p, e := pair[0].Receive(ctx)
				if e != nil {
					return
				}
				if drop {
					drop = false
					continue
				}
				if e = pair[1].Inject(p); e != nil {
					return
				}
			}
		}()
	}
	defer func() { cancel(); pumps.Wait() }()
	l, err := gonet.ListenTCP(b.Stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(b.IP.AsSlice()), Port: 2222}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()
	p := Policy{Net: a, Allow: []netip.Prefix{netip.MustParsePrefix("10.44.0.2/32")}, Hosts: map[string]netip.Addr{"atlas.internal": b.IP}}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, e := p.DialContext(ctx, "tcp", "atlas.internal:2222")
			if e != nil {
				errs <- e
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			payload := bytes.Repeat([]byte{byte(i + 1)}, 128<<10)
			go func() { c.Write(payload); c.(interface{ CloseWrite() error }).CloseWrite() }()
			out, e := io.ReadAll(c)
			if e == nil && !bytes.Equal(out, payload) {
				e = io.ErrUnexpectedEOF
			}
			errs <- e
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
}

func TestNoDirectFallbackAndPolicy(t *testing.T) {
	p := Policy{Allow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "8.8.8.8", "::1"} {
		if p.Allowed(netip.MustParseAddr(ip)) {
			t.Fatal("allowed", ip)
		}
	}
	for _, network := range []string{"tcp", "udp"} {
		for _, target := range []string{"8.8.8.8:443", "localhost:80", "unconfigured.internal:22", "[::1]:80", "10.0.0.2:0", "10.0.0.2:70000"} {
			// A nil network proves every rejected target stops before any dial.
			if _, err := p.DialContext(context.Background(), network, target); err == nil {
				t.Fatal("accepted", network, target)
			}
		}
	}
}

func TestUDPDatagramsUseVPNStack(t *testing.T) {
	a, err := New(netip.MustParseAddr("10.44.0.1"), 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(netip.MustParseAddr("10.44.0.2"), 1400)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var pumps sync.WaitGroup
	for _, pair := range [][2]*Network{{a, b}, {b, a}} {
		pumps.Add(1)
		go func(src, dst *Network) {
			defer pumps.Done()
			for {
				packet, e := src.Receive(ctx)
				if e != nil {
					return
				}
				if e = dst.Inject(packet); e != nil {
					return
				}
			}
		}(pair[0], pair[1])
	}
	defer func() { cancel(); pumps.Wait() }()
	l, err := gonet.DialUDP(b.Stack, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(b.IP.AsSlice()), Port: 5353}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		var buf [65535]byte
		for {
			n, addr, e := l.ReadFrom(buf[:])
			if e != nil {
				return
			}
			l.WriteTo(buf[:n], addr)
		}
	}()
	p := Policy{Net: a, Allow: []netip.Prefix{netip.MustParsePrefix("10.44.0.2/32")}, Hosts: map[string]netip.Addr{"dns.internal": b.IP}}
	c, err := p.DialContext(ctx, "udp", "dns.internal:5353")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	// The large datagram crosses the link MTU and exercises IP reassembly.
	for _, size := range []int{0, 1, 4096} {
		payload := bytes.Repeat([]byte{byte(size + 1)}, size)
		if n, e := c.Write(payload); e != nil || n != len(payload) {
			t.Fatal("write", n, e)
		}
		buf := make([]byte, 8192)
		n, e := c.Read(buf)
		if e != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatal("datagram mismatch", size, n, e)
		}
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := p.DialContext(canceled, "udp", "dns.internal:5353"); err != context.Canceled {
		t.Fatalf("canceled UDP dial: %v", err)
	}
}

func TestRejectIPForOtherSession(t *testing.T) {
	n, e := New(netip.MustParseAddr("10.44.0.1"), 1400)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	b := make([]byte, 20)
	b[0] = 0x45
	b[3] = 20
	copy(b[16:], []byte{10, 44, 0, 2})
	if n.Inject(b) == nil {
		t.Fatal("injected packet for another session")
	}
	if n.Inject([]byte{0x45}) == nil {
		t.Fatal("injected truncated packet")
	}
}

func TestCheckTargetRequiresPermittedDestination(t *testing.T) {
	p := Policy{
		Allow: []netip.Prefix{netip.MustParsePrefix("10.44.0.0/24")},
		Hosts: map[string]netip.Addr{"atlas.internal": netip.MustParseAddr("10.44.0.2")},
	}
	for _, tc := range []struct {
		name, host string
		port       int
		ok         bool
	}{
		{"no target", "", 0, true},
		{"allowed address", "10.44.0.2", 22, true},
		{"address outside allow_cidrs", "10.99.0.2", 22, false},
		{"loopback address", "127.0.0.1", 22, false},
		{"static host", "atlas.internal", 22, true},
		{"static host with explicit port", "atlas.internal", 443, true},
		{"unresolved name", "other.internal", 22, false},
		{"target root label", "atlas.internal.", 22, true},
		{"target upper case", "ATLAS.INTERNAL", 22, true},
		{"zero port", "10.44.0.2", 0, false},
		{"negative port", "10.44.0.2", -1, false},
		{"oversized port", "10.44.0.2", 65536, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.CheckTarget(tc.host, tc.port); (err == nil) != tc.ok {
				t.Fatalf("CheckTarget(%q, %d) = %v, want ok=%v", tc.host, tc.port, err, tc.ok)
			}
		})
	}
}

func TestCheckTargetAcceptsConfiguredDNS(t *testing.T) {
	// A name is acceptable when the VPN can resolve it, even before the
	// resolved address is known.
	p := Policy{
		Allow: []netip.Prefix{netip.MustParsePrefix("10.44.0.0/24")},
		DNS:   []netip.Addr{netip.MustParseAddr("10.44.0.53")},
	}
	if err := p.CheckTarget("other.internal", 22); err != nil {
		t.Fatal(err)
	}
	// The same name without a resolver has nothing to resolve it.
	bare := Policy{Allow: p.Allow}
	if err := bare.CheckTarget("other.internal", 22); err == nil {
		t.Fatal("accepted a name with no hosts entry and no DNS")
	}
}
