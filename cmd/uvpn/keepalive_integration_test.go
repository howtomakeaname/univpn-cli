package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/howtomakeaname/univpn-cli/internal/config"
	"github.com/howtomakeaname/univpn-cli/internal/wire"
)

// An idle tunnel with a configured probe target must carry real application
// traffic through the data channel, and the proxy must still serve clients.
func TestTLSKeepaliveDrivesTrafficThroughTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tlsConfig := certServer.TLS.Clone()
	pin := sha256.Sum256(certServer.Certificate().Raw)
	certServer.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	stopGateway := context.AfterFunc(ctx, func() { l.Close() })
	defer stopGateway()
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddress := port.Addr().String()
	port.Close()

	gatewayDone := make(chan error, 1)
	var probed sync.WaitGroup
	probed.Add(1)
	go func() {
		ctl, err := l.Accept()
		if err != nil {
			gatewayDone <- err
			return
		}
		defer ctl.Close()
		ctl.SetDeadline(time.Now().Add(10 * time.Second))
		hello := make([]byte, 340)
		if _, err := io.ReadFull(ctl, hello); err != nil {
			gatewayDone <- err
			return
		}
		if err := wire.Write(ctl, wire.FirstConnect, make([]byte, 4)); err != nil {
			gatewayDone <- err
			return
		}
		if _, err := wire.Expect(ctl, wire.Auth); err != nil {
			gatewayDone <- err
			return
		}
		if err := wire.Write(ctl, wire.Auth, wire.AppendTLV([]byte{0, 0, 0, 1, 0, 0, 0, 0}, 2, []byte{1})); err != nil {
			gatewayDone <- err
			return
		}
		otp, err := wire.Expect(ctl, wire.SecondAuth)
		if err != nil {
			gatewayDone <- err
			return
		}
		if len(otp) != 33 || string(otp[1:7]) != "123456" {
			gatewayDone <- errors.New("invalid second factor")
			return
		}
		token := bytes.Repeat([]byte{0x42}, 32)
		if err := wire.Write(ctl, wire.Auth, wire.AppendTLV(make([]byte, 8), 3, token)); err != nil {
			gatewayDone <- err
			return
		}
		if _, err := wire.Expect(ctl, wire.RequestVIP); err != nil {
			gatewayDone <- err
			return
		}
		if err := wire.Write(ctl, wire.RequestVIP, wire.AppendTLV(make([]byte, 4), 1, []byte{10, 44, 0, 1, 0})); err != nil {
			gatewayDone <- err
			return
		}
		data, err := l.Accept()
		if err != nil {
			gatewayDone <- err
			return
		}
		defer data.Close()
		data.SetDeadline(time.Now().Add(10 * time.Second))
		if p, err := wire.Expect(data, wire.DataConnect); err != nil || !bytes.Equal(p, token) {
			gatewayDone <- fmt.Errorf("invalid data bind: %v", err)
			return
		}
		if err := wire.Write(data, wire.DataConnect, []byte{0}); err != nil {
			gatewayDone <- err
			return
		}
		var mu sync.Mutex
		write := func(cmd byte, p []byte) error {
			mu.Lock()
			defer mu.Unlock()
			return wire.Write(data, cmd, p)
		}
		// Echo control keepalives and answer the first probe SYN with a SYN/ACK.
		go func() {
			for {
				f, err := wire.Read(ctl)
				if err != nil {
					return
				}
				if f.Command == wire.Keepalive {
					mu.Lock()
					wire.Write(ctl, f.Command, f.Payload)
					mu.Unlock()
				}
			}
		}()
		var answered bool
		for {
			f, err := wire.Read(data)
			if err != nil {
				probed.Done()
				gatewayDone <- nil
				return
			}
			switch f.Command {
			case wire.DataAlive:
				write(wire.DataAlive, nil)
			case wire.DataPacket:
				if len(f.Payload) < 36 {
					probed.Done()
					gatewayDone <- errors.New("short tunnel packet")
					return
				}
				packet := f.Payload[8:]
				header := int(packet[0]&15) * 4
				if packet[9] == 6 && !answered && header >= 20 {
					answered = true
					probed.Done()
					reply, err := keepaliveSYNACK(packet)
					if err != nil {
						gatewayDone <- err
						return
					}
					if err := write(wire.DataPacket, append(make([]byte, 8), reply...)); err != nil {
						gatewayDone <- err
						return
					}
				}
			}
		}
	}()

	c := config.Config{
		Gateway: l.Addr().String(), Domain: "vpn.example.com", Username: "test-user",
		CertSHA256: hex.EncodeToString(pin[:]), Listen: proxyAddress,
		AllowCIDRs: []string{"10.44.0.2/32"}, MTU: 1400, MaxConnections: 8,
		KeepaliveSeconds: 10, KeepaliveTarget: "10.44.0.2", KeepalivePort: 22,
	}
	// A target outside allow_cidrs must be refused before any credential is sent.
	denied := c
	denied.KeepaliveTarget = "10.99.0.2"
	policy, err := denied.Policy(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckTarget(denied.KeepaliveTarget, denied.KeepalivePort); err == nil {
		t.Fatal("accepted a probe target outside allow_cidrs")
	}
	policy, err = c.Policy(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckTarget(c.KeepaliveTarget, c.KeepalivePort); err != nil {
		t.Fatal(err)
	}
	input := bufio.NewReader(strings.NewReader("test-password\n123456\n"))
	// The gateway closes both channels when the test ends, which surfaces as a
	// reconnectable data-channel EOF. One attempt is enough; the probe must have
	// already put a real packet on the wire.
	err = connectLoop(ctx, 1, func() error { return connectOnce(ctx, c, input, true, true) }, func(context.Context, time.Duration) error { return nil })
	if !errors.Is(err, io.EOF) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("connectOnce: %v", err)
	}
	// The first tunnel packet must be the probe SYN, not protocol keepalive.
	probed.Wait()
	if err := <-gatewayDone; err != nil {
		t.Fatal(err)
	}
}

// keepaliveSYNACK turns one captured IPv4 TCP SYN into a minimal SYN/ACK from
// the destination back to the source. Zero TCP checksum is valid for IPv4; the
// IP header checksum must be recomputed after swapping addresses.
func keepaliveSYNACK(packet []byte) ([]byte, error) {
	header := int(packet[0]&15) * 4
	if packet[0]>>4 != 4 || header < 20 || len(packet) < header+20 {
		return nil, errors.New("short TCP tunnel packet")
	}
	if packet[9] != 6 || packet[header+13]&0x02 == 0 || packet[header+13]&0x10 != 0 {
		return nil, errors.New("not a TCP SYN")
	}
	reply := append([]byte(nil), packet[:header]...)
	copy(reply[16:20], packet[12:16])
	copy(reply[12:16], packet[16:20])
	copy(reply[header:header+2], packet[header+2:header+4])
	copy(reply[header+2:header+4], packet[header:header+2])
	reply[header+12] = byte(5 << 4) // data offset 5
	reply[header+13] = 0x12         // SYN + ACK
	binary.BigEndian.PutUint32(reply[header+4:header+8], 1)
	clear(reply[header+8 : header+12])
	clear(reply[header+14 : header+16])
	clear(reply[header+16 : header+18])
	clear(reply[header+18 : header+22])
	var sum uint32
	for offset := 0; offset < header; offset += 2 {
		sum += uint32(binary.BigEndian.Uint16(reply[offset:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(reply[header+18:header+20], ^uint16(sum))
	return reply, nil
}
