//go:build !nocapture

package capture

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
)

// The any-port filter terms, compiled by libpcap and run against frames.
//
// A filter term is invisible when it is wrong: the expression compiles, the
// decoder is ready, and no packet ever arrives. So the terms are not compared
// as strings here; the whole filter is compiled the way the capture handle
// compiles it and asked, frame by frame, what it admits.

func compileFilter(t *testing.T, cfg *config.Config) *pcap.BPF {
	t.Helper()
	bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, buildBPFFilter(cfg))
	if err != nil {
		t.Fatalf("the capture filter does not compile: %v\n%s", err, buildBPFFilter(cfg))
	}
	return bpf
}

func admits(bpf *pcap.BPF, p gopacket.Packet) bool {
	d := p.Data()
	return bpf.Matches(gopacket.CaptureInfo{CaptureLength: len(d), Length: len(d)}, d)
}

// ip6Packet frames payload over IPv6 as TCP (with options, so the data offset
// is not the minimum) or UDP.
func ip6Packet(t *testing.T, udp bool, srcPort, dstPort int, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::10"), DstIP: net.ParseIP("2001:db8::20")}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if udp {
		ip.NextHeader = layers.IPProtocolUDP
		u := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
		_ = u.SetNetworkLayerForChecksum(ip)
		err = gopacket.SerializeLayers(buf, opts, eth, ip, u, gopacket.Payload(payload))
	} else {
		ip.NextHeader = layers.IPProtocolTCP
		tcp := &layers.TCP{
			SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), Seq: 1, Ack: 1, ACK: true, PSH: true, Window: 65535,
			Options: []layers.TCPOption{
				{OptionType: layers.TCPOptionKindNop}, {OptionType: layers.TCPOptionKindNop},
				{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: make([]byte, 8)},
			},
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		err = gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload))
	}
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// ip6Flags is an empty IPv6 TCP segment with the given SYN and ACK flags.
func ip6Flags(t *testing.T, srcPort, dstPort int, syn, ack bool) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP("2001:db8::20"), DstIP: net.ParseIP("2001:db8::10")}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), Seq: 1, Ack: 1, SYN: syn, ACK: ack, Window: 65535}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestAnyPortFilterAdmitsHandshakeStartsOnAnyPort(t *testing.T) {
	on := compileFilter(t, anyPortConfig(nil))
	off := compileFilter(t, anyPortConfig(func(c *config.Config) { c.Capture.AnyPortHandshakes = false }))

	hello := clientHelloRecord()
	quic := encryptedQUICInitial(t, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, "dns.example.net", "doq")
	seg := func(payload []byte) gopacket.Packet {
		return tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1001, 9001, false, payload)
	}

	for name, p := range map[string]gopacket.Packet{
		"ClientHello":          seg(hello),
		"ServerHello":          tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, 9001, 1001, false, tls13ServerFlight()),
		"SSH identification":   seg([]byte("SSH-2.0-OpenSSH_9.9\r\n")),
		"SSH KEXINIT":          seg(sshKexInitPacket()),
		"QUIC Initial":         buildUDPData(t, 50000, 853, quic),
		"WireGuard initiation": buildUDPData(t, 50000, 41641, wgHandshakeInitiation()),
		"IPv6 ClientHello":     ip6Packet(t, false, bidiClientPort, anyPortServerPort, hello),
		"IPv6 SSH":             ip6Packet(t, false, bidiClientPort, 2222, []byte("SSH-2.0-OpenSSH_9.9\r\n")),
		"IPv6 QUIC Initial":    ip6Packet(t, true, 50000, 853, quic),
		"IPv6 WireGuard":       ip6Packet(t, true, 50000, 41641, wgHandshakeInitiation()),
	} {
		if !admits(on, p) {
			t.Errorf("%s on an unlisted port is not admitted", name)
		}
		if admits(off, p) {
			t.Errorf("%s on an unlisted port is admitted with anyPortHandshakes off", name)
		}
	}

	// What a connection on an unlisted port consists of apart from its
	// handshake start. None of it may reach the sensor: this is the whole
	// reason the terms are cheap.
	for name, p := range map[string]gopacket.Packet{
		"SYN":                     tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1000, 0, true, nil),
		"bare ACK":                seg(nil),
		"application data record": seg(tlsRecord(0x17, make([]byte, 1200))),
		"ChangeCipherSpec":        seg(tlsRecord(0x14, []byte{1})),
		"other handshake message": seg(tlsRecord(0x16, handshakeRecord(0x10, make([]byte, 64)))),
		"HTTP":                    seg([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")),
		"QUIC short header":       buildUDPData(t, 50000, 853, append([]byte{0x40}, make([]byte, 1200)...)),
		"WireGuard transport":     buildUDPData(t, 50000, 41641, wgTransportData()),
		"IPv6 application data":   ip6Packet(t, false, bidiClientPort, anyPortServerPort, tlsRecord(0x17, make([]byte, 1200))),
		"IPv6 DNS-sized datagram": ip6Packet(t, true, 50000, 5353, make([]byte, 148)),
	} {
		if admits(on, p) {
			t.Errorf("%s on an unlisted port is admitted; only the start of a handshake should be", name)
		}
	}
}

// With handshakePacketsOnly the TLS and SSH ports stop being admitted whole.
// What still arrives from them: the handshake starts, and the packets that
// open and close a connection, so the assemblers keep their bookkeeping.
func TestHandshakePacketsOnlyFilter(t *testing.T) {
	whole := compileFilter(t, anyPortConfig(func(c *config.Config) { c.Capture.EnableSMB = true }))
	only := compileFilter(t, anyPortConfig(func(c *config.Config) {
		c.Capture.EnableSMB = true
		c.Capture.AnyPortHandshakes = false // implied by the next line
		c.Capture.HandshakePacketsOnly = true
		c.Capture.ExtraPortsToMonitor = []int{9443}
	}))
	to := func(port int, syn bool, payload []byte) gopacket.Packet {
		return tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, port, 1001, 9001, syn, payload)
	}
	data := tlsRecord(0x17, make([]byte, 1200))

	for _, port := range []int{443, 8443, 22, 3389, 9443} {
		if port != 9443 && !admits(whole, to(port, false, data)) {
			t.Errorf("port %d data is not admitted by the default filter", port)
		}
		if admits(only, to(port, false, data)) {
			t.Errorf("port %d data is admitted with handshakePacketsOnly", port)
		}
		if !admits(only, to(port, true, nil)) {
			t.Errorf("port %d SYN is not admitted with handshakePacketsOnly", port)
		}
		if !admits(only, to(port, false, clientHelloRecord())) {
			t.Errorf("port %d ClientHello is not admitted with handshakePacketsOnly", port)
		}
	}
	// A SYN to a port nobody decodes is not bookkeeping the sensor needs.
	if admits(only, tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1001, 0, true, nil)) {
		t.Errorf("a SYN to an unlisted port is admitted with handshakePacketsOnly")
	}
	// The SYN-ACK that answers it is: it is the one packet that says which
	// end of a connection listens. On any port, in either mode, IPv4 or IPv6.
	synAck := tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, 9000, 1001, true, nil)
	synAck6 := ip6Flags(t, anyPortServerPort, bidiClientPort, true, true)
	for name, bpf := range map[string]*pcap.BPF{"default": whole, "handshakePacketsOnly": only} {
		if !admits(bpf, synAck) {
			t.Errorf("%s: an IPv4 SYN-ACK from an unlisted port is not admitted", name)
		}
		if !admits(bpf, synAck6) {
			t.Errorf("%s: an IPv6 SYN-ACK from an unlisted port is not admitted", name)
		}
		if admits(bpf, ip6Flags(t, anyPortServerPort, bidiClientPort, false, true)) {
			t.Errorf("%s: a bare IPv6 ACK on unlisted ports is admitted", name)
		}
		if admits(bpf, tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, 9001, 1001, false, nil)) {
			t.Errorf("%s: a bare IPv4 ACK on unlisted ports is admitted", name)
		}
	}
	// Decoders that read more than a handshake keep their ports whole.
	if !admits(only, to(445, false, make([]byte, 200))) {
		t.Errorf("SMB (445) data is not admitted with handshakePacketsOnly; only the TLS and SSH ports are narrowed")
	}
}

// The user-space recognisers and the filter terms describe the same packets:
// whatever a recogniser accepts, the filter must have let through.
func TestAnyPortRecognisersAgreeWithTheFilter(t *testing.T) {
	bpf := compileFilter(t, anyPortConfig(nil))
	for name, payload := range map[string][]byte{
		"TLS 1.0 record version": clientHelloRecord(),
		"TLS 1.2 record version": tlsRecord(0x16, handshakeRecord(0x01, clientHelloRecord()[9:])),
		"ServerHello":            tls13ServerFlight(),
	} {
		if tlsHelloKind(payload) == 0 {
			t.Errorf("%s: not recognised as a hello", name)
		}
		if !admits(bpf, tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1, 1, false, payload)) {
			t.Errorf("%s: recognised in user space but not admitted by the filter", name)
		}
	}
}
