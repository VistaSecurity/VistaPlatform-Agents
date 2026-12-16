package capture

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// Handshakes on any port.
//
// These tests drive the REAL capture path (analyzePacket, the assemblers, the
// stream factories) with what the capture filter's any-port terms deliver for
// a connection on a port no table names: the segment that begins each side's
// handshake and nothing else. No SYN, no ACKs, no FIN. The companion file
// anyport_filter_test.go holds the filter to that claim.

const (
	// Ports no table names. The server's is the HIGHER one wherever a test is
	// about which side is the server, so a port-order guess gets it wrong.
	anyPortServerPort = 6443
	anyPortHighServer = 61000
	anyPortLowClient  = 40000
)

func anyPortConfig(mutate func(*config.Config)) *config.Config {
	cfg := &config.Config{SensorID: "test-sensor"}
	cfg.Capture.DedupTTLMinutes = 1
	cfg.Capture.AnyPortHandshakes = true
	cfg.Capture.EnableWireGuard = true
	cfg.Capture.EnableQUICDecrypt = true
	if mutate != nil {
		mutate(cfg)
	}
	return cfg
}

func tls13ServerFlight() []byte {
	flight := tlsRecord(0x16, handshakeRecord(0x02, buildServerHello(0x0303, 0x1301, 0x0304)))
	return append(flight, tlsRecord(0x14, []byte{0x01})...) // ChangeCipherSpec: the plaintext flight is over
}

func protocolDiscoveries(ds []*models.CryptoDiscovery, protocol string) []*models.CryptoDiscovery {
	var out []*models.CryptoDiscovery
	for _, d := range ds {
		if d.Protocol == protocol {
			out = append(out, d)
		}
	}
	return out
}

// The two hello segments alone, on a port no table names, make one complete
// observation — and make it at once. Nothing is flushed here: without a SYN
// tcpassembly would sit on both segments for thirty seconds, so a discovery
// in hand now is what shows the assembler was told where the stream starts.
func TestAnyPortTLSHandshakeOnUnlistedPortIsReportedAtOnce(t *testing.T) {
	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()

	hello := clientHelloRecord()
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight()), "eth0")

	got := protocolDiscoveries(drainDiscoveries(pc), "TLS")
	if len(got) != 1 {
		t.Fatalf("got %d TLS discoveries before any flush, want 1", len(got))
	}
	d := got[0]
	if d.DestIP != bidiServerIP || d.Port != anyPortServerPort || d.SourceIP != bidiClientIP {
		t.Errorf("endpoint = %s -> %s:%d, want %s -> %s:%d", d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP, anyPortServerPort)
	}
	if d.Version != "TLS 1.3" || d.CipherSuite != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("negotiated = %q %q, want TLS 1.3 TLS_AES_128_GCM_SHA256", d.Version, d.CipherSuite)
	}
	if sni, _ := d.RawMetadata["sni_server_name"].(string); sni != "example.com" {
		t.Errorf("sni = %q, want example.com (from the ClientHello)", sni)
	}
	if d.RawMetadata[identifiedByKey] != identifiedByHandshake {
		t.Errorf("%s = %v, want %q", identifiedByKey, d.RawMetadata[identifiedByKey], identifiedByHandshake)
	}
}

// With the setting off the same two segments are what they always were:
// traffic on a port the sensor does not decode.
func TestAnyPortOffLeavesUnlistedPortsAlone(t *testing.T) {
	pc := NewPacketCapture(anyPortConfig(func(c *config.Config) { c.Capture.AnyPortHandshakes = false }))
	defer pc.cancel()

	hello := clientHelloRecord()
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight()), "eth0")
	pc.assemblerMu.Lock()
	pc.assembler.FlushAll()
	pc.assemblerMu.Unlock()

	if got := drainDiscoveries(pc); len(got) != 0 {
		t.Fatalf("got %d discoveries with anyPortHandshakes off, want none", len(got))
	}
}

// Which side is the server comes from which hello it sent, never from the
// port numbers: here the server listens on the higher port, and in the second
// case its ServerHello is the only thing captured.
func TestAnyPortServerIsTheSenderOfTheServerHello(t *testing.T) {
	hello := clientHelloRecord()
	clientSeg := func() gopacket.Packet {
		return tcpSegment(t, bidiClientIP, bidiServerIP, anyPortLowClient, anyPortHighServer, 1001, 9001, false, hello)
	}
	serverSeg := func() gopacket.Packet {
		return tcpSegment(t, bidiServerIP, bidiClientIP, anyPortHighServer, anyPortLowClient, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight())
	}
	for name, segs := range map[string][]gopacket.Packet{
		"both hellos":        {clientSeg(), serverSeg()},
		"server hello only":  {serverSeg()},
		"server hello first": {serverSeg(), clientSeg()},
	} {
		t.Run(name, func(t *testing.T) {
			pc := NewPacketCapture(anyPortConfig(nil))
			defer pc.cancel()
			for _, p := range segs {
				pc.analyzePacket(p, "eth0")
			}
			pc.assemblerMu.Lock()
			pc.assembler.FlushAll()
			pc.assemblerMu.Unlock()

			got := protocolDiscoveries(drainDiscoveries(pc), "TLS")
			if len(got) != 1 {
				t.Fatalf("got %d TLS discoveries, want 1", len(got))
			}
			if d := got[0]; d.DestIP != bidiServerIP || d.Port != anyPortHighServer || d.SourceIP != bidiClientIP {
				t.Errorf("endpoint = %s -> %s:%d, want %s -> %s:%d", d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP, anyPortHighServer)
			}
			if got[0].CipherSuite != "TLS_AES_128_GCM_SHA256" {
				t.Errorf("cipher = %q, want the ServerHello's", got[0].CipherSuite)
			}
		})
	}
}

// Bytes that merely resemble a handshake are not one: a record header with a
// hello type but an impossible length, and plain application data.
func TestAnyPortIgnoresWhatIsNotAHandshake(t *testing.T) {
	short := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x03, 0x03}
	for name, payload := range map[string][]byte{
		"http":                   []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"hello with tiny length": short,
		"application data":       tlsRecord(0x17, make([]byte, 64)),
		"kexinit shape, no ssh":  sshKexInitPacket(),
	} {
		t.Run(name, func(t *testing.T) {
			pc := NewPacketCapture(anyPortConfig(nil))
			defer pc.cancel()
			pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, 1001, 9001, false, payload), "eth0")
			pc.assemblerMu.Lock()
			pc.assembler.FlushAll()
			pc.sshAssembler.FlushAll()
			pc.assemblerMu.Unlock()
			if got := drainDiscoveries(pc); len(got) != 0 {
				t.Fatalf("got %d discoveries (%s on port %d), want none", len(got), got[0].Protocol, got[0].Port)
			}
		})
	}
}

// A capture file holds the whole connection. Once its first payload names it,
// the rest follows: the certificate chain arrives in later segments that begin
// with nothing recognisable.
func TestAnyPortFollowsARecognisedConnection(t *testing.T) {
	var flight []byte
	flight = append(flight, handshakeRecord(0x02, buildServerHello(0x0303, 0xC02F, 0))...)
	flight = append(flight, handshakeRecord(0x0B, certificateMsg(testCertDER(t, "example.com")))...)
	flight = append(flight, handshakeRecord(0x0E, nil)...)
	server := tlsRecord(0x16, flight)
	cut1, cut2 := 60, len(server)/2 // the certificate spans the second and third segments
	hello := clientHelloRecord()

	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	const cISN, sISN = uint32(1000), uint32(9000)
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, cISN, 0, true, nil), "f")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, sISN, cISN+1, true, nil), "f")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, cISN+1, sISN+1, false, hello), "f")
	seq := sISN + 1
	for _, seg := range [][]byte{server[:cut1], server[cut1:cut2], server[cut2:]} {
		pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, seq, cISN+1+uint32(len(hello)), false, seg), "f")
		seq += uint32(len(seg))
	}
	pc.assemblerMu.Lock()
	pc.assembler.FlushAll()
	pc.assemblerMu.Unlock()

	got := protocolDiscoveries(drainDiscoveries(pc), "TLS")
	if len(got) != 1 {
		t.Fatalf("got %d TLS discoveries, want 1", len(got))
	}
	if certs, _ := got[0].RawMetadata["certificates"].([]interface{}); len(certs) != 1 {
		t.Errorf("certificates = %v, want the chain from the later segments", got[0].RawMetadata["certificates"])
	}
	if got[0].Version != "TLS 1.2" || got[0].Port != anyPortServerPort {
		t.Errorf("got %s on port %d, want TLS 1.2 on %d", got[0].Version, got[0].Port, anyPortServerPort)
	}
}

// sshKexInitPacket is one SSH_MSG_KEXINIT binary packet with a single
// algorithm in each list.
func sshKexInitPacket() []byte {
	payload := []byte{sshMsgKexInit}
	payload = append(payload, make([]byte, 16)...) // cookie
	for _, name := range []string{
		"mlkem768x25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
	} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(name)))
		payload = append(payload, name...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	const padding = 8
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	pkt = append(pkt, padding)
	pkt = append(pkt, payload...)
	return append(pkt, make([]byte, padding)...)
}

// SSH on a port other than 22, as the filter delivers it: each side's
// identification string, then the client's KEXINIT. One observation, against
// the server; the server's own string never makes the client look like one.
func TestAnyPortSSHOnUnlistedPort(t *testing.T) {
	const sshPort = 2222
	clientBanner := []byte("SSH-2.0-OpenSSH_9.9\r\n")
	serverBanner := []byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")

	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, sshPort, bidiClientPort, 9001, 1001, false, serverBanner), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, sshPort, 1001, 9001, false, clientBanner), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, sshPort, 1001+uint32(len(clientBanner)), 9001, false, sshKexInitPacket()), "eth0")
	pc.assemblerMu.Lock()
	pc.sshAssembler.FlushAll()
	pc.assembler.FlushAll()
	pc.assemblerMu.Unlock()

	all := drainDiscoveries(pc)
	got := protocolDiscoveries(all, "SSH")
	if len(got) != 1 || len(all) != 1 {
		t.Fatalf("got %d SSH discoveries of %d, want exactly 1", len(got), len(all))
	}
	d := got[0]
	if d.DestIP != bidiServerIP || d.Port != sshPort {
		t.Errorf("endpoint = %s:%d, want %s:%d", d.DestIP, d.Port, bidiServerIP, sshPort)
	}
	if kex, _ := d.RawMetadata["ssh_kex_algorithms_client"].([]string); len(kex) != 1 || kex[0] != "mlkem768x25519-sha256" {
		t.Errorf("kex algorithms = %v, want the KEXINIT's (the segment after the identification string)", d.RawMetadata["ssh_kex_algorithms_client"])
	}
}

// SSH offered on 443 is SSH: the port table says TLS, the first bytes say
// otherwise, and the bytes are right.
func TestAnyPortSSHOnATLSPortIsReportedAsSSH(t *testing.T) {
	clientBanner := []byte("SSH-2.0-OpenSSH_9.9\r\n")
	run := func(anyPort bool) []*models.CryptoDiscovery {
		pc := NewPacketCapture(anyPortConfig(func(c *config.Config) { c.Capture.AnyPortHandshakes = anyPort }))
		defer pc.cancel()
		pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 443, bidiClientPort, 9001, 1001, false, []byte("SSH-2.0-babeld-1\r\n")), "eth0")
		pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 443, 1001, 9001, false, clientBanner), "eth0")
		pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 443, 1001+uint32(len(clientBanner)), 9001, false, sshKexInitPacket()), "eth0")
		pc.assemblerMu.Lock()
		pc.sshAssembler.FlushAll()
		pc.assembler.FlushAll()
		pc.assemblerMu.Unlock()
		return drainDiscoveries(pc)
	}

	got := run(true)
	if len(got) != 1 || got[0].Protocol != "SSH" || got[0].Port != 443 || got[0].DestIP != bidiServerIP {
		t.Fatalf("got %d discoveries (%+v), want one SSH observation of %s:443", len(got), got, bidiServerIP)
	}
	if kex, _ := got[0].RawMetadata["ssh_kex_algorithms_client"].([]string); len(kex) == 0 {
		t.Errorf("no kex algorithms: the KEXINIT segment did not follow the identification string to the SSH decoder")
	}
	if off := run(false); len(off) != 0 {
		t.Errorf("with anyPortHandshakes off got %d discoveries, want none (port 443 is decoded as TLS only)", len(off))
	}
}

// A real TLS connection on 443 is untouched by the SSH exception.
func TestAnyPortLeavesTLSOnItsOwnPortAlone(t *testing.T) {
	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	hello := clientHelloRecord()
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 443, 1000, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 443, bidiClientPort, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 443, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 443, bidiClientPort, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight()), "eth0")

	got := drainDiscoveries(pc)
	if len(got) != 1 || got[0].Protocol != "TLS" || got[0].Port != 443 {
		t.Fatalf("got %+v, want one TLS observation on 443", got)
	}
	if _, marked := got[0].RawMetadata[identifiedByKey]; marked {
		t.Errorf("a connection on a table port is marked %s; the port named it", identifiedByKey)
	}
}

func anyPortUDP(t *testing.T, mutate func(*config.Config), pkts ...gopacket.Packet) []*models.CryptoDiscovery {
	t.Helper()
	pc := NewPacketCapture(anyPortConfig(mutate))
	defer pc.cancel()
	for _, p := range pkts {
		pc.analyzePacket(p, "eth0")
	}
	return drainDiscoveries(pc)
}

// QUIC off 443 (DNS over QUIC is on 853): the client's Initial decrypts and is
// reported against its destination.
func TestAnyPortQUICOnUnlistedPort(t *testing.T) {
	initial := encryptedQUICInitial(t, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, "dns.example.net", "doq")
	got := anyPortUDP(t, nil, buildUDPData(t, 50000, 853, initial))
	if len(got) != 1 {
		t.Fatalf("got %d discoveries, want 1", len(got))
	}
	d := got[0]
	if d.Port != 853 || !strings.HasPrefix(d.Version, "QUIC v1") {
		t.Errorf("got %s %s on port %d, want QUIC v1 on 853", d.Protocol, d.Version, d.Port)
	}
	if sni, _ := d.RawMetadata["sni_server_name"].(string); sni != "dns.example.net" {
		t.Errorf("sni = %q", sni)
	}
	if d.RawMetadata[identifiedByKey] != identifiedByHandshake {
		t.Errorf("%s not set", identifiedByKey)
	}

	if off := anyPortUDP(t, func(c *config.Config) { c.Capture.AnyPortHandshakes = false }, buildUDPData(t, 50000, 853, initial)); len(off) != 0 {
		t.Errorf("with anyPortHandshakes off got %d discoveries, want none", len(off))
	}
}

// An Initial that does not decrypt as a client's is not reported off the
// well-known port: it is most likely the SERVER's (same header, other keys),
// and reporting it would list the client's ephemeral port as a QUIC service.
func TestAnyPortQUICInitialThatIsNotAClientsIsNotReported(t *testing.T) {
	initial := encryptedQUICInitial(t, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, "dns.example.net", "doq")
	notAClients := append([]byte(nil), initial...)
	for i := len(notAClients) - 40; i < len(notAClients); i++ {
		notAClients[i] ^= 0xff // the tag no longer verifies under the client's keys
	}
	if got := anyPortUDP(t, nil, buildUDPData(t, 853, 50000, notAClients)); len(got) != 0 {
		t.Fatalf("got %d discoveries (port %d), want none", len(got), got[0].Port)
	}
	// On 443 the same datagram is still the version-only observation it was.
	if got := anyPortUDP(t, nil, buildUDPData(t, 50000, 443, notAClients)); len(got) != 1 {
		t.Fatalf("on 443 got %d discoveries, want the version-only one", len(got))
	}
}

// WireGuard on a port other than 51820: the handshake initiation names it.
func TestAnyPortWireGuardOnUnlistedPort(t *testing.T) {
	got := anyPortUDP(t, nil, buildUDPData(t, 50000, 41641, wgHandshakeInitiation()))
	if len(got) != 1 || got[0].Version != "WireGuard" || got[0].Port != 41641 {
		t.Fatalf("got %+v, want one WireGuard observation on 41641", got)
	}
	if got[0].RawMetadata[identifiedByKey] != identifiedByHandshake {
		t.Errorf("%s not set", identifiedByKey)
	}
	// Transport data carries no signature worth trusting off the port.
	if got := anyPortUDP(t, nil, buildUDPData(t, 50000, 41641, wgTransportData())); len(got) != 0 {
		t.Errorf("transport data on an unlisted port produced %d discoveries", len(got))
	}
	// The decoder's own switch still governs.
	if got := anyPortUDP(t, func(c *config.Config) { c.Capture.EnableWireGuard = false }, buildUDPData(t, 50000, 41641, wgHandshakeInitiation())); len(got) != 0 {
		t.Errorf("with enableWireGuard off got %d discoveries", len(got))
	}
}

// A capture file is read without the capture filter when any-port recognition
// is on, so a connection on a port no table names is decoded whole,
// certificate included; with it off the port filter still decides.
func TestRunFileDecodesAnUnlistedPortWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unlisted.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	var flight []byte
	flight = append(flight, handshakeRecord(0x02, buildServerHello(0x0303, 0xC02F, 0))...)
	flight = append(flight, handshakeRecord(0x0B, certificateMsg(testCertDER(t, "example.com")))...)
	flight = append(flight, handshakeRecord(0x0E, nil)...)
	server := tlsRecord(0x16, flight)
	hello := clientHelloRecord()
	ts := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	const cISN, sISN = uint32(1000), uint32(9000)
	for _, p := range []gopacket.Packet{
		tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, cISN, 0, true, nil),
		tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, sISN, cISN+1, true, nil),
		tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, anyPortServerPort, cISN+1, sISN+1, false, hello),
		tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, sISN+1, cISN+1+uint32(len(hello)), false, server[:80]),
		tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, bidiClientPort, sISN+1+80, cISN+1+uint32(len(hello)), false, server[80:]),
	} {
		ts = ts.Add(time.Millisecond)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(p.Data()), Length: len(p.Data())}, p.Data()); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	read := func(anyPort bool) []*models.CryptoDiscovery {
		cfg := fileCaptureConfig()
		cfg.Capture.AnyPortHandshakes = anyPort
		pc := NewFileCapture(cfg)
		done := make(chan []*models.CryptoDiscovery)
		go func() {
			var out []*models.CryptoDiscovery
			for d := range pc.GetDiscoveries() {
				out = append(out, d)
			}
			done <- out
		}()
		if err := pc.RunFile(context.Background(), path); err != nil {
			t.Fatalf("RunFile: %v", err)
		}
		return <-done
	}

	got := protocolDiscoveries(read(true), "TLS")
	if len(got) != 1 {
		t.Fatalf("got %d TLS discoveries, want 1", len(got))
	}
	if certs, _ := got[0].RawMetadata["certificates"].([]interface{}); len(certs) != 1 || got[0].Port != anyPortServerPort {
		t.Errorf("port %d, certificates %v: want the one-certificate chain on %d", got[0].Port, got[0].RawMetadata["certificates"], anyPortServerPort)
	}
	if off := read(false); len(off) != 0 {
		t.Errorf("with anyPortHandshakes off the file yielded %d discoveries, want none", len(off))
	}
}

// The flow table forgets what has gone quiet and never grows without bound.
func TestAnyPortFlowTableIsBounded(t *testing.T) {
	a := newAnyPortFlows()
	hello := clientHelloRecord()
	at := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for i := 0; i < anyPortMaxFlows+500; i++ {
		p := tcpSegment(t, bidiClientIP, bidiServerIP, 1024+i%60000, 6000+i/60000, 1, 1, false, hello)
		tcp := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
		if v := a.classify(p.NetworkLayer().NetworkFlow(), tcp, at.Add(time.Duration(i)*time.Millisecond)); v.protocol != protoTLS || !v.prime {
			t.Fatalf("flow %d: verdict %+v, want a new TLS flow", i, v)
		}
		if len(a.flows) > anyPortMaxFlows {
			t.Fatalf("flow table holds %d entries, over the bound of %d", len(a.flows), anyPortMaxFlows)
		}
	}
	a.evictOlderThan(at.Add(time.Hour))
	if len(a.flows) != 0 {
		t.Fatalf("%d flows survive an eviction an hour past the last packet", len(a.flows))
	}
}

func TestAnyPortIsOnByDefault(t *testing.T) {
	t.Setenv("ANY_PORT_HANDSHAKES", "")
	t.Setenv("HANDSHAKE_PACKETS_ONLY", "")
	cfg := config.Load()
	if !cfg.Capture.AnyPortHandshakes || cfg.Capture.HandshakePacketsOnly {
		t.Fatalf("defaults: anyPortHandshakes=%v handshakePacketsOnly=%v, want true and false", cfg.Capture.AnyPortHandshakes, cfg.Capture.HandshakePacketsOnly)
	}
	t.Setenv("ANY_PORT_HANDSHAKES", "false")
	if config.Load().Capture.AnyPortHandshakes {
		t.Fatal("ANY_PORT_HANDSHAKES=false did not turn it off")
	}
}

// Each length in a hello's framing is checked on its own: a payload that
// begins 16 03 and names a hello type is still not a hello when the record or
// the message could not hold one.
func TestTLSHelloKind(t *testing.T) {
	hello := clientHelloRecord()
	with := func(mutate func(b []byte)) []byte {
		b := append([]byte(nil), hello...)
		mutate(b)
		return b
	}
	for name, tc := range map[string]struct {
		payload []byte
		want    byte
	}{
		"ClientHello":                  {hello, 0x01},
		"ServerHello":                  {tls13ServerFlight(), 0x02},
		"record too short for a hello": {with(func(b []byte) { b[3], b[4] = 0x00, 0x10 }), 0},
		"record longer than allowed":   {with(func(b []byte) { b[3], b[4] = 0xff, 0xff }), 0},
		"message too short":            {with(func(b []byte) { b[6], b[7], b[8] = 0, 0, 8 }), 0},
		"message absurdly long":        {with(func(b []byte) { b[6] = 0xff }), 0},
		"hello version not 3.x":        {with(func(b []byte) { b[9] = 0x02 }), 0},
		"record version not 3.x":       {with(func(b []byte) { b[1] = 0x02 }), 0},
		"other handshake type":         {with(func(b []byte) { b[5] = 0x0b }), 0},
		"not a handshake record":       {with(func(b []byte) { b[0] = 0x17 }), 0},
		"truncated":                    {hello[:10], 0},
	} {
		if got := tlsHelloKind(tc.payload); got != tc.want {
			t.Errorf("%s: tlsHelloKind = %d, want %d", name, got, tc.want)
		}
	}
}
