package capture

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// TLS on the industrial ports.
//
// These tests drive the REAL capture path (analyzePacket, the assemblers, the
// decoders, Stop) with whole connections in both directions. The TLS ones are
// genuine: a crypto/tls client and server talk over a pipe, and the bytes each
// wrote become the segments. The server's flight, the certificate and the
// ciphertext after it are therefore what a real peer sends.

// otTLSPort is one industrial TCP port: the switch that turns its plaintext
// decoder on, a request its decoder reads, and the record that makes.
type otTLSPort struct {
	port              int
	enable            func(*config.CaptureConfig)
	request           []byte
	protocol, version string
}

func otTLSPorts() []otTLSPort {
	return []otTLSPort{
		{102, func(c *config.CaptureConfig) { c.EnableMMS = true }, buildCRPDU([]byte{0x00, 0x01}, []byte{0x00, 0x02}), "MMS", ""},
		{502, func(c *config.CaptureConfig) { c.EnableModbus = true }, buildModbusFrame(7, 1, 3, 4), "Modbus", "ModbusTCP"},
		{4840, func(c *config.CaptureConfig) { c.EnableOPCUA = true }, buildOPCUAOPN("http://opcfoundation.org/UA/SecurityPolicy#None"), "OPC_UA", "None"},
		{5094, func(c *config.CaptureConfig) { c.EnableHARTIP = true }, buildHARTIPMessage(0, 0, 0, 1, 5), "HART_IP", "HART-IP"},
		{20000, func(c *config.CaptureConfig) { c.EnableDNP3 = true }, buildDNP3Frame(1, 2, []byte{0xC0, 0xC0, 0x01, 0x3C, 0x02, 0x06}), "DNP3", "DNP3-Plaintext"},
		{44818, func(c *config.CaptureConfig) { c.EnableENIP = true }, buildENIPHeader(0x0065, 4, 0, 0), "EtherNet_IP", "CIP"},
	}
}

// otTLSConfig turns every industrial decoder on.
func otTLSConfig(mutate func(*config.CaptureConfig)) *config.Config {
	cfg := plainConfig()
	for _, p := range otTLSPorts() {
		p.enable(&cfg.Capture)
	}
	if mutate != nil {
		mutate(&cfg.Capture)
	}
	return cfg
}

// step is one write of a connection, in the order they were made.
type step struct {
	fromServer bool
	data       []byte
}

type recordingConn struct {
	net.Conn
	mu         *sync.Mutex
	steps      *[]step
	fromServer bool
}

func (c recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	*c.steps = append(*c.steps, step{c.fromServer, append([]byte(nil), p...)})
	c.mu.Unlock()
	return c.Conn.Write(p)
}

const otServerName = "outstation.example.test"

// otCertificate is a P-256 leaf, minted once: what is checked is that it
// arrives, not what is in it.
var otCertificate = sync.OnceValue(func() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: otServerName},
		DNSNames:     []string{otServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
})

// realTLS is a complete TLS connection of the given version, with messages
// request/response pairs of application data after the handshake.
func realTLS(t *testing.T, version uint16, messages int, clientCert bool) []step {
	t.Helper()
	var (
		steps []step
		mu    sync.Mutex
	)
	cp, sp := net.Pipe()
	deadline := time.Now().Add(20 * time.Second)
	_ = cp.SetDeadline(deadline)
	_ = sp.SetDeadline(deadline)
	serverCfg := &tls.Config{Certificates: []tls.Certificate{otCertificate()}, MinVersion: version, MaxVersion: version}
	clientCfg := &tls.Config{InsecureSkipVerify: true, ServerName: otServerName, MinVersion: version, MaxVersion: version, //nolint:gosec // a test peer
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	if clientCert {
		serverCfg.ClientAuth = tls.RequireAnyClientCert
		clientCfg.Certificates = serverCfg.Certificates
	}
	client := tls.Client(recordingConn{cp, &mu, &steps, false}, clientCfg)
	server := tls.Server(recordingConn{sp, &mu, &steps, true}, serverCfg)
	msg := buildDNP3Frame(1, 2, []byte{0xC0, 0xC0, 0x01, 0x3C, 0x02, 0x06})
	errs := make(chan error, 1)
	go func() {
		buf := make([]byte, len(msg))
		if err := server.Handshake(); err != nil {
			errs <- err
			return
		}
		for i := 0; i < messages; i++ {
			if _, err := server.Read(buf); err != nil {
				errs <- err
				return
			}
			if _, err := server.Write(msg); err != nil {
				errs <- err
				return
			}
		}
		errs <- nil
	}()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	buf := make([]byte, len(msg))
	for i := 0; i < messages; i++ {
		if _, err := client.Write(msg); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if _, err := client.Read(buf); err != nil {
			t.Fatalf("client read: %v", err)
		}
	}
	if err := <-errs; err != nil {
		t.Fatalf("server: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return append([]step(nil), steps...)
}

// otTLSPackets turns a connection's writes into its packets: the TCP handshake,
// segments of at most size bytes, and a FIN from each side.
func otTLSPackets(t *testing.T, clientPort, serverPort, size int, steps []step) []gopacket.Packet {
	t.Helper()
	cSeq, sSeq := uint32(1000), uint32(9000)
	pkts := []gopacket.Packet{
		tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, serverPort, cSeq, 0, true, nil),
		tcpSegment(t, bidiServerIP, bidiClientIP, serverPort, clientPort, sSeq, cSeq+1, true, nil),
	}
	cSeq++
	sSeq++
	for _, st := range steps {
		for data := st.data; len(data) > 0; {
			n := min(size, len(data))
			if st.fromServer {
				pkts = append(pkts, tcpSegment(t, bidiServerIP, bidiClientIP, serverPort, clientPort, sSeq, cSeq, false, data[:n]))
				sSeq += uint32(n)
			} else {
				pkts = append(pkts, tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, serverPort, cSeq, sSeq, false, data[:n]))
				cSeq += uint32(n)
			}
			data = data[n:]
		}
	}
	return append(pkts,
		finSegment(t, bidiClientIP, bidiServerIP, clientPort, serverPort, cSeq, sSeq),
		finSegment(t, bidiServerIP, bidiClientIP, serverPort, clientPort, sSeq, cSeq+1))
}

// otTLSCapture decodes packets and stops the capture, as a sensor does, and
// returns every record of any protocol.
func otTLSCapture(cfg *config.Config, pkts []gopacket.Packet) []*models.CryptoDiscovery {
	pc := NewPacketCapture(cfg)
	for _, p := range pkts {
		pc.analyzePacket(p, "eth0")
	}
	pc.Stop()
	var out []*models.CryptoDiscovery
	for d := range pc.GetDiscoveries() {
		out = append(out, d)
	}
	return out
}

// assertOneTLSRecord checks that a genuine connection to port made exactly one
// record, of TLS, with everything both sides negotiated.
func assertOneTLSRecord(t *testing.T, got []*models.CryptoDiscovery, port int, version uint16) *models.CryptoDiscovery {
	t.Helper()
	if len(got) != 1 {
		for _, d := range got {
			t.Logf("record: %s %q %s -> %s:%d", d.Protocol, d.Version, d.SourceIP, d.DestIP, d.Port)
		}
		t.Fatalf("got %d records of one connection, want exactly 1", len(got))
	}
	d := got[0]
	if d.Protocol != "TLS" || d.SourceIP != bidiClientIP || d.DestIP != bidiServerIP || d.Port != port {
		t.Errorf("record is %s %s -> %s:%d, want TLS %s -> %s:%d", d.Protocol, d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP, port)
	}
	wantVersion, wantCipher, wantCerts := "TLS 1.3", "TLS_AES_128_GCM_SHA256", 0
	if version == tls.VersionTLS12 {
		wantVersion, wantCipher, wantCerts = "TLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 1
	}
	if d.Version != wantVersion || d.CipherSuite != wantCipher {
		t.Errorf("negotiated %q %q, want %q %q", d.Version, d.CipherSuite, wantVersion, wantCipher)
	}
	if n := certificatesOf(d); n != wantCerts {
		t.Errorf("%d certificates, want %d", n, wantCerts)
	}
	if d.RawMetadata["sni"] != otServerName {
		t.Errorf("sni = %v, want %s (the client's half)", d.RawMetadata["sni"], otServerName)
	}
	types := handshakeTypesOf(d)
	if !types["ClientHello"] || !types["ServerHello"] {
		t.Errorf("handshake_types = %v, want both hellos", d.RawMetadata["handshake_types"])
	}
	if d.RawMetadata[identifiedByKey] != identifiedByHandshake {
		t.Errorf("%s = %v, want %q: the port does not say TLS", identifiedByKey, d.RawMetadata[identifiedByKey], identifiedByHandshake)
	}
	if ot, _ := d.RawMetadata["ot_security"].(map[string]interface{}); ot["ot_confidentiality_state"] != "unknown" {
		t.Errorf("ot_confidentiality_state = %v, want unknown: a selected cipher is a capability only", ot["ot_confidentiality_state"])
	}
	return d
}

func tlsVersions() map[string]uint16 {
	return map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13}
}

// Every industrial port, both versions, each way the capture may be set.
func TestOTPortTLSIsRecordedFromBothDirections(t *testing.T) {
	modes := map[string]func(*config.CaptureConfig){
		"any-port off":           nil,
		"any-port on":            func(c *config.CaptureConfig) { c.AnyPortHandshakes = true },
		"handshake packets only": func(c *config.CaptureConfig) { c.HandshakePacketsOnly = true },
	}
	for name, version := range tlsVersions() {
		steps := realTLS(t, version, 3, false)
		for _, p := range otTLSPorts() {
			for mode, mutate := range modes {
				t.Run(fmt.Sprintf("%s/%d/%s", name, p.port, mode), func(t *testing.T) {
					pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, steps)
					assertOneTLSRecord(t, otTLSCapture(otTLSConfig(mutate), pkts), p.port, version)
				})
			}
		}
	}
}

// A decoder that is off leaves its port to TLS alone, whether or not any-port
// recognition is on: the TLS is recorded and the plaintext is not.
func TestOTPortTLSIsRecordedWithTheDecoderOff(t *testing.T) {
	for name, version := range tlsVersions() {
		steps := realTLS(t, version, 1, false)
		for _, p := range otTLSPorts() {
			for _, anyPort := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%d/any-port=%v", name, p.port, anyPort), func(t *testing.T) {
					cfg := plainConfig()
					cfg.Capture.AnyPortHandshakes = anyPort
					assertOneTLSRecord(t, otTLSCapture(cfg, otTLSPackets(t, bidiClientPort, p.port, 1400, steps)), p.port, version)
					if got := otTLSCapture(cfg, otTLSPackets(t, bidiClientPort, p.port, 1400, []step{{false, p.request}})); len(got) != 0 {
						t.Errorf("a plaintext connection made %d records with the decoder off, want none", len(got))
					}
				})
			}
		}
	}
}

// With the decoder off, the live filter admits the hellos and no SYN.
func TestOTPortTLSWithTheDecoderOffNeedsOnlyTheHellos(t *testing.T) {
	cfg := plainConfig()
	cfg.Capture.AnyPortHandshakes = true
	pc := NewPacketCapture(cfg)
	defer pc.cancel()
	hello := clientHelloRecord()
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 20000, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 20000, bidiClientPort, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight()), "eth0")
	got := drainDiscoveries(pc)
	if len(got) != 1 || got[0].Protocol != "TLS" || got[0].Version != "TLS 1.3" || got[0].Port != 20000 {
		t.Fatalf("got %d records, want one TLS 1.3 record of port 20000 at once", len(got))
	}
}

// The client's certificate is read from the client's half.
func TestOTPortMutualTLS(t *testing.T) {
	steps := realTLS(t, tls.VersionTLS12, 1, true)
	got := otTLSCapture(otTLSConfig(nil), otTLSPackets(t, bidiClientPort, 20000, 1400, steps))
	for _, d := range got {
		if d.Protocol != "TLS" {
			t.Errorf("a TLS connection made a %s record", d.Protocol)
		}
	}
	if len(got) == 0 || got[len(got)-1].RawMetadata["mtls_detected"] != true {
		t.Fatalf("got %d records, want the last to say a client certificate was presented", len(got))
	}
}

// Ports no table names are found by the any-port recogniser, 19998 and 19999
// among them, and are not when it is off.
func TestTLSNextToTheDNP3PortNeedsAnyPortRecognition(t *testing.T) {
	for name, version := range tlsVersions() {
		steps := realTLS(t, version, 1, false)
		for _, port := range []int{19998, 19999} {
			t.Run(fmt.Sprintf("%s/%d", name, port), func(t *testing.T) {
				pkts := otTLSPackets(t, bidiClientPort, port, 1400, steps)
				on := otTLSConfig(func(c *config.CaptureConfig) { c.AnyPortHandshakes = true })
				assertOneTLSRecord(t, otTLSCapture(on, pkts), port, version)
				if got := otTLSCapture(otTLSConfig(nil), pkts); len(got) != 0 {
					t.Errorf("%d records with any-port recognition off, want none", len(got))
				}
			})
		}
	}
}

// withoutIDs is a record without what differs from one run to the next.
func withoutIDs(d *models.CryptoDiscovery) models.CryptoDiscovery {
	c := *d
	c.ID, c.SessionID, c.Timestamp, c.CreatedAt = "", "", time.Time{}, time.Time{}
	c.RawMetadata = map[string]interface{}{}
	for k, v := range d.RawMetadata {
		if k != "session_id" && k != "ot_security" {
			c.RawMetadata[k] = v
		}
	}
	return c
}

// Plaintext is decoded as it was: one record, of the client's request, however
// the request is cut into segments, and nothing from a server that answers in
// the same protocol. A decoder of its own, fed directly, says what the record
// has to be.
func TestOTPortPlaintextIsDecodedAsBefore(t *testing.T) {
	for _, p := range otTLSPorts() {
		for _, size := range []int{1400, 5, 1} {
			for _, anyPort := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%d-byte segments/any-port=%v", p.port, size, anyPort), func(t *testing.T) {
					cfg := otTLSConfig(func(c *config.CaptureConfig) { c.AnyPortHandshakes = anyPort })
					steps := []step{{false, p.request}, {true, p.request}, {false, p.request}, {true, p.request}}
					got := otTLSCapture(cfg, otTLSPackets(t, bidiClientPort, p.port, size, steps))
					if len(got) != 1 {
						t.Fatalf("got %d records, want 1", len(got))
					}
					d := got[0]
					if d.Protocol != p.protocol || d.Version != p.version || d.SourceIP != bidiClientIP || d.DestIP != bidiServerIP || d.Port != p.port {
						t.Errorf("record is %s %q %s -> %s:%d, want %s %q %s -> %s:%d",
							d.Protocol, d.Version, d.SourceIP, d.DestIP, d.Port, p.protocol, p.version, bidiClientIP, bidiServerIP, p.port)
					}
					if d.RawMetadata["interface"] != "eth0" {
						t.Errorf("interface = %v, want eth0", d.RawMetadata["interface"])
					}
					whole := otTLSCapture(otTLSConfig(nil), otTLSPackets(t, bidiClientPort, p.port, 1400, steps[:1]))
					if len(whole) != 1 || !reflect.DeepEqual(withoutIDs(d), withoutIDs(whole[0])) {
						t.Errorf("record differs from the one the request alone makes")
					}
				})
			}
		}
		// The server's half alone was never decoded.
		if got := otTLSCapture(otTLSConfig(nil), otTLSPackets(t, bidiClientPort, p.port, 1400, []step{{true, p.request}})); len(got) != 0 {
			t.Errorf("port %d: the server's half alone made %d records, want none", p.port, len(got))
		}
	}
}

// A Modbus transaction number can spell the first two bytes of a TLS record.
func TestModbusTransactionNumberLikeATLSRecordIsModbus(t *testing.T) {
	for _, tx := range []uint16{0x1403, 0x1503, 0x1603, 0x1703, 0x1803} {
		for _, size := range []int{1400, 4} {
			got := otTLSCapture(otTLSConfig(nil), otTLSPackets(t, bidiClientPort, 502, size, []step{{false, buildModbusFrame(tx, 1, 3, 4)}}))
			if len(got) != 1 || got[0].Protocol != "Modbus" {
				t.Errorf("transaction %#x in %d-byte segments: got %d records, want one Modbus record", tx, size, len(got))
			}
		}
	}
	// A request that never grows long enough to judge is still handed over.
	short := []byte{0x16, 0x03, 0, 0, 0, 4, 1}
	if got := tlsStartOf(short); got != tlsStartShort {
		t.Errorf("tlsStartOf(%x) = %v, want too short to say", short, got)
	}
}

// TLS and plaintext connections to one port, interleaved packet by packet.
func TestOTPortMixedConnections(t *testing.T) {
	for _, p := range otTLSPorts() {
		t.Run(fmt.Sprint(p.port), func(t *testing.T) {
			lists := [][]gopacket.Packet{
				otTLSPackets(t, 50001, p.port, 200, realTLS(t, tls.VersionTLS12, 2, false)),
				otTLSPackets(t, 50002, p.port, 1400, []step{{false, p.request}, {true, p.request}}),
				otTLSPackets(t, 50003, p.port, 1400, realTLS(t, tls.VersionTLS13, 2, false)),
				otTLSPackets(t, 50004, p.port, 6, []step{{false, p.request}, {true, p.request}}),
			}
			var pkts []gopacket.Packet
			for more := true; more; {
				more = false
				for i, l := range lists {
					if len(l) > 0 {
						pkts, lists[i], more = append(pkts, l[0]), l[1:], true
					}
				}
			}
			count := map[string]int{}
			for _, d := range otTLSCapture(otTLSConfig(nil), pkts) {
				count[d.Protocol]++
			}
			// One of each: an endpoint is reported once per protocol.
			if want := map[string]int{"TLS": 1, p.protocol: 1}; !reflect.DeepEqual(count, want) {
				t.Errorf("records by protocol = %v, want %v", count, want)
			}
		})
	}
}

// Segments out of order and sent twice, and records cut anywhere.
func TestOTPortTLSSurvivesReorderingAndRetransmission(t *testing.T) {
	for name, version := range tlsVersions() {
		steps := realTLS(t, version, 2, false)
		for _, p := range otTLSPorts() {
			for _, size := range []int{300, 7, 1} {
				t.Run(fmt.Sprintf("%s/%d/%d", name, p.port, size), func(t *testing.T) {
					pkts := otTLSPackets(t, bidiClientPort, p.port, size, steps)
					body := pkts[2 : len(pkts)-2]
					shuffled := append([]gopacket.Packet{}, pkts[:2]...)
					for i := 0; i+1 < len(body); i += 2 {
						shuffled = append(shuffled, body[i+1], body[i], body[i+1])
					}
					if len(body)%2 == 1 {
						shuffled = append(shuffled, body[len(body)-1])
					}
					shuffled = append(shuffled, pkts[len(pkts)-2:]...)
					assertOneTLSRecord(t, otTLSCapture(otTLSConfig(nil), shuffled), p.port, version)
				})
			}
		}
	}
}

// syncRecord is a TLS application-data record whose ciphertext holds, first
// thing, a complete frame of the port's plaintext protocol. Real ciphertext
// does this by chance; on a busy link chance is enough.
func syncRecord(frame []byte) []byte { return tlsRecord(0x17, frame) }

// Ciphertext that looks like a plaintext frame is not one: not after a
// handshake, and not in a connection joined part way through, on either side
// of a lost segment.
func TestOTPortCiphertextIsNeverPlaintext(t *testing.T) {
	for _, p := range otTLSPorts() {
		frames := bytes.Repeat(p.request, 4)
		app := []step{{false, syncRecord(frames)}, {true, syncRecord(frames)}, {false, syncRecord(frames)}, {false, frames}, {false, syncRecord(frames)}}
		t.Run(fmt.Sprintf("%d/after a handshake", p.port), func(t *testing.T) {
			steps := append(realTLS(t, tls.VersionTLS13, 1, false), app...)
			assertOneTLSRecord(t, otTLSCapture(otTLSConfig(nil), otTLSPackets(t, bidiClientPort, p.port, 1400, steps)), p.port, tls.VersionTLS13)
		})
		t.Run(fmt.Sprintf("%d/joined part way through", p.port), func(t *testing.T) {
			pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, app)[2:]
			if got := otTLSCapture(otTLSConfig(nil), pkts); len(got) != 0 {
				t.Errorf("a connection whose handshake was not captured made %d records (%s), want none", len(got), got[0].Protocol)
			}
		})
		t.Run(fmt.Sprintf("%d/hellos lost", p.port), func(t *testing.T) {
			pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, append([]step{{false, clientHelloRecord()}, {true, tls13ServerFlight()}}, app...))
			pkts = append(pkts[:2:2], pkts[4:]...)
			if got := otTLSCapture(otTLSConfig(nil), pkts); len(got) != 0 {
				t.Errorf("a connection whose hellos were lost made %d records (%s), want none", len(got), got[0].Protocol)
			}
		})
		t.Run(fmt.Sprintf("%d/only the server shows it is TLS", p.port), func(t *testing.T) {
			// All that was captured of the client is the middle of a record.
			for _, steps := range [][]step{{{true, syncRecord(frames)}, {false, frames}}, {{false, frames}, {true, syncRecord(frames)}}} {
				pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, steps)[2:]
				if got := otTLSCapture(otTLSConfig(nil), pkts); len(got) != 0 {
					t.Errorf("made %d records (%s), want none", len(got), got[0].Protocol)
				}
			}
		})
	}
}

// Plaintext joined part way through is decoded, as it was.
func TestOTPortPlaintextJoinedPartWayThrough(t *testing.T) {
	for _, p := range otTLSPorts() {
		pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, []step{{false, p.request}, {true, p.request}, {false, p.request}})[2:]
		got := otTLSCapture(otTLSConfig(nil), pkts)
		if len(got) != 1 || got[0].Protocol != p.protocol || got[0].DestIP != bidiServerIP {
			t.Errorf("port %d: got %d records, want one %s record of the server", p.port, len(got), p.protocol)
		}
	}
}

// A handshake whose SYN was missed is read, and joined to the answer, without
// waiting for the assembler to give up on the SYN.
func TestOTPortTLSWithoutTheSYN(t *testing.T) {
	for name, version := range tlsVersions() {
		t.Run(name, func(t *testing.T) {
			for _, p := range otTLSPorts() {
				pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, realTLS(t, version, 1, false))[2:]
				pc := NewPacketCapture(otTLSConfig(nil))
				for _, pkt := range pkts[:len(pkts)-2] {
					pc.analyzePacket(pkt, "eth0")
				}
				assertOneTLSRecord(t, drainDiscoveries(pc), p.port, version)
				pc.cancel()
				// Begun only at the server's answer, it is still the server's record.
				i := 0
				for tcpLayerOf(t, pkts[i]).SrcPort != layers.TCPPort(p.port) {
					i++
				}
				got := otTLSCapture(otTLSConfig(nil), pkts[i:])
				if len(got) != 1 || got[0].Protocol != "TLS" || got[0].DestIP != bidiServerIP || got[0].Port != p.port || got[0].CipherSuite == "" {
					t.Errorf("port %d, from the ServerHello on: got %d records, want one of the server's choice", p.port, len(got))
				}
			}
		})
	}
}

// A client that closes before the server's hello has been read does not get a
// record of its half alone.
func TestOTPortTLSClientClosesBeforeTheAnswer(t *testing.T) {
	for _, p := range otTLSPorts() {
		hello, flight := clientHelloRecord(), tls13ServerFlight()
		cEnd := 1001 + uint32(len(hello))
		pkts := otTLSPackets(t, bidiClientPort, p.port, 1400, []step{{false, hello}})[:3]
		pkts = append(pkts,
			finSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, p.port, cEnd, 9001),
			tcpSegment(t, bidiServerIP, bidiClientIP, p.port, bidiClientPort, 9001, cEnd+1, false, flight))
		got := otTLSCapture(otTLSConfig(nil), pkts)
		if len(got) != 1 || got[0].Version != "TLS 1.3" || !handshakeTypesOf(got[0])["ClientHello"] {
			t.Errorf("port %d: got %d records, want one with both halves", p.port, len(got))
		}
	}
}

// Both ends on the industrial port, as DNP3 peers may be: the hello says which
// is the server.
func TestOTPortTLSBetweenTwoIndustrialPorts(t *testing.T) {
	for _, clientPort := range []int{20000, 44818} {
		pkts := otTLSPackets(t, clientPort, 20000, 1400, realTLS(t, tls.VersionTLS12, 1, false))
		assertOneTLSRecord(t, otTLSCapture(otTLSConfig(nil), pkts), 20000, tls.VersionTLS12)
	}
}

// 44818 is inside the range Linux clients draw their ports from, so an
// ordinary HTTPS client is sometimes on it. That is one connection to 443.
func TestHTTPSClientOnAnIndustrialPortIsOneRecordOfTheServer(t *testing.T) {
	for _, version := range tlsVersions() {
		for _, port := range []int{443, 6443} {
			for _, skip := range []int{0, 2} { // with and without the SYNs
				pkts := otTLSPackets(t, 44818, port, 1400, realTLS(t, version, 1, false))[skip:]
				got := otTLSCapture(otTLSConfig(func(c *config.CaptureConfig) { c.AnyPortHandshakes = true }), pkts)
				if len(got) != 1 || got[0].Protocol != "TLS" || got[0].Port != port || got[0].DestIP != bidiServerIP || got[0].CipherSuite == "" {
					t.Errorf("port %d, without the first %d packets: got %d records, want one complete TLS record of it", port, skip, len(got))
				}
			}
		}
	}
}

// The same address and port pair used again, TLS the first time and plaintext
// the second, and the reverse.
func TestOTPortReusedByAConnectionOfTheOtherKind(t *testing.T) {
	p := otTLSPorts()[4] // DNP3
	secure := otTLSPackets(t, bidiClientPort, p.port, 1400, realTLS(t, tls.VersionTLS13, 1, false))
	plain := otTLSPackets(t, bidiClientPort, p.port, 1400, []step{{false, p.request}, {true, p.request}})
	for _, pkts := range [][]gopacket.Packet{append(secure[:len(secure):len(secure)], plain...), append(plain[:len(plain):len(plain)], secure...)} {
		count := map[string]int{}
		for _, d := range otTLSCapture(otTLSConfig(nil), pkts) {
			count[d.Protocol]++
		}
		if want := map[string]int{"TLS": 1, "DNP3": 1}; !reflect.DeepEqual(count, want) {
			t.Errorf("records by protocol = %v, want %v", count, want)
		}
	}
}

// A capture file goes through the same routing, with the standalone defaults
// and with --known-ports-only.
func TestOTPortTLSFromACaptureFile(t *testing.T) {
	for name, version := range tlsVersions() {
		steps := realTLS(t, version, 1, false)
		for _, anyPort := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/any-port=%v", name, anyPort), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "ot.pcap")
				f, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				w := pcapgo.NewWriter(f)
				if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
					t.Fatal(err)
				}
				at := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
				for i, p := range otTLSPorts() {
					for _, pkts := range [][]gopacket.Packet{
						otTLSPackets(t, 50001+2*i, p.port, 1400, steps),
						otTLSPackets(t, 50002+2*i, p.port, 1400, []step{{false, p.request}, {true, p.request}}),
					} {
						for _, pkt := range pkts {
							at = at.Add(time.Second)
							if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(pkt.Data()), Length: len(pkt.Data())}, pkt.Data()); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				pc := NewFileCapture(otTLSConfig(func(c *config.CaptureConfig) { c.AnyPortHandshakes = anyPort }))
				if err := pc.RunFile(context.Background(), path); err != nil {
					t.Fatal(err)
				}
				tlsByPort, plainByPort := map[int][]*models.CryptoDiscovery{}, map[int][]string{}
				for d := range pc.GetDiscoveries() {
					if d.Protocol == "TLS" {
						tlsByPort[d.Port] = append(tlsByPort[d.Port], d)
					} else {
						plainByPort[d.Port] = append(plainByPort[d.Port], d.Protocol)
					}
				}
				for _, p := range otTLSPorts() {
					assertOneTLSRecord(t, tlsByPort[p.port], p.port, version)
					if got := plainByPort[p.port]; !reflect.DeepEqual(got, []string{p.protocol}) {
						t.Errorf("port %d: plaintext records %v, want one %s", p.port, got, p.protocol)
					}
				}
			})
		}
	}
}

// State is let go: the connection table empties when connections go quiet, and
// is bounded when they come faster than that.
func TestOTConnectionTableIsBounded(t *testing.T) {
	pc := NewPacketCapture(otTLSConfig(nil))
	defer pc.cancel()
	for _, pkt := range otTLSPackets(t, bidiClientPort, 20000, 1400, realTLS(t, tls.VersionTLS13, 1, false)) {
		pc.analyzePacket(pkt, "eth0")
	}
	if n := len(pc.otTLS.byKey); n != 1 {
		t.Fatalf("%d connections in the table, want 1", n)
	}
	pc.flushAssemblersOlderThan(time.Now().Add(time.Minute))
	if n := len(pc.otTLS.byKey); n != 0 {
		t.Errorf("%d connections left after they went quiet, want none", n)
	}
	if n := len(pc.streamFactory.sessions) + len(pc.dnp3Factory.sessions); n != 0 {
		t.Errorf("%d decoder sessions left, want none", n)
	}

	table := newOTConnections(pc.streamFactory)
	factory := table.decoder(nil)
	ports := make([]byte, 4)
	binary.BigEndian.PutUint16(ports[2:], 20000)
	for i := 0; i < maxOTConnections+3000; i++ {
		binary.BigEndian.PutUint16(ports, uint16(i))
		src, dst := layers.NewIPEndpoint([]byte{198, 51, 100, byte(i >> 16)}), layers.NewIPEndpoint([]byte{203, 0, 113, 5})
		netFlow, _ := gopacket.FlowFromEndpoints(src, dst)
		portFlow, _ := gopacket.FlowFromEndpoints(layers.NewTCPPortEndpoint(layers.TCPPort(binary.BigEndian.Uint16(ports))), layers.NewTCPPortEndpoint(20000))
		factory.New(netFlow, portFlow)
	}
	if n := len(table.byKey); n > maxOTConnections {
		t.Errorf("table holds %d connections, want at most %d", n, maxOTConnections)
	}
}
