package capture

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/tcpassembly"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// The server's half of a connection.
//
// For SSH, SMB, a STARTTLS upgrade and Kerberos the answer is the half that
// describes the service: the server's identification string and algorithm
// lists, the SMB negotiate response, the ServerHello and certificate, the
// encryption type the KDC chose. analyzePacket classified a TCP segment by its
// DESTINATION port, so every one of those answers (destination: the client's
// ephemeral port) was dropped before a decoder saw it. These tests drive the
// real capture path with both halves of one connection.

// sshKexInitWith is one SSH_MSG_KEXINIT binary packet carrying the given
// name-lists (kex, host key, enc c2s, enc s2c, mac c2s, mac s2c).
func sshKexInitWith(lists ...string) []byte {
	payload := []byte{sshMsgKexInit}
	payload = append(payload, make([]byte, 16)...) // cookie
	for len(lists) < 6 {
		lists = append(lists, "")
	}
	for _, name := range append(lists, "none", "none", "", "") {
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

const (
	sshClientBanner = "SSH-2.0-OpenSSH_9.9"
	sshServerBanner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"
)

func sshClientKex() []byte {
	return sshKexInitWith(
		"mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256",
		"ssh-ed25519,rsa-sha2-512",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-512,hmac-sha2-256",
		"hmac-sha2-512,hmac-sha2-256",
	)
}

func sshServerKex() []byte {
	return sshKexInitWith(
		"diffie-hellman-group14-sha256,curve25519-sha256",
		"rsa-sha2-512,rsa-sha2-256",
		"aes256-gcm@openssh.com,aes128-ctr",
		"aes128-ctr,aes256-gcm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-256",
	)
}

// sshExchange feeds one SSH connection's opening through the real capture
// path: handshake, then each side's identification string and KEXINIT in the
// order given ("sb" server banner, "cb", "sk", "ck").
func sshExchange(t *testing.T, cfg *config.Config, clientPort, serverPort int, handshake bool, order ...string) (*PacketCapture, []*models.CryptoDiscovery) {
	t.Helper()
	pc := NewPacketCapture(cfg)
	t.Cleanup(pc.cancel)
	const clientISN, serverISN = uint32(1000), uint32(9000)
	if handshake {
		pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, serverPort, clientISN, 0, true, nil), "eth0")
		pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, serverPort, clientPort, serverISN, clientISN+1, true, nil), "eth0")
	}
	cSeq, sSeq := clientISN+1, serverISN+1
	for _, step := range order {
		var payload []byte
		fromServer := step[0] == 's'
		switch step {
		case "sb":
			payload = []byte(sshServerBanner + "\r\n")
		case "cb":
			payload = []byte(sshClientBanner + "\r\n")
		case "sk":
			payload = sshServerKex()
		case "ck":
			payload = sshClientKex()
		}
		if fromServer {
			pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, serverPort, clientPort, sSeq, cSeq, false, payload), "eth0")
			sSeq += uint32(len(payload))
		} else {
			pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, serverPort, cSeq, sSeq, false, payload), "eth0")
			cSeq += uint32(len(payload))
		}
	}
	return pc, drainDiscoveries(pc)
}

func flushSSH(pc *PacketCapture) []*models.CryptoDiscovery {
	pc.assemblerMu.Lock()
	pc.sshAssembler.FlushAll()
	pc.assembler.FlushAll()
	pc.assemblerMu.Unlock()
	return drainDiscoveries(pc)
}

func plainConfig() *config.Config {
	cfg := &config.Config{SensorID: "test-sensor"}
	cfg.Capture.DedupTTLMinutes = 1
	return cfg
}

// Both halves of an SSH connection on port 22 make ONE record of the server:
// its identification string, its offers, and what the two sides settled on.
// It is in hand as soon as both KEXINIT messages are (nothing is flushed).
func TestSSHBothHalvesMakeOneRecordOfTheServer(t *testing.T) {
	for _, order := range [][]string{
		{"sb", "cb", "ck", "sk"},
		{"cb", "sb", "sk", "ck"}, // the server's KEXINIT is read first
	} {
		_, got := sshExchange(t, plainConfig(), bidiClientPort, 22, true, order...)
		if len(got) != 1 {
			t.Fatalf("order %v: got %d discoveries, want exactly 1 without a flush", order, len(got))
		}
		d := got[0]
		if d.Protocol != "SSH" || d.DestIP != bidiServerIP || d.Port != 22 || d.SourceIP != bidiClientIP {
			t.Errorf("order %v: record is %s %s -> %s:%d, want SSH %s -> %s:22", order, d.Protocol, d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP)
		}
		for key, want := range map[string]string{
			"ssh_banner":             sshServerBanner,
			"ssh_client_banner":      sshClientBanner,
			"ssh_kex_algorithm":      "curve25519-sha256",
			"ssh_host_key_algorithm": "rsa-sha2-512",
			"ssh_encryption_alg_c2s": "aes256-gcm@openssh.com",
			"ssh_encryption_alg_s2c": "aes256-gcm@openssh.com",
			"ssh_mac_alg_c2s":        "hmac-sha2-256",
			"ssh_mac_alg_s2c":        "hmac-sha2-256",
		} {
			if d.RawMetadata[key] != want {
				t.Errorf("order %v: %s = %v, want %q", order, key, d.RawMetadata[key], want)
			}
		}
		if d.CipherSuite != "aes256-gcm@openssh.com" {
			t.Errorf("order %v: CipherSuite = %q, want the negotiated cipher", order, d.CipherSuite)
		}
		srv, _ := d.RawMetadata["ssh_kex_algorithms_server"].([]string)
		cli, _ := d.RawMetadata["ssh_kex_algorithms_client"].([]string)
		if len(srv) != 2 || srv[0] != "diffie-hellman-group14-sha256" {
			t.Errorf("order %v: server kex list = %v, want the server's own two", order, srv)
		}
		if len(cli) != 3 || cli[0] != "mlkem768x25519-sha256" {
			t.Errorf("order %v: client kex list = %v, want the client's own three", order, cli)
		}
		if hk, _ := d.RawMetadata["ssh_host_key_algs_server"].([]string); len(hk) != 2 {
			t.Errorf("order %v: server host key list = %v, want two", order, hk)
		}
	}
}

// The client's half alone never passes its software off as the server's.
func TestSSHClientHalfAloneClaimsNothingForTheServer(t *testing.T) {
	pc, got := sshExchange(t, plainConfig(), bidiClientPort, 22, true, "cb", "ck")
	got = append(got, flushSSH(pc)...)
	if len(got) != 1 {
		t.Fatalf("got %d discoveries, want 1", len(got))
	}
	d := got[0]
	if _, ok := d.RawMetadata["ssh_banner"]; ok {
		t.Errorf("ssh_banner = %v from a capture that never saw the server speak", d.RawMetadata["ssh_banner"])
	}
	if d.RawMetadata["ssh_client_banner"] != sshClientBanner {
		t.Errorf("ssh_client_banner = %v, want %q", d.RawMetadata["ssh_client_banner"], sshClientBanner)
	}
	if _, ok := d.RawMetadata["ssh_kex_algorithm"]; ok {
		t.Errorf("a negotiated algorithm was reported from one side's offer alone")
	}
	if d.DestIP != bidiServerIP || d.Port != 22 {
		t.Errorf("endpoint = %s:%d, want %s:22", d.DestIP, d.Port, bidiServerIP)
	}
}

// One direction closing does not report the connection while the other is
// still open: the half that closed first would be all the record ever held,
// because the endpoint is then deduplicated.
func TestSSHRecordWaitsForTheLastDirection(t *testing.T) {
	discoveries := make(chan *models.CryptoDiscovery, 4)
	f := NewSSHStreamFactory(discoveries, "test-sensor", nil)
	client := layers.NewIPEndpoint([]byte{192, 0, 2, 10})
	server := layers.NewIPEndpoint([]byte{203, 0, 113, 5})
	netFlow, _ := gopacket.FlowFromEndpoints(client, server)
	ports, _ := gopacket.FlowFromEndpoints(layers.NewTCPPortEndpoint(50123), layers.NewTCPPortEndpoint(22))
	c2s := f.New(netFlow, ports)
	s2c := f.New(netFlow.Reverse(), ports.Reverse())

	c2s.Reassembled([]tcpassembly.Reassembly{{Bytes: []byte(sshClientBanner + "\r\n")}})
	c2s.ReassemblyComplete()
	if n := len(discoveries); n != 0 {
		t.Fatalf("%d discoveries after the client's direction closed with the server's still open, want none yet", n)
	}
	s2c.Reassembled([]tcpassembly.Reassembly{{Bytes: []byte(sshServerBanner + "\r\n")}})
	s2c.ReassemblyComplete()
	if n := len(discoveries); n != 1 {
		t.Fatalf("%d discoveries after both directions closed, want 1", n)
	}
	d := <-discoveries
	if d.RawMetadata["ssh_banner"] != sshServerBanner || d.RawMetadata["ssh_client_banner"] != sshClientBanner {
		t.Errorf("banners = %v / %v, want both sides'", d.RawMetadata["ssh_banner"], d.RawMetadata["ssh_client_banner"])
	}
	if len(f.sessions) != 0 {
		t.Errorf("%d sessions left after both directions closed, want none", len(f.sessions))
	}
}

// On a port no table names, the side that answered the connection request is
// the server, even when its port is the HIGHER one. The filter delivers the
// SYN-ACK (and nothing else of the handshake) for exactly this.
func TestSSHServerOnAnUnlistedPortIsTheSideThatAccepted(t *testing.T) {
	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	const cISN, sISN = uint32(1000), uint32(9000)
	// server on 61000, client on 40000: a port-order guess says the reverse
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortHighServer, anyPortLowClient, sISN, cISN+1, true, nil), "eth0")
	sb, cb := []byte(sshServerBanner+"\r\n"), []byte(sshClientBanner+"\r\n")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortHighServer, anyPortLowClient, sISN+1, cISN+1, false, sb), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, anyPortLowClient, anyPortHighServer, cISN+1, sISN+1, false, cb), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, anyPortLowClient, anyPortHighServer, cISN+1+uint32(len(cb)), sISN+1, false, sshClientKex()), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortHighServer, anyPortLowClient, sISN+1+uint32(len(sb)), cISN+1, false, sshServerKex()), "eth0")

	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d discoveries, want exactly 1 without a flush", len(got))
	}
	d := got[0]
	if d.Protocol != "SSH" || d.DestIP != bidiServerIP || d.Port != anyPortHighServer {
		t.Fatalf("record is %s %s:%d, want SSH %s:%d", d.Protocol, d.DestIP, d.Port, bidiServerIP, anyPortHighServer)
	}
	if d.RawMetadata["ssh_banner"] != sshServerBanner {
		t.Errorf("ssh_banner = %v, want the server's %q", d.RawMetadata["ssh_banner"], sshServerBanner)
	}
	if d.RawMetadata[identifiedByKey] != identifiedByHandshake {
		t.Errorf("%s = %v, want %q", identifiedByKey, d.RawMetadata[identifiedByKey], identifiedByHandshake)
	}
	if d.RawMetadata["ssh_kex_algorithm"] != "curve25519-sha256" {
		t.Errorf("ssh_kex_algorithm = %v, want curve25519-sha256", d.RawMetadata["ssh_kex_algorithm"])
	}
}

// The listener table is bounded.
func TestListenerTableIsBounded(t *testing.T) {
	a := newAnyPortFlows()
	now := time.Now()
	for i := 0; i < anyPortMaxListeners+5000; i++ {
		ep := layers.NewIPEndpoint([]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		a.noteListener(ep, 22, now.Add(time.Duration(i)*time.Millisecond))
	}
	if n := len(a.listeners); n > anyPortMaxListeners {
		t.Fatalf("listener table holds %d entries, want at most %d", n, anyPortMaxListeners)
	}
}

// smb2NegotiateResponse frames an SMB2 NEGOTIATE response naming dialect.
func smb2NegotiateResponse(dialect uint16, securityMode uint16) []byte {
	smb := make([]byte, 64+65)
	copy(smb, smb2Magic)
	binary.LittleEndian.PutUint16(smb[12:], smb2CommandNegotiate)
	binary.LittleEndian.PutUint32(smb[16:], 0x01) // response
	body := smb[64:]
	binary.LittleEndian.PutUint16(body[0:], 65)
	binary.LittleEndian.PutUint16(body[2:], securityMode)
	binary.LittleEndian.PutUint16(body[4:], dialect)
	binary.LittleEndian.PutUint32(body[24:], smbCapabilityEncryption)
	return append([]byte{0, byte(len(smb) >> 16), byte(len(smb) >> 8), byte(len(smb))}, smb...)
}

// The SMB decoder reads the negotiate RESPONSE, which only the server sends.
// With replies routed it reports the dialect; and when the client opened with
// an SMB1 multi-protocol negotiate, it reports the dialect of the server's
// SECOND answer, not the "ask again" wildcard of the first.
func TestSMBNegotiateResponseIsReadFromTheServer(t *testing.T) {
	cfg := plainConfig()
	cfg.Capture.EnableSMB = true
	pc := NewPacketCapture(cfg)
	defer pc.cancel()
	const cISN, sISN = uint32(1000), uint32(9000)
	smb1 := append([]byte{0, 0, 0, 40, 0xFF, 'S', 'M', 'B', 0x72}, make([]byte, 35)...)
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 445, cISN, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 445, bidiClientPort, sISN, cISN+1, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 445, cISN+1, sISN+1, false, smb1), "eth0")
	if got := drainDiscoveries(pc); len(got) != 0 {
		t.Fatalf("the client's request alone produced %d discoveries, want none", len(got))
	}
	// The server's stream: a message that is not SMB2 at all (stepped over),
	// then the wildcard answer, then the real one.
	wildcard := append(append([]byte{}, smb1...), smb2NegotiateResponse(smb2DialectWildcard, smbSecurityModeSigningEnabled)...)
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 445, bidiClientPort, sISN+1, cISN+41, false, wildcard), "eth0")
	if got := drainDiscoveries(pc); len(got) != 0 {
		t.Fatalf("the wildcard answer produced %d discoveries, want none: it names no dialect", len(got))
	}
	real := smb2NegotiateResponse(0x0302, smbSecurityModeSigningEnabled|smbSecurityModeSigningRequired)
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 445, bidiClientPort, sISN+1+uint32(len(wildcard)), cISN+41, false, real), "eth0")

	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d discoveries, want exactly 1", len(got))
	}
	d := got[0]
	if d.Protocol != "SMB" || d.DestIP != bidiServerIP || d.Port != 445 || d.SourceIP != bidiClientIP {
		t.Errorf("record is %s %s -> %s:%d, want SMB %s -> %s:445", d.Protocol, d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP)
	}
	if d.RawMetadata["smb_dialect_revision"] != uint16(0x0302) {
		t.Errorf("smb_dialect_revision = %#v, want 0x0302", d.RawMetadata["smb_dialect_revision"])
	}
	if d.RawMetadata["signing_required"] != true || d.RawMetadata["encryption_supported"] != true {
		t.Errorf("signing_required=%v encryption_supported=%v, want both true", d.RawMetadata["signing_required"], d.RawMetadata["encryption_supported"])
	}
}

// starttlsExchange feeds one connection on a STARTTLS port through the real
// capture path. Each step is a direction ('c' or 's') and its bytes.
type starttlsStep struct {
	fromServer bool
	payload    []byte
}

func starttlsExchange(t *testing.T, port int, steps ...starttlsStep) (*PacketCapture, []*models.CryptoDiscovery) {
	t.Helper()
	cfg := plainConfig()
	cfg.Capture.EnableSTARTTLS = true
	pc := NewPacketCapture(cfg)
	t.Cleanup(pc.cancel)
	const cISN, sISN = uint32(1000), uint32(9000)
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, port, cISN, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, port, bidiClientPort, sISN, cISN+1, true, nil), "eth0")
	cSeq, sSeq := cISN+1, sISN+1
	for _, st := range steps {
		if st.fromServer {
			pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, port, bidiClientPort, sSeq, cSeq, false, st.payload), "eth0")
			sSeq += uint32(len(st.payload))
		} else {
			pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, port, cSeq, sSeq, false, st.payload), "eth0")
			cSeq += uint32(len(st.payload))
		}
	}
	return pc, drainDiscoveries(pc)
}

func tls12ServerFlight(t *testing.T, cn string) []byte {
	var flight []byte
	flight = append(flight, handshakeRecord(0x02, buildServerHello(0x0303, 0xC02F, 0))...)
	flight = append(flight, handshakeRecord(0x0B, certificateMsg(testCertDER(t, cn)))...)
	flight = append(flight, handshakeRecord(0x0E, nil)...) // ServerHelloDone
	return tlsRecord(0x16, flight)
}

// An SMTP connection that upgrades: the record carries what the SERVER
// negotiated and the certificate it presented, joined to the client's hello.
// The upgraded bytes are read by the TLS decoder itself.
func TestSTARTTLSUpgradeIsReadFromBothDirections(t *testing.T) {
	pc, got := starttlsExchange(t, 25,
		starttlsStep{true, []byte("220 mail.example.com ESMTP\r\n")},
		starttlsStep{false, []byte("EHLO client.example.net\r\n")},
		starttlsStep{true, []byte("250-mail.example.com\r\n250-PIPELINING\r\n250 STARTTLS\r\n")},
		starttlsStep{false, []byte("STARTTLS\r\n")},
		starttlsStep{true, []byte("220 2.0.0 Ready to start TLS\r\n")},
		starttlsStep{false, clientHelloRecord()},
		starttlsStep{true, tls12ServerFlight(t, "mail.example.com")},
	)
	pc.assemblerMu.Lock()
	pc.starttlsAssembler.FlushAll()
	pc.assemblerMu.Unlock()
	got = append(got, drainDiscoveries(pc)...)
	if len(got) != 1 {
		t.Fatalf("got %d discoveries, want exactly 1 (both directions joined)", len(got))
	}
	d := got[0]
	if d.Protocol != "TLS" || d.DestIP != bidiServerIP || d.Port != 25 || d.SourceIP != bidiClientIP {
		t.Errorf("record is %s %s -> %s:%d, want TLS %s -> %s:25", d.Protocol, d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP)
	}
	if d.Version != "TLS 1.2" || d.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("version=%q cipher=%q, want the ServerHello's TLS 1.2 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", d.Version, d.CipherSuite)
	}
	if d.RawMetadata["starttls_detected"] != true || d.RawMetadata["starttls_protocol"] != "SMTP" || d.RawMetadata["starttls_port"] != 25 {
		t.Errorf("starttls markers = %v/%v/%v, want true/SMTP/25", d.RawMetadata["starttls_detected"], d.RawMetadata["starttls_protocol"], d.RawMetadata["starttls_port"])
	}
	if d.RawMetadata["sni"] != "example.com" {
		t.Errorf("sni = %v, want example.com (the client's half)", d.RawMetadata["sni"])
	}
	certs, _ := d.RawMetadata["certificates"].([]interface{})
	if len(certs) != 1 {
		t.Fatalf("certificates = %v, want the server's one-certificate chain", d.RawMetadata["certificates"])
	}
	if leaf, _ := certs[0].(map[string]interface{}); leaf["subject_dn"] != "CN=mail.example.com" {
		t.Errorf("leaf subject_dn = %v, want CN=mail.example.com", leaf["subject_dn"])
	}
}

// PostgreSQL: the server's go-ahead is one byte, so nothing in its own stream
// says "upgrade". It is told by the client's SSLRequest, and its ServerHello is
// found whichever of the two directions is processed first.
func TestSTARTTLSServerDirectionFollowsTheClientsRequest(t *testing.T) {
	sslRequest := []byte{0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F}
	for name, steps := range map[string][]starttlsStep{
		"wire order": {
			{false, sslRequest}, {true, []byte("S")},
			{false, clientHelloRecord()}, {true, tls13ServerFlight()},
		},
		"server hello processed before the client hello": {
			{false, sslRequest}, {true, []byte("S")},
			{true, tls13ServerFlight()}, {false, clientHelloRecord()},
		},
	} {
		_, got := starttlsExchange(t, 5432, steps...)
		if len(got) != 1 {
			t.Fatalf("%s: got %d discoveries, want exactly 1 without a flush", name, len(got))
		}
		d := got[0]
		if d.DestIP != bidiServerIP || d.Port != 5432 {
			t.Errorf("%s: endpoint = %s:%d, want %s:5432", name, d.DestIP, d.Port, bidiServerIP)
		}
		if d.Version != "TLS 1.3" || d.CipherSuite != "TLS_AES_128_GCM_SHA256" {
			t.Errorf("%s: version=%q cipher=%q, want TLS 1.3 and TLS_AES_128_GCM_SHA256", name, d.Version, d.CipherSuite)
		}
		if d.RawMetadata["starttls_protocol"] != "PostgreSQL" {
			t.Errorf("%s: starttls_protocol = %v, want PostgreSQL", name, d.RawMetadata["starttls_protocol"])
		}
		types := handshakeTypesOf(d)
		if !types["ClientHello"] || !types["ServerHello"] {
			t.Errorf("%s: handshake_types = %v, want both hellos", name, d.RawMetadata["handshake_types"])
		}
	}
}

// A connection on a STARTTLS port that never upgrades reports nothing.
// The record of an upgraded connection waits for the server's hello even when
// the client's direction ends first. Seen live: the client's FIN and the
// server's hello reached two workers together and the FIN won, so the record
// was written with the client's half only.
func TestSTARTTLSRecordWaitsForTheServerWhenTheClientEndsFirst(t *testing.T) {
	pc, got := starttlsExchange(t, 110,
		starttlsStep{true, []byte("+OK ready\r\n")},
		starttlsStep{false, []byte("STLS\r\n")},
		starttlsStep{true, []byte("+OK Begin TLS negotiation\r\n")},
		starttlsStep{false, clientHelloRecord()},
	)
	if len(got) != 0 {
		t.Fatalf("got %d discoveries before the server answered, want 0", len(got))
	}
	var client *STARTTLSStream
	pc.starttlsFactory.mu.Lock()
	for _, sess := range pc.starttlsFactory.sessions {
		client = sess.streams[0]
	}
	pc.starttlsFactory.mu.Unlock()
	if client == nil {
		t.Fatal("no client stream to end")
	}
	pc.assemblerMu.Lock()
	client.ReassemblyComplete() // what tcpassembly calls on the client's FIN
	pc.assemblerMu.Unlock()
	if early := drainDiscoveries(pc); len(early) != 0 {
		t.Fatalf("the client's end wrote %d records while the server's direction was still open", len(early))
	}

	const sSeq = uint32(9001) + uint32(len("+OK ready\r\n")+len("+OK Begin TLS negotiation\r\n"))
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 110, bidiClientPort, sSeq, 0, false, tls13ServerFlight()), "eth0")
	got = drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d discoveries after the server's hello, want 1", len(got))
	}
	if got[0].Version != "TLS 1.3" || !handshakeTypesOf(got[0])["ServerHello"] {
		t.Errorf("version=%q handshake_types=%v, want TLS 1.3 with the ServerHello", got[0].Version, got[0].RawMetadata["handshake_types"])
	}
}

// A direction that has already ended holds nothing open: when the server's
// side closed before the client's hello was read, the record is written when
// the client's side ends, not minutes later at the idle flush.
func TestSTARTTLSRecordDoesNotWaitForADirectionThatEnded(t *testing.T) {
	pc, _ := starttlsExchange(t, 110,
		starttlsStep{true, []byte("+OK ready\r\n")},
		starttlsStep{false, []byte("STLS\r\n")},
		starttlsStep{true, []byte("+OK Begin TLS negotiation\r\n")},
	)
	var client, server *STARTTLSStream
	pc.starttlsFactory.mu.Lock()
	for _, sess := range pc.starttlsFactory.sessions {
		client, server = sess.streams[0], sess.streams[1]
	}
	pc.starttlsFactory.mu.Unlock()
	if client == nil || server == nil {
		t.Fatal("the connection's two directions were not both opened")
	}
	pc.assemblerMu.Lock()
	server.ReassemblyComplete()
	pc.assemblerMu.Unlock()

	const cSeq = uint32(1001) + uint32(len("STLS\r\n"))
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 110, cSeq, 0, false, clientHelloRecord()), "eth0")
	pc.assemblerMu.Lock()
	client.ReassemblyComplete()
	pc.assemblerMu.Unlock()
	if got := drainDiscoveries(pc); len(got) != 1 {
		t.Fatalf("got %d discoveries when the last direction ended, want 1", len(got))
	}
}

// The same when the server's direction is first heard of AFTER the client has
// shown the upgrade: it takes its place in the TLS session on arrival.
func TestSTARTTLSDirectionOpenedAfterTheUpgradeIsWaitedFor(t *testing.T) {
	cfg := plainConfig()
	cfg.Capture.EnableSTARTTLS = true
	pc := NewPacketCapture(cfg)
	t.Cleanup(pc.cancel)
	sslRequest := []byte{0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F}
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 5432, 1000, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 5432, 1001, 0, false, sslRequest), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 5432, 1009, 0, false, clientHelloRecord()), "eth0")
	// Only now is anything of the server's processed.
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 5432, bidiClientPort, 9000, 1001, true, nil), "eth0")

	var client *STARTTLSStream
	pc.starttlsFactory.mu.Lock()
	for _, sess := range pc.starttlsFactory.sessions {
		client = sess.streams[0]
	}
	pc.starttlsFactory.mu.Unlock()
	if client == nil {
		t.Fatal("no client stream to end")
	}
	pc.assemblerMu.Lock()
	client.ReassemblyComplete()
	pc.assemblerMu.Unlock()
	if early := drainDiscoveries(pc); len(early) != 0 {
		t.Fatalf("the client's end wrote %d records while the server's direction was open", len(early))
	}

	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 5432, bidiClientPort, 9001, 0, false, append([]byte("S"), tls13ServerFlight()...)), "eth0")
	got := drainDiscoveries(pc)
	if len(got) != 1 || got[0].Version != "TLS 1.3" {
		t.Fatalf("got %d discoveries (want 1, TLS 1.3): %+v", len(got), got)
	}
}

func TestSTARTTLSPortWithoutAnUpgradeReportsNothing(t *testing.T) {
	pc, got := starttlsExchange(t, 25,
		starttlsStep{true, []byte("220 mail.example.com ESMTP\r\n")},
		starttlsStep{false, []byte("EHLO client.example.net\r\n")},
		starttlsStep{true, []byte("250-mail.example.com\r\n250 STARTTLS\r\n")},
		starttlsStep{false, []byte("MAIL FROM:<a@example.net>\r\n")},
	)
	pc.assemblerMu.Lock()
	pc.starttlsAssembler.FlushAll()
	pc.assemblerMu.Unlock()
	if got = append(got, drainDiscoveries(pc)...); len(got) != 0 {
		t.Fatalf("got %d discoveries from a connection that stayed in plaintext, want none", len(got))
	}
}

// krbMessage is a minimal Kerberos message of the given application tag.
func krbMessage(tag byte) []byte {
	return append([]byte{tag, 0x10}, make([]byte, 16)...)
}

// A Kerberos reply names the KDC as the service whichever transport it used,
// never the client's ephemeral port.
func TestKerberosRepliesAreRecordedAgainstTheKDC(t *testing.T) {
	// UDP: buildUDPData sends 192.0.2.10 -> 192.0.2.20, so a datagram from
	// port 88 is the KDC at 192.0.2.10 answering.
	got := udpDiscoveries(t, nil, buildUDPData(t, 88, 40000, krbMessage(krbTagASREP)))
	if len(got) != 1 {
		t.Fatalf("UDP: got %d discoveries, want 1", len(got))
	}
	if d := got[0]; d.DestIP != "192.0.2.10" || d.Port != 88 || d.SourceIP != "192.0.2.20" || d.RawMetadata["kerberos_message_type"] != "AS-REP" {
		t.Errorf("UDP: record is %v %s -> %s:%d, want AS-REP 192.0.2.20 -> 192.0.2.10:88", d.RawMetadata["kerberos_message_type"], d.SourceIP, d.DestIP, d.Port)
	}

	// TCP: the reply is length-framed and arrives from port 88.
	cfg := plainConfig()
	cfg.Capture.EnableKerberos = true
	pc := NewPacketCapture(cfg)
	defer pc.cancel()
	if pc.krbTCPAssembler == nil {
		t.Fatal("no Kerberos TCP decoder with enable_kerberos set")
	}
	const cISN, sISN = uint32(1000), uint32(9000)
	msg := krbMessage(krbTagTGSREP)
	framed := append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 88, cISN, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 88, bidiClientPort, sISN, cISN+1, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 88, bidiClientPort, sISN+1, cISN+1, false, framed), "eth0")
	tcp := drainDiscoveries(pc)
	if len(tcp) != 1 {
		t.Fatalf("TCP: got %d discoveries, want 1", len(tcp))
	}
	if d := tcp[0]; d.DestIP != bidiServerIP || d.Port != 88 || d.SourceIP != bidiClientIP || d.RawMetadata["kerberos_message_type"] != "TGS-REP" {
		t.Errorf("TCP: record is %v %s -> %s:%d, want TGS-REP %s -> %s:88", d.RawMetadata["kerberos_message_type"], d.SourceIP, d.DestIP, d.Port, bidiClientIP, bidiServerIP)
	}
}

// ldapStartTLSRequest is the ExtendedRequest a client sends to begin StartTLS
// (RFC 4511 section 4.14): message 1, [APPLICATION 23], requestName [0].
func ldapStartTLSRequest() []byte {
	oid := []byte("1.3.6.1.4.1.1466.20037")
	ext := append([]byte{0x80, byte(len(oid))}, oid...)
	op := append([]byte{0x77, byte(len(ext))}, ext...)
	body := append([]byte{0x02, 0x01, 0x01}, op...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

// LDAP StartTLS: the request carries the operation's OID as text. The server's
// ExtendedResponse need not repeat it, so its direction follows the client's.
func TestSTARTTLSOnLDAPIsDetected(t *testing.T) {
	// ExtendedResponse, resultCode success, no responseName.
	response := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	_, got := starttlsExchange(t, 389,
		starttlsStep{false, ldapStartTLSRequest()},
		starttlsStep{true, response},
		starttlsStep{false, clientHelloRecord()},
		starttlsStep{true, tls13ServerFlight()},
	)
	if len(got) != 1 {
		t.Fatalf("got %d discoveries, want exactly 1", len(got))
	}
	d := got[0]
	if d.DestIP != bidiServerIP || d.Port != 389 || d.RawMetadata["starttls_protocol"] != "LDAP" {
		t.Errorf("record is %s:%d (%v), want %s:389 (LDAP)", d.DestIP, d.Port, d.RawMetadata["starttls_protocol"], bidiServerIP)
	}
	if d.Version != "TLS 1.3" || d.CipherSuite != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("version=%q cipher=%q, want TLS 1.3 and TLS_AES_128_GCM_SHA256", d.Version, d.CipherSuite)
	}

	// An LDAP bind that never asks for StartTLS is not one.
	bind := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	if detected, _ := protocolForPort(389).Detect(append(bind, clientHelloRecord()...)); detected {
		t.Errorf("an LDAP stream without the StartTLS request was detected as an upgrade")
	}
}
