package capture

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// helloExt is one ClientHello extension.
func helloExt(typ uint16, body []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func sniExt(name string) []byte {
	entry := append([]byte{0x00}, binary.BigEndian.AppendUint16(nil, uint16(len(name)))...)
	entry = append(entry, name...)
	return helloExt(0x0000, append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...))
}

// clientHelloOf builds a ClientHello record: two cipher suites, then the given
// extensions in order. "" as the name leaves the server_name extension out.
// pad adds a padding extension of that many bytes BEFORE the trailing
// extensions, so a test can put a field on either side of a cut.
func clientHelloOf(name string, pad int, trailing ...[]byte) []byte {
	msg := []byte{0x03, 0x03}
	msg = append(msg, make([]byte, 32)...)
	msg = append(msg, 0x00)                               // session id
	msg = append(msg, 0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f) // TLS_AES_128_GCM_SHA256, ECDHE-RSA-AES128-GCM
	msg = append(msg, 0x01, 0x00)                         // null compression
	var ext []byte
	if name != "" {
		ext = append(ext, sniExt(name)...)
	}
	ext = append(ext, helloExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})...)                            // supported_versions: 1.3, 1.2
	ext = append(ext, helloExt(0x0010, append([]byte{0x00, 0x0c, 0x02, 'h', '2', 0x08}, "http/1.1"...))...) // ALPN: h2, http/1.1
	if pad > 0 {
		ext = append(ext, helloExt(0x0015, make([]byte, pad))...)
	}
	for _, t := range trailing {
		ext = append(ext, t...)
	}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(ext)))
	msg = append(msg, ext...)
	hs := append([]byte{0x01, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}, msg...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// tlsConnection feeds one TLS 1.3 connection through the real capture path:
// the handshake, the client's bytes as the given segments, the server's flight.
func tlsConnection(t *testing.T, pc *PacketCapture, serverIP string, clientPort, serverPort int, clientSegments [][]byte, server []byte) {
	t.Helper()
	pc.analyzePacket(tcpSegment(t, bidiClientIP, serverIP, clientPort, serverPort, 1000, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, serverIP, bidiClientIP, serverPort, clientPort, 9000, 1001, true, nil), "eth0")
	seq := uint32(1001)
	for _, seg := range clientSegments {
		pc.analyzePacket(tcpSegment(t, bidiClientIP, serverIP, clientPort, serverPort, seq, 9001, false, seg), "eth0")
		seq += uint32(len(seg))
	}
	if server != nil {
		pc.analyzePacket(tcpSegment(t, serverIP, bidiClientIP, serverPort, clientPort, 9001, seq, false, server), "eth0")
	}
}

func namesCapture(t *testing.T, perName bool) *PacketCapture {
	t.Helper()
	cfg := plainConfig()
	cfg.Capture.RecordPerServerName = perName
	pc := NewPacketCapture(cfg)
	t.Cleanup(pc.cancel)
	return pc
}

func namesOf(ds []*models.CryptoDiscovery) map[string]int {
	out := map[string]int{}
	for _, d := range ds {
		name, _ := d.RawMetadata["sni"].(string)
		out[name]++
	}
	return out
}

// Three sites behind one address and port. One record per endpoint reports the
// first and hides the others for the whole dedup period; one record per server
// name reports each once, however many connections ask for it.
func TestServerNamesOnASharedAddress(t *testing.T) {
	visits := []string{"a.example.com", "b.example.com", "a.example.com", "c.example.com", "b.example.com"}
	for _, perName := range []bool{false, true} {
		pc := namesCapture(t, perName)
		for i, name := range visits {
			tlsConnection(t, pc, bidiServerIP, 42000+i, 443, [][]byte{clientHelloOf(name, 0)}, tls13ServerFlight())
		}
		got := namesOf(drainDiscoveries(pc))
		if !perName {
			if len(got) != 1 || got["a.example.com"] != 1 {
				t.Errorf("one record per endpoint: got %v, want only the first name once", got)
			}
			continue
		}
		want := map[string]int{"a.example.com": 1, "b.example.com": 1, "c.example.com": 1}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("one record per server name: got %v, want %v", got, want)
		}
	}
}

// The same name is the same name in any case and with or without the root
// dot; a connection that names no server is the endpoint itself, reported once.
func TestServerNamesAreComparedAsNames(t *testing.T) {
	pc := namesCapture(t, true)
	for i, name := range []string{"Shop.Example.COM", "shop.example.com.", "shop.example.com", "", ""} {
		tlsConnection(t, pc, bidiServerIP, 42100+i, 443, [][]byte{clientHelloOf(name, 0)}, tls13ServerFlight())
	}
	got := drainDiscoveries(pc)
	if len(got) != 2 {
		t.Fatalf("got %d records %v, want 2: the name once and the unnamed endpoint once", len(got), namesOf(got))
	}
}

// Clients choose the names. A scanner asking one server for a new name on
// every connection gets the endpoint's budget of records and then no more.
func TestServerNamesPerEndpointAreBounded(t *testing.T) {
	pc := namesCapture(t, true)
	const asked = maxServerNamesPerEndpoint + 40
	for i := 0; i < asked; i++ {
		tlsConnection(t, pc, bidiServerIP, 43000+i, 443, [][]byte{clientHelloOf(fmt.Sprintf("host%d.example.com", i), 0)}, tls13ServerFlight())
	}
	// Every name within the budget, then the endpoint once under its plain key.
	if got := len(drainDiscoveries(pc)); got != maxServerNamesPerEndpoint+1 {
		t.Fatalf("%d names asked of one endpoint produced %d records, want %d", asked, got, maxServerNamesPerEndpoint+1)
	}
	// Another endpoint has its own budget.
	tlsConnection(t, pc, "203.0.113.99", 44000, 443, [][]byte{clientHelloOf("other.example.com", 0)}, tls13ServerFlight())
	if got := len(drainDiscoveries(pc)); got != 1 {
		t.Fatalf("a second endpoint produced %d records, want 1", got)
	}
}

func TestServerNameBudgetStartsAgainEachPeriod(t *testing.T) {
	f := &TLSStreamFactory{}
	f.enableServerNames(time.Hour)
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < maxServerNamesPerEndpoint; i++ {
		if !f.admitServerName("ep", fmt.Sprintf("n%d", i), start) {
			t.Fatalf("name %d refused inside the budget", i)
		}
	}
	if f.admitServerName("ep", "one-too-many", start.Add(59*time.Minute)) {
		t.Error("a name past the budget was admitted inside the period")
	}
	if !f.admitServerName("ep", "n3", start.Add(59*time.Minute)) {
		t.Error("a name already admitted was refused")
	}
	if !f.admitServerName("ep", "one-too-many", start.Add(time.Hour)) {
		t.Error("the budget did not start again when the period ended")
	}
	f.admitServerName("stale", "x", start)
	f.pruneServerNames(start.Add(3 * time.Hour))
	if len(f.nameBudgets) != 0 {
		t.Errorf("%d budgets kept after their period ended", len(f.nameBudgets))
	}
}

func TestNormaliseServerName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":             "example.com",
		"example.com.":            "example.com",
		" example.com ":           "example.com",
		"":                        "",
		".":                       "",
		"a b.example":             "",
		"a|b.example":             "",
		"caf\xc3\xa9":             "",
		string(make([]byte, 300)): "",
	} {
		if got := normaliseServerName(in); got != want {
			t.Errorf("normaliseServerName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The setting is off unless asked for, in the file and in the environment:
// a managed sensor keeps sending one record per endpoint.
func TestRecordPerServerNameIsOffByDefault(t *testing.T) {
	if (&config.Config{}).Capture.RecordPerServerName {
		t.Fatal("the zero config records per server name")
	}
	pc := NewPacketCapture(plainConfig())
	t.Cleanup(pc.cancel)
	if pc.streamFactory.nameBudgets != nil {
		t.Fatal("a capture with the setting off keeps name budgets")
	}
}
