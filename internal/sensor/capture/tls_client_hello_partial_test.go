package capture

import (
	"testing"
	"time"
)

// Every prefix of a ClientHello is read without a panic, a field is reported
// only once the cut is past its end, and the whole message gives all of them.
func TestPartialClientHelloReadsOnlyCompleteFields(t *testing.T) {
	record := clientHelloOf("early.example.com", 600)
	hs := record[5:]
	// Where each field ends, found by reading: the first prefix that has it.
	firstWith := map[string]int{}
	for cut := 0; cut <= len(hs); cut++ {
		p := readPartialClientHello(hs[:cut])
		if cut < minClientHelloPrefix {
			if p != nil {
				t.Fatalf("%d bytes were called a ClientHello", cut)
			}
			continue
		}
		if p == nil {
			t.Fatalf("%d bytes of a ClientHello were not recognised", cut)
		}
		for field, has := range map[string]bool{
			"ciphers": len(p.supportedCiphers) > 0, "sni": p.sni != "",
			"versions": p.maxVersion != "", "alpn": len(p.alpnProtocols) > 0,
		} {
			if _, seen := firstWith[field]; has && !seen {
				firstWith[field] = cut
			}
			if _, seen := firstWith[field]; seen && !has {
				t.Fatalf("%s was read at %d bytes and lost at %d", field, firstWith[field], cut)
			}
		}
		if len(p.supportedCiphers) != 0 && len(p.supportedCiphers) != 2 {
			t.Fatalf("at %d bytes the offer has %d suites: a cut list was reported", cut, len(p.supportedCiphers))
		}
		if n := len(p.alpnProtocols); n != 0 && n != 2 {
			t.Fatalf("at %d bytes ALPN has %d protocols: a cut list was reported", cut, n)
		}
		if p.sni != "" && p.sni != "early.example.com" {
			t.Fatalf("at %d bytes the server name is %q: a cut name was reported", cut, p.sni)
		}
	}
	// version(2) random(32) sid(1) list length(2) two suites(4) after the 4-byte header.
	if want := 4 + 2 + 32 + 1 + 2 + 4; firstWith["ciphers"] != want {
		t.Errorf("the offer was first read at %d bytes, want %d (the end of the list)", firstWith["ciphers"], want)
	}
	if firstWith["ciphers"] >= firstWith["sni"] || firstWith["sni"] >= firstWith["versions"] || firstWith["versions"] >= firstWith["alpn"] {
		t.Errorf("fields were not read in the order they are laid out: %v", firstWith)
	}
	full := readPartialClientHello(hs)
	if full.sni != "early.example.com" || full.maxVersion != "TLS 1.3" || len(full.alpnProtocols) != 2 || full.alpnProtocols[0] != "h2" {
		t.Errorf("whole message: %+v", full)
	}
	if readPartialClientHello(append([]byte{0x02}, hs[1:]...)) != nil {
		t.Error("a ServerHello was read as a ClientHello")
	}
}

// Only the first segment of a large ClientHello was captured (a port no table
// lists, or handshake packets only). The record is written as soon as the
// server answers, with what the first segment held, and says it was cut.
func TestClientHelloCutShortStillNamesTheServer(t *testing.T) {
	hello := clientHelloOf("cut.example.com", 1800)
	pc := namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, 45000, 443, [][]byte{hello[:1400]}, tls13ServerFlight())
	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d records without a flush, want 1", len(got))
	}
	d := got[0]
	if d.Version != "TLS 1.3" || d.RawMetadata["sni"] != "cut.example.com" {
		t.Errorf("version=%q sni=%v, want TLS 1.3 and the server name", d.Version, d.RawMetadata["sni"])
	}
	if d.RawMetadata["client_hello_truncated"] != true {
		t.Error("the record does not say its ClientHello was cut short")
	}
	if ciphers, _ := d.RawMetadata["supported_ciphers"].([]string); len(ciphers) != 2 {
		t.Errorf("supported_ciphers = %v, want the two offered", d.RawMetadata["supported_ciphers"])
	}
	if d.RawMetadata["client_max_offered_version"] != "TLS 1.3" {
		t.Errorf("client_max_offered_version = %v", d.RawMetadata["client_max_offered_version"])
	}
	for _, key := range []string{"ja3_hash", "ja4_fingerprint"} {
		if v, ok := d.RawMetadata[key]; ok && v != "" {
			t.Errorf("%s = %v: a fingerprint of the whole message was computed from part of it", key, v)
		}
	}
	types := handshakeTypesOf(d)
	if !types["ClientHello"] || !types["ServerHello"] {
		t.Errorf("handshake_types = %v, want both hellos", d.RawMetadata["handshake_types"])
	}
}

// A field the cut removed is absent, not guessed: here the server name comes
// after the cut.
func TestClientHelloCutBeforeTheServerNameReportsNone(t *testing.T) {
	hello := clientHelloOf("", 1800, sniExt("late.example.com"))
	pc := namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, 45001, 443, [][]byte{hello[:1400]}, tls13ServerFlight())
	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	if _, has := got[0].RawMetadata["sni"]; has {
		t.Errorf("sni = %v, but the name was past the cut", got[0].RawMetadata["sni"])
	}
	if got[0].RawMetadata["client_hello_truncated"] != true {
		t.Error("the record does not say its ClientHello was cut short")
	}
}

// A hello that arrives whole in two segments is read whole: nothing says it
// was cut, and its fingerprints are there.
func TestClientHelloInTwoSegmentsIsNotCalledCut(t *testing.T) {
	hello := clientHelloOf("whole.example.com", 1800)
	pc := namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, 45002, 443, [][]byte{hello[:1400], hello[1400:]}, tls13ServerFlight())
	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	d := got[0]
	if _, cut := d.RawMetadata["client_hello_truncated"]; cut {
		t.Error("a ClientHello that arrived whole is marked as cut short")
	}
	if d.RawMetadata["sni"] != "whole.example.com" || d.RawMetadata["ja3_hash"] == nil || d.RawMetadata["ja3_hash"] == "" {
		t.Errorf("sni=%v ja3=%v, want the name and a fingerprint", d.RawMetadata["sni"], d.RawMetadata["ja3_hash"])
	}
}

// With nothing of the server's at all, a cut ClientHello is still reported
// when the connection is flushed, as a whole one always was.
func TestClientHelloCutShortAloneIsReportedAtFlush(t *testing.T) {
	hello := clientHelloOf("alone.example.com", 1800)
	pc := namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, 45003, 443, [][]byte{hello[:1400]}, nil)
	if early := drainDiscoveries(pc); len(early) != 0 {
		t.Fatalf("%d records before the connection ended", len(early))
	}
	pc.assemblerMu.Lock()
	pc.assembler.FlushAll()
	pc.assemblerMu.Unlock()
	got := drainDiscoveries(pc)
	if len(got) != 1 || got[0].RawMetadata["sni"] != "alone.example.com" || got[0].RawMetadata["client_hello_truncated"] != true {
		t.Fatalf("got %d records %v, want the cut hello's name", len(got), namesOf(got))
	}
}

// Under TLS 1.2 with an RSA key exchange the record is written the moment the
// server's certificate has been read, a different place in the decoder from
// the one TLS 1.3 uses. The cut hello's name is on it there too, beside the
// certificate, without waiting for the connection to end.
func TestClientHelloCutShortUnderTLS12KeepsTheNameAndTheCertificate(t *testing.T) {
	hello := clientHelloOf("legacy.example.com", 1800)
	var flight []byte
	flight = append(flight, handshakeRecord(0x02, buildServerHello(0x0303, 0x009C, 0))...) // TLS_RSA_WITH_AES_128_GCM_SHA256
	flight = append(flight, handshakeRecord(0x0B, certificateMsg(testCertDER(t, "legacy.example.com")))...)
	flight = append(flight, handshakeRecord(0x0E, nil)...)
	pc := namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, 45004, 443, [][]byte{hello[:1400]}, tlsRecord(0x16, flight))
	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("got %d records without a flush, want 1", len(got))
	}
	d := got[0]
	if d.Version != "TLS 1.2" || d.RawMetadata["sni"] != "legacy.example.com" || d.RawMetadata["client_hello_truncated"] != true {
		t.Errorf("version=%q sni=%v truncated=%v", d.Version, d.RawMetadata["sni"], d.RawMetadata["client_hello_truncated"])
	}
	if d.RawMetadata["certificates"] == nil {
		t.Error("the server's certificate is missing from the record")
	}
}

// A live capture of handshake packets only never sees the connection close:
// the session ends by growing old. A cut hello that nothing answered is
// written then, as a whole one is.
func TestClientHelloCutShortAloneIsReportedWhenTheSessionAges(t *testing.T) {
	hello := clientHelloOf("aged.example.com", 1800)
	pc := namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, 45005, 443, [][]byte{hello[:1400]}, nil)
	pc.streamFactory.FlushOldSessions(-time.Second) // every session is older than a second from now
	got := drainDiscoveries(pc)
	if len(got) != 1 || got[0].RawMetadata["sni"] != "aged.example.com" || got[0].RawMetadata["client_hello_truncated"] != true {
		t.Fatalf("got %d records %v, want the cut hello's name", len(got), namesOf(got))
	}
}
