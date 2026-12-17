package capture

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// Following an endpoint: the table, the dedup rule that lets a whole record
// through after a partial one, and what asks for an endpoint and lets it go.
// The filter itself, compiled and run against frames, is in
// follow_filter_test.go.

func TestFollowerFollowsUntilEveryRecordIsWhole(t *testing.T) {
	f := newEndpointFollower(map[int]bool{443: true})
	at := time.Unix(1_700_000_000, 0)

	if !f.want("203.0.113.5", 6443, "TLS|a.example.test", at) {
		t.Fatal("an endpoint on an unlisted port was not followed")
	}
	gen, terms := f.terms()
	if len(terms) != 1 || !strings.Contains(terms[0], "203.0.113.5") || !strings.Contains(terms[0], "6443") {
		t.Fatalf("terms = %v, want one naming 203.0.113.5 and 6443", terms)
	}

	// A second record of the same endpoint adds nothing to the filter.
	f.want("203.0.113.5", 6443, "TLS|b.example.test", at)
	if g, terms := f.terms(); g != gen || len(terms) != 1 {
		t.Fatalf("a second name on a followed endpoint changed the filter (generation %d -> %d, %d terms)", gen, g, len(terms))
	}

	// One name whole: the endpoint still waits for the other.
	f.done("203.0.113.5", 6443, "TLS|a.example.test")
	if g, terms := f.terms(); g != gen || len(terms) != 1 {
		t.Fatalf("the endpoint was let go while a record of it was still awaited (%d terms)", len(terms))
	}
	// A record nobody waits for lets nothing go.
	f.done("203.0.113.5", 6443, "TLS|other.example.test")
	if _, terms := f.terms(); len(terms) != 1 {
		t.Fatal("a record that was not awaited let the endpoint go")
	}
	f.done("203.0.113.5", 6443, "TLS|b.example.test")
	if g, terms := f.terms(); g == gen || len(terms) != 0 {
		t.Fatalf("the endpoint is still followed after every awaited record came whole (generation %d, terms %v)", g, terms)
	}
}

func TestFollowerLeavesAloneWhatFollowingCannotImprove(t *testing.T) {
	f := newEndpointFollower(map[int]bool{443: true})
	at := time.Unix(1_700_000_000, 0)
	for name, c := range map[string]struct {
		addr string
		port int
	}{
		"a port the filter already admits whole": {"203.0.113.5", 443},
		"not an address":                         {"203.0.113.5 or ip", 6443},
		"port 0":                                 {"203.0.113.5", 0},
		"port past 65535":                        {"203.0.113.5", 70000},
	} {
		if f.want(c.addr, c.port, "TLS", at) {
			t.Errorf("%s was followed", name)
		}
	}
	if gen, terms := f.terms(); gen != 0 || len(terms) != 0 {
		t.Fatalf("the filter changed: generation %d, terms %v", gen, terms)
	}
	var none *endpointFollower
	if none.want("203.0.113.5", 6443, "TLS", at) {
		t.Fatal("a nil follower followed something")
	}
	none.done("203.0.113.5", 6443, "TLS") // must not panic
}

func TestFollowerLetsGoAfterItsWindow(t *testing.T) {
	f := newEndpointFollower(nil)
	at := time.Unix(1_700_000_000, 0)
	f.want("203.0.113.5", 6443, "TLS", at)
	f.want("203.0.113.6", 2222, "SSH", at.Add(time.Minute))

	f.expire(at.Add(followWindow - time.Second))
	if _, terms := f.terms(); len(terms) != 2 {
		t.Fatalf("an endpoint was let go before its window passed: %v", terms)
	}
	f.expire(at.Add(followWindow))
	if _, terms := f.terms(); len(terms) != 1 || !strings.Contains(terms[0], "203.0.113.6") {
		t.Fatalf("after the first window: %v, want only 203.0.113.6", terms)
	}
	// Asking again for a followed endpoint starts its window again.
	f.want("203.0.113.6", 2222, "SSH", at.Add(3*time.Minute))
	f.expire(at.Add(time.Minute + followWindow))
	if _, terms := f.terms(); len(terms) != 1 {
		t.Fatal("an endpoint asked for again was let go on its first window")
	}
	f.expire(at.Add(3*time.Minute + followWindow))
	if _, terms := f.terms(); len(terms) != 0 {
		t.Fatalf("still followed after its last window: %v", terms)
	}
}

func TestFollowerIsBounded(t *testing.T) {
	f := newEndpointFollower(nil)
	at := time.Unix(1_700_000_000, 0)
	for i := 0; i < maxFollowedEndpoints+10; i++ {
		f.want("198.51.100.7", 10000+i, "TLS", at)
	}
	if _, terms := f.terms(); len(terms) != maxFollowedEndpoints {
		t.Fatalf("%d endpoints followed, want at most %d", len(terms), maxFollowedEndpoints)
	}
	if !strings.Contains(f.summary(), "10 not followed") {
		t.Fatalf("the refused endpoints are not counted: %s", f.summary())
	}
	// One let go makes room for one.
	f.done("198.51.100.7", 10000, "TLS")
	if !f.want("198.51.100.9", 9000, "TLS", at) {
		t.Fatal("no room after an endpoint was let go")
	}
}

func TestFollowTermsComeInAFixedOrder(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	type ep struct {
		addr string
		port int
	}
	eps := []ep{{"203.0.113.5", 6443}, {"2001:db8::20", 8443}, {"203.0.113.5", 2222}, {"198.51.100.7", 9000}, {"203.0.113.40", 2222}}
	want := []string{"198.51.100.7 and tcp dst port 9000", "2001:db8::20 and tcp dst port 8443", "203.0.113.40 and tcp dst port 2222", "203.0.113.5 and tcp dst port 2222", "203.0.113.5 and tcp dst port 6443"}
	// The table is a map, whose order changes from one look to the next: a
	// filter built in that order would differ between two handles, and
	// between two runs, for the same endpoints.
	for run := 0; run < 20; run++ {
		f := newEndpointFollower(nil)
		for i := range eps {
			e := eps[(i+run)%len(eps)]
			f.want(e.addr, e.port, "TLS", at)
		}
		_, terms := f.terms()
		if len(terms) != len(want) {
			t.Fatalf("%d terms, want %d", len(terms), len(want))
		}
		for i, term := range terms {
			if !strings.Contains(term, "dst host "+want[i]) {
				t.Fatalf("run %d: term %d is %q, want the one for %q", run, i, term, want[i])
			}
		}
	}
}

// fakeCache is a dedup cache with no clock: a key reports once.
type fakeCache map[string]bool

func (c fakeCache) ShouldReport(ip string, port int, label string) (bool, bool) {
	key := ip + "|" + label
	if c[key] {
		return false, false
	}
	c[key] = true
	return true, true
}

func TestAWholeRecordIsReportedAfterAPartialOne(t *testing.T) {
	for name, c := range map[string]struct {
		whole []bool // the records of one endpoint, in order
		want  []bool // which are reported
	}{
		"partial, then whole: both, the whole one adds what was missing": {[]bool{false, true}, []bool{true, true}},
		"whole, then partial: the partial one adds nothing":              {[]bool{true, false}, []bool{true, false}},
		"whole twice":                    {[]bool{true, true}, []bool{true, false}},
		"partial twice":                  {[]bool{false, false}, []bool{true, false}},
		"partial, whole, partial, whole": {[]bool{false, true, false, true}, []bool{true, true, false, false}},
	} {
		cache := fakeCache{}
		for i, whole := range c.whole {
			if got := reportOnce(cache, "203.0.113.5", 6443, "TLS", whole); got != c.want[i] {
				t.Errorf("%s: record %d (whole=%v) reported=%v, want %v", name, i+1, whole, got, c.want[i])
			}
		}
	}
}

// followCapture is a capture with any-port recognition and following on, as
// Start sets it up, without a capture device.
func followCapture(t *testing.T, mutate func(*config.Config)) *PacketCapture {
	t.Helper()
	pc := NewPacketCapture(anyPortConfig(mutate))
	t.Cleanup(pc.cancel)
	pc.enableFollowing()
	pc.followInterval = 0
	return pc
}

func followedTerms(pc *PacketCapture) []string {
	_, terms := pc.follower.terms()
	return terms
}

// tls12Flight is a TLS 1.2 server flight with an RSA key exchange (reported
// as soon as the certificate is read) and where its first TCP segment ends:
// inside the certificate, as a real chain is cut by the segment size.
//
// Servers pack the flight two ways. Most write each handshake message as a TLS
// record of its own; some write the whole flight as ONE record. The decoder
// reads a record when all of it has arrived, so cut short the first layout
// still gives the ServerHello and the second gives nothing of the server.
func tls12Flight(t *testing.T, oneRecord bool) (flight []byte, cut int) {
	t.Helper()
	hello := handshakeRecord(0x02, buildServerHello(0x0303, 0x009C, 0))
	cert := handshakeRecord(0x0B, certificateMsg(fixtureLeafDER(t)))
	done := handshakeRecord(0x0E, nil)
	if oneRecord {
		flight = tlsRecord(0x16, append(append(append([]byte(nil), hello...), cert...), done...))
	} else {
		flight = append(append(tlsRecord(0x16, hello), tlsRecord(0x16, cert)...), tlsRecord(0x16, done)...)
	}
	cut = 5 + len(hello) + 5 + 200 // well inside the certificate
	if len(flight) < cut+100 {
		t.Fatalf("the fixture flight is %d bytes: too short to span two segments", len(flight))
	}
	return flight, cut
}

func certificatesOf(d *models.CryptoDiscovery) int {
	certs, _ := d.RawMetadata["certificates"].([]interface{})
	return len(certs)
}

// What the kernel hands up of a TLS 1.2 connection on a port that is not
// admitted whole: the segments that BEGIN a handshake message. The record has
// no certificate, and it asks for the endpoint to be followed. The next
// connection arrives whole; its record has the certificate, is reported
// although the endpoint was reported a moment ago, and lets the endpoint go.
func TestAnIncompleteTLSRecordAsksForItsEndpointAndAWholeOneLetsItGo(t *testing.T) {
	for name, oneRecord := range map[string]bool{"a record per handshake message": false, "the flight in one record": true} {
		t.Run(name, func(t *testing.T) { followOneEndpoint(t, oneRecord) })
	}
}

func followOneEndpoint(t *testing.T, oneRecord bool) {
	pc := followCapture(t, nil)
	flight, cut := tls12Flight(t, oneRecord)
	hello := clientHelloOf("api.example.test", 0)
	// What the cut record can say of the server: its hello, unless the hello
	// shared a TLS record with the certificate that was cut.
	wantVersion := "TLS 1.2"
	if oneRecord {
		wantVersion = ""
	}

	// Connection 1, as the filter admits it: SYN-ACK, ClientHello, the first
	// segment of the server's flight.
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9001, 1001+uint32(len(hello)), false, flight[:cut]), "eth0")
	if got := drainDiscoveries(pc); len(got) != 0 {
		t.Fatalf("%d records before the session went idle, want none (the certificate may still come)", len(got))
	}
	if terms := followedTerms(pc); len(terms) != 0 {
		t.Fatalf("an endpoint is followed before any record of it: %v", terms)
	}
	pc.streamFactory.FlushOldSessions(-time.Second) // the session goes idle
	first := drainDiscoveries(pc)
	if len(first) != 1 || certificatesOf(first[0]) != 0 || first[0].Version != wantVersion {
		t.Fatalf("the cut connection: %d records, want one without a certificate and with version %q", len(first), wantVersion)
	}
	terms := followedTerms(pc)
	if len(terms) != 1 || !strings.Contains(terms[0], bidiServerIP) || !strings.Contains(terms[0], "6443") {
		t.Fatalf("after an incomplete record the followed endpoints are %v, want %s:6443", terms, bidiServerIP)
	}

	// Connection 2, whole.
	tlsConnection(t, pc, bidiServerIP, 50002, anyPortServerPort, [][]byte{hello}, flight[:cut])
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50002, 9001+uint32(cut), 1001+uint32(len(hello)), false, flight[cut:]), "eth0")
	second := drainDiscoveries(pc)
	if len(second) != 1 || certificatesOf(second[0]) != 1 || second[0].Version != "TLS 1.2" {
		t.Fatalf("the whole connection: %d records, want one with the certificate (a whole record is reported after a partial one)", len(second))
	}
	if terms := followedTerms(pc); len(terms) != 0 {
		t.Fatalf("the endpoint is still followed after its whole record: %v", terms)
	}

	// Connection 3, cut again: the endpoint has been reported whole, so this
	// says nothing and asks for nothing.
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50003, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50003, anyPortServerPort, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50003, 9001, 1001+uint32(len(hello)), false, flight[:cut]), "eth0")
	pc.streamFactory.FlushOldSessions(-time.Second)
	if got := drainDiscoveries(pc); len(got) != 0 {
		t.Fatalf("a cut connection after the whole record produced %d records, want none", len(got))
	}
	if terms := followedTerms(pc); len(terms) != 0 {
		t.Fatalf("a record that was not reported asked for its endpoint: %v", terms)
	}
}

// A TLS 1.3 hello that fits its segment is everything there is to read: the
// record is whole at once and nothing is followed.
func TestAWholeTLS13RecordFollowsNothing(t *testing.T) {
	pc := followCapture(t, nil)
	hello := clientHelloOf("api.example.test", 0)
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight()), "eth0")
	if got := drainDiscoveries(pc); len(got) != 1 {
		t.Fatalf("%d records, want 1", len(got))
	}
	if gen, terms := pc.follower.terms(); gen != 0 || len(terms) != 0 {
		t.Fatalf("a whole TLS 1.3 record changed the filter: generation %d, %v", gen, terms)
	}
}

// A ClientHello cut short is an incomplete record even under TLS 1.3.
func TestACutClientHelloAsksForItsEndpoint(t *testing.T) {
	pc := followCapture(t, nil)
	hello := clientHelloOf("big.example.test", 1800)
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, 1001, 9001, false, hello[:1400]), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9001, 1001+uint32(len(hello)), false, tls13ServerFlight()), "eth0")
	got := drainDiscoveries(pc)
	if len(got) != 1 || got[0].RawMetadata["client_hello_truncated"] != true {
		t.Fatalf("%d records, want one marked client_hello_truncated", len(got))
	}
	if terms := followedTerms(pc); len(terms) != 1 {
		t.Fatalf("followed endpoints = %v, want the one whose ClientHello was cut", terms)
	}
	// Whole, the next time.
	tlsConnection(t, pc, bidiServerIP, 50002, anyPortServerPort, [][]byte{hello[:1400], hello[1400:]}, tls13ServerFlight())
	got = drainDiscoveries(pc)
	if len(got) != 1 || got[0].RawMetadata["client_hello_truncated"] != nil || got[0].RawMetadata["ja3_hash"] == nil {
		t.Fatalf("the whole connection: %d records, want one with the whole ClientHello", len(got))
	}
	if terms := followedTerms(pc); len(terms) != 0 {
		t.Fatalf("still followed: %v", terms)
	}
}

// A resumed TLS 1.2 session shows no certificate. On a port admitted whole
// its record used to silence, for the rest of the period, the full handshake
// that came after it; now the full one is reported, once, with the
// certificate, and a resumed one after that says nothing.
func TestAResumedSessionDoesNotSilenceTheFullHandshake(t *testing.T) {
	pc := followCapture(t, nil)
	hello := clientHelloOf("www.example.test", 0)
	flight, _ := tls12Flight(t, false)
	// An abbreviated handshake: ServerHello, ChangeCipherSpec, no certificate.
	resumed := append(tlsRecord(0x16, handshakeRecord(0x02, buildServerHello(0x0303, 0x009C, 0))), tlsRecord(0x14, []byte{1})...)

	certs := func(clientPort int, server []byte) []int {
		tlsConnection(t, pc, bidiServerIP, clientPort, 443, [][]byte{hello}, server)
		pc.streamFactory.FlushOldSessions(-time.Second)
		var out []int
		for _, d := range drainDiscoveries(pc) {
			out = append(out, certificatesOf(d))
		}
		return out
	}
	if got := certs(50001, resumed); len(got) != 1 || got[0] != 0 {
		t.Fatalf("the resumed session: records with %v certificates, want one record with none", got)
	}
	if got := certs(50002, flight); len(got) != 1 || got[0] != 1 {
		t.Fatalf("the full handshake after it: records with %v certificates, want one record with the certificate", got)
	}
	if got := certs(50003, resumed); len(got) != 0 {
		t.Fatalf("a resumed session after the whole record: %d records, want none", len(got))
	}
	if got := certs(50004, flight); len(got) != 0 {
		t.Fatalf("a second full handshake in the period: %d records, want none", len(got))
	}
	if terms := followedTerms(pc); len(terms) != 0 {
		t.Fatalf("port 443 is admitted whole and is followed: %v", terms)
	}
}

// A port the filter admits whole is never followed, however its record came
// out; with capture.handshakePacketsOnly the same port is not admitted whole,
// and is.
func TestOnlyAPortThatIsNotAdmittedWholeIsFollowed(t *testing.T) {
	flight, cut := tls12Flight(t, false)
	hello := clientHelloOf("www.example.test", 0)
	for name, c := range map[string]struct {
		handshakeOnly bool
		followed      int
	}{
		"443 admitted whole":            {false, 0},
		"443 with handshakePacketsOnly": {true, 1},
	} {
		pc := followCapture(t, func(cfg *config.Config) { cfg.Capture.HandshakePacketsOnly = c.handshakeOnly })
		tlsConnection(t, pc, bidiServerIP, 50001, 443, [][]byte{hello}, flight[:cut])
		pc.streamFactory.FlushOldSessions(-time.Second)
		if got := drainDiscoveries(pc); len(got) != 1 || certificatesOf(got[0]) != 0 {
			t.Fatalf("%s: %d records, want one without a certificate", name, len(got))
		}
		if terms := followedTerms(pc); len(terms) != c.followed {
			t.Errorf("%s: %d endpoints followed, want %d", name, len(terms), c.followed)
		}
	}
}

// SSH: a record with only one side's key exchange asks for its endpoint; one
// with both lets it go and is reported.
func TestAnIncompleteSSHRecordAsksForItsEndpoint(t *testing.T) {
	const port = 2222
	pc := followCapture(t, nil)
	seg := func(fromServer bool, clientPort int, seq, ack uint32, payload []byte) gopacket.Packet {
		if fromServer {
			return tcpSegment(t, bidiServerIP, bidiClientIP, port, clientPort, seq, ack, false, payload)
		}
		return tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, port, seq, ack, false, payload)
	}
	sb, cb := []byte(sshServerBanner+"\r\n"), []byte(sshClientBanner+"\r\n")

	// Connection 1: both identification strings and the server's KEXINIT;
	// the client's ran past its first segment and was not admitted.
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, port, 50001, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(seg(true, 50001, 9001, 1001, sb), "eth0")
	pc.analyzePacket(seg(false, 50001, 1001, 9001+uint32(len(sb)), cb), "eth0")
	pc.analyzePacket(seg(true, 50001, 9001+uint32(len(sb)), 1001+uint32(len(cb)), sshServerKex()), "eth0")
	first := flushSSH(pc)
	if len(first) != 1 || first[0].RawMetadata["ssh_kex_algorithm"] != nil {
		t.Fatalf("connection 1: %d records, want one with nothing negotiated", len(first))
	}
	if terms := followedTerms(pc); len(terms) != 1 || !strings.Contains(terms[0], "2222") {
		t.Fatalf("followed endpoints = %v, want %s:2222", terms, bidiServerIP)
	}

	// Connection 2, whole.
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50002, port, 1000, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, port, 50002, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(seg(true, 50002, 9001, 1001, sb), "eth0")
	pc.analyzePacket(seg(false, 50002, 1001, 9001+uint32(len(sb)), cb), "eth0")
	pc.analyzePacket(seg(true, 50002, 9001+uint32(len(sb)), 1001+uint32(len(cb)), sshServerKex()), "eth0")
	pc.analyzePacket(seg(false, 50002, 1001+uint32(len(cb)), 9001+uint32(len(sb)), sshClientKex()), "eth0")
	second := drainDiscoveries(pc)
	if len(second) != 1 || second[0].RawMetadata["ssh_kex_algorithm"] == nil {
		t.Fatalf("connection 2: %d records, want one with the negotiated algorithms", len(second))
	}
	if terms := followedTerms(pc); len(terms) != 0 {
		t.Fatalf("still followed after the whole record: %v", terms)
	}
}

// Following is part of recognising handshakes by content: off with it, and
// never on for a capture file, which is read unfiltered.
func TestFollowingIsOnOnlyWithAnyPortRecognition(t *testing.T) {
	on := NewPacketCapture(anyPortConfig(nil))
	defer on.cancel()
	if on.follower != nil {
		t.Fatal("a capture that has not started (as a capture file's never does) has a follower")
	}
	on.enableFollowing()
	if on.follower == nil || on.streamFactory.follow != on.follower || on.sshStreamFactory.follow != on.follower {
		t.Fatal("with any-port recognition on, the TLS and SSH decoders were not given the follower")
	}
	off := NewPacketCapture(anyPortConfig(func(cfg *config.Config) { cfg.Capture.AnyPortHandshakes = false }))
	defer off.cancel()
	off.enableFollowing()
	if off.follower != nil || off.streamFactory.follow != nil {
		t.Fatal("with any-port recognition off, something is followed")
	}
}

// The other direction of a connection recognised by content is opened by the
// segment that names it. A client that closes before the server answers is
// then one half of an open connection, not all of it: the server's hello
// joins the client's in ONE record. (Seen reading a capture file, where the
// close of a connection on an unlisted port is in the capture; a followed
// endpoint shows it live.)
func TestAClientThatClosesFirstStillMakesOneRecord(t *testing.T) {
	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	hello := clientHelloOf("slow.example.test", 0)
	end := 1001 + uint32(len(hello))

	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 8883, 1000, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 8883, 50001, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 8883, 1001, 9001, false, hello), "eth0")
	pc.analyzePacket(finSegment(t, bidiClientIP, bidiServerIP, 50001, 8883, end, 9001), "eth0")
	if got := drainDiscoveries(pc); len(got) != 0 {
		t.Fatalf("the client's close produced %d records before the server had answered, want none", len(got))
	}
	flight := tls13ServerFlight()
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 8883, 50001, 9001, end+1, false, flight), "eth0")
	pc.analyzePacket(finSegment(t, bidiServerIP, bidiClientIP, 8883, 50001, 9001+uint32(len(flight)), end+1), "eth0")
	pc.streamFactory.FlushOldSessions(-time.Second)
	got := drainDiscoveries(pc)
	if len(got) != 1 {
		t.Fatalf("%d records, want ONE holding both hellos", len(got))
	}
	types := handshakeTypesOf(got[0])
	if !types["ClientHello"] || !types["ServerHello"] || got[0].RawMetadata["sni"] != "slow.example.test" || got[0].Version != "TLS 1.3" {
		t.Fatalf("the record holds %v (sni %v, version %q), want both hellos", types, got[0].RawMetadata["sni"], got[0].Version)
	}
}

// The first segment of a flow says where the other direction starts only
// when it acknowledges something.
func TestTheOtherDirectionIsOpenedOnlyFromAnAcknowledgement(t *testing.T) {
	hello := clientHelloOf("api.example.test", 0)
	for name, ack := range map[string]uint32{"acknowledging": 9001, "not acknowledging": 0} {
		a := newAnyPortFlows()
		p := tcpSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, 1001, ack, false, hello)
		v := a.classify(p.NetworkLayer().NetworkFlow(), tcpLayerOf(t, p), time.Now())
		if v.protocol != protoTLS || !v.prime {
			t.Fatalf("%s: the ClientHello was not recognised: %+v", name, v)
		}
		if v.primeReverse != (ack != 0) {
			t.Errorf("%s: primeReverse = %v", name, v.primeReverse)
		}
	}
}

// readFollowed changes its handle's filter when the followed endpoints change,
// between two reads, and not otherwise.
func TestReadFollowedKeepsTheFilterInStepWithTheFollowedEndpoints(t *testing.T) {
	pc := followCapture(t, nil)
	var filters []string
	setFilter := func(expr string) error { filters = append(filters, expr); return nil }
	timeout := fakeRead{err: errReadTimeout}
	r := &fakeReader{steps: []fakeRead{timeout, timeout, timeout, timeout, timeout}}
	r.onRead = func(i int) {
		switch i {
		case 1:
			pc.follower.want("203.0.113.5", 6443, "TLS", time.Now())
		case 3:
			pc.follower.done("203.0.113.5", 6443, "TLS")
		}
	}
	pc.readFollowed(r, setFilter, "eth9")

	if len(filters) != 2 {
		t.Fatalf("the filter was set %d times, want 2 (follow, let go): %q", len(filters), filters)
	}
	if !strings.Contains(filters[0], "dst host 203.0.113.5 and tcp dst port 6443") {
		t.Fatalf("the first filter does not follow the endpoint:\n%s", filters[0])
	}
	if filters[1] != "" {
		t.Fatalf("after the endpoint was let go the handle should admit nothing, got:\n%s", filters[1])
	}
	// The follow handle reads its endpoints and nothing of the main filter.
	if strings.Contains(filters[0], "0x1603") || strings.Contains(filters[0], "tcp port 443") {
		t.Fatalf("the follow handle's filter carries terms of the main filter:\n%s", filters[0])
	}
}

// A filter the handle refuses leaves the capture as it was, and is not tried
// again on every read.
func TestReadFollowedKeepsReadingWhenAFilterIsRefused(t *testing.T) {
	pc := followCapture(t, nil)
	tries := 0
	setFilter := func(string) error { tries++; return errors.New("too many instructions") }
	pkt := tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 443, 1000, 0, true, nil)
	r := &fakeReader{steps: []fakeRead{{err: errReadTimeout}, {pkt: pkt}, {err: errReadTimeout}, {pkt: pkt}}}
	r.onRead = func(i int) {
		if i == 0 {
			pc.follower.want("203.0.113.5", 6443, "TLS", time.Now())
		}
	}
	pc.readFollowed(r, setFilter, "eth9")
	if tries != 1 {
		t.Fatalf("the refused filter was tried %d times, want once", tries)
	}
	if n := atomic.LoadInt64(&pc.followedPackets); n != 2 {
		t.Fatalf("%d packets read after the filter was refused, want 2", n)
	}
	// They are the follow handle's packets, not the capture's count.
	if n, _ := pc.GetStats(); n != 0 {
		t.Fatalf("%d followed packets were counted as captured packets", n)
	}
}

// With nothing followed the handle keeps the filter it was opened with (one
// that admits nothing): no change is made for no reason.
func TestReadFollowedLeavesTheFilterAloneWithNothingToFollow(t *testing.T) {
	pc := followCapture(t, nil)
	sets := 0
	r := &fakeReader{steps: []fakeRead{{err: errReadTimeout}, {err: errReadTimeout}, {err: errReadTimeout}}}
	pc.readFollowed(r, func(string) error { sets++; return nil }, "eth9")
	if sets != 0 {
		t.Errorf("the filter was set %d times, want 0", sets)
	}
}

// Changes of the filter are spaced: a burst of endpoints costs one change.
func TestReadFollowedSpacesFilterChanges(t *testing.T) {
	pc := followCapture(t, nil)
	pc.followInterval = time.Hour
	sets := 0
	steps := make([]fakeRead, 6)
	for i := range steps {
		steps[i] = fakeRead{err: errReadTimeout}
	}
	r := &fakeReader{steps: steps}
	r.onRead = func(i int) {
		pc.follower.want("203.0.113.5", 7000+i, "TLS", time.Now())
	}
	pc.readFollowed(r, func(string) error { sets++; return nil }, "eth9")
	if sets != 1 {
		t.Fatalf("the filter was set %d times in one interval, want 1", sets)
	}
}

// Once Stop has closed the handles a filter is never set on one: the read
// loop may be between two reads, about to change the filter, when Stop runs.
func TestNoFilterIsSetOnAClosedHandle(t *testing.T) {
	pc := followCapture(t, nil)
	sets := 0
	set := pc.whileOpen(func(string) error { sets++; return nil })
	if err := set("tcp"); err != nil || sets != 1 {
		t.Fatalf("an open handle: err=%v, %d sets, want the filter set", err, sets)
	}
	pc.closeHandles()
	if err := set("tcp"); !errors.Is(err, errHandleClosed) || sets != 1 {
		t.Fatalf("after the handles were closed: err=%v, %d sets, want errHandleClosed and no further set", err, sets)
	}
	// And the read loop takes that quietly: no retry, no error to the owner.
	pc.follower.want("203.0.113.5", 6443, "TLS", time.Now())
	r := &fakeReader{steps: []fakeRead{{err: errReadTimeout}, {err: errReadTimeout}}}
	pc.readFollowed(r, set, "eth9")
	if sets != 1 || atomic.LoadInt64(&pc.filterChanges) != 0 {
		t.Fatalf("the read loop set a filter on a closed handle (%d sets, %d changes counted)", sets, pc.filterChanges)
	}
}

// The read loop is what lets an endpoint go when its window passes: nothing
// else looks at the clock. The filter then goes back to the plain one.
func TestReadFollowedLetsAnEndpointGoAfterItsWindow(t *testing.T) {
	pc := followCapture(t, nil)
	var filters []string
	timeout := fakeRead{err: errReadTimeout}
	r := &fakeReader{steps: []fakeRead{timeout, timeout, timeout, timeout, timeout}}
	r.onRead = func(i int) {
		switch i {
		case 1:
			pc.follower.want("203.0.113.5", 6443, "TLS", time.Now())
		case 3:
			// The same request, as if it had been made a whole window ago.
			pc.follower.want("203.0.113.5", 6443, "TLS", time.Now().Add(-followWindow))
		}
	}
	pc.readFollowed(r, func(expr string) error { filters = append(filters, expr); return nil }, "eth9")
	if len(filters) != 2 {
		t.Fatalf("the filter was set %d times, want 2 (follow, let go after the window)", len(filters))
	}
	if !strings.Contains(filters[0], "203.0.113.5") || filters[1] != "" {
		t.Fatalf("want the endpoint followed and then nothing, got:\n%s\n%s", filters[0], filters[1])
	}
	if !strings.Contains(pc.follower.summary(), "1 let go after 3m0s without one") {
		t.Fatalf("the endpoint let go without a whole record is not counted: %s", pc.follower.summary())
	}
}

// A read that returns because nothing arrived is the quiet network, not an
// error: it is not waited out and not counted. An error that may pass is.
func TestReadFollowedTellsAQuietNetworkFromAReadError(t *testing.T) {
	pc := followCapture(t, nil)
	r := &fakeReader{steps: []fakeRead{{err: errReadTimeout}, {err: errReadTimeout}, {err: errReadTimeout}}}
	pc.readFollowed(r, noFilter, "eth9")
	if n := atomic.LoadInt64(&pc.readRetries); n != 0 {
		t.Fatalf("%d read timeouts were counted as read errors", n)
	}
	pkt := tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 443, 1000, 0, true, nil)
	r = &fakeReader{steps: []fakeRead{{err: errors.New("interrupted system call")}, {pkt: pkt}}}
	pc.readFollowed(r, noFilter, "eth9")
	if n := atomic.LoadInt64(&pc.readRetries); n != 1 {
		t.Fatalf("%d read errors counted, want 1", n)
	}
	if n := atomic.LoadInt64(&pc.followedPackets); n != 1 {
		t.Fatalf("%d packets read after an error that passed, want 1", n)
	}
}

// The decoders are handed some packets twice (both handles admit the packets
// that begin a handshake). A repeat is skipped like a retransmission: one
// record, the same one.
func TestPacketsSeenTwiceMakeOneRecord(t *testing.T) {
	hello := clientHelloOf("api.example.test", 0)
	flight, cut := tls12Flight(t, false)
	cEnd, sEnd := 1001+uint32(len(hello)), 9001+uint32(len(flight))
	frames := func() []gopacket.Packet {
		return []gopacket.Packet{
			tcpSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, 1000, 0, true, nil),
			tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9000, 1001, true, nil),
			tcpSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, 1001, 9001, false, hello),
			tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9001, cEnd, false, flight[:cut]),
			tcpSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, 9001+uint32(cut), cEnd, false, flight[cut:]),
			finSegment(t, bidiClientIP, bidiServerIP, 50001, anyPortServerPort, cEnd, sEnd),
			finSegment(t, bidiServerIP, bidiClientIP, anyPortServerPort, 50001, sEnd, cEnd+1),
		}
	}
	for name, order := range map[string]func() []gopacket.Packet{
		"each packet twice in a row": func() []gopacket.Packet {
			var out []gopacket.Packet
			for _, p := range frames() {
				out = append(out, p, p)
			}
			return out
		},
		"the whole connection, then all of it again": func() []gopacket.Packet { return append(frames(), frames()...) },
	} {
		pc := followCapture(t, nil)
		for _, p := range order() {
			pc.analyzePacket(p, "eth0")
		}
		pc.flushStale(-time.Second)
		got := protocolDiscoveries(drainDiscoveries(pc), "TLS")
		if len(got) != 1 || certificatesOf(got[0]) != 1 || got[0].RawMetadata["sni"] != "api.example.test" {
			t.Errorf("%s: %d records, want one with the certificate", name, len(got))
		}
		if terms := followedTerms(pc); len(terms) != 0 {
			t.Errorf("%s: an endpoint is followed after a whole record: %v", name, terms)
		}
	}
}
