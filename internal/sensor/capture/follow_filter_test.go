//go:build !nocapture

package capture

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
)

// The follow handle's filter, compiled by libpcap and run against frames, and
// the whole mechanism driven through the real read loop with libpcap's own
// filters standing in for the kernel's two sockets.

func compileExpr(t *testing.T, expr string) *pcap.BPF {
	t.Helper()
	bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, expr)
	if err != nil {
		t.Fatalf("the filter does not compile: %v\n%s", err, expr)
	}
	return bpf
}

func followFilterOf(t *testing.T, addr string, port int) string {
	t.Helper()
	f := newEndpointFollower(nil)
	if !f.want(addr, port, "TLS", time.Now()) {
		t.Fatalf("%s:%d was not followed", addr, port)
	}
	_, terms := f.terms()
	return followFilter(terms)
}

// certMiddle is a segment from the middle of a certificate: it begins with
// nothing any filter term recognises.
func certMiddle() []byte {
	b := make([]byte, 1200)
	for i := range b {
		b[i] = byte(0x30 + i%7)
	}
	return b
}

// A follow handle admits its endpoints whole, in both directions, including
// the packets that carry no payload, and nothing else: not another port of the
// host, not the port on another host, not the host as a client, and none of
// what the main handle is there for.
func TestTheFollowFilterAdmitsItsEndpointsAndNothingElse(t *testing.T) {
	main := compileFilter(t, anyPortConfig(nil))
	follow := compileExpr(t, followFilterOf(t, bidiServerIP, 6443))
	middle := certMiddle()
	const otherHost = "203.0.113.77"
	for name, c := range map[string]struct {
		pkt          gopacket.Packet
		main, follow bool
	}{
		"a segment from the followed server that begins no handshake": {tcpSegment(t, bidiServerIP, bidiClientIP, 6443, 50001, 9100, 1500, false, middle), false, true},
		"a segment to the followed server that begins no handshake":   {tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 6443, 1500, 9100, false, middle), false, true},
		"the client's SYN":       {tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 6443, 1000, 0, true, nil), false, true},
		"an ACK with no payload": {tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 6443, 1001, 9001, false, nil), false, true},
		"the server's FIN":       {finSegment(t, bidiServerIP, bidiClientIP, 6443, 50001, 9100, 1500), false, true},
		"the client's FIN":       {finSegment(t, bidiClientIP, bidiServerIP, 50001, 6443, 1500, 9100), false, true},
		// What both handles read: the packets that begin a handshake.
		"a ClientHello to the followed server": {tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 6443, 1001, 9001, false, clientHelloOf("x.example.test", 0)), true, true},
		"the followed server's SYN-ACK":        {tcpSegment(t, bidiServerIP, bidiClientIP, 6443, 50001, 9000, 1001, true, nil), true, true},
		// Not the endpoint.
		"the same port on another host":               {tcpSegment(t, otherHost, bidiClientIP, 6443, 50001, 9100, 1500, false, middle), false, false},
		"another port on the followed host":           {tcpSegment(t, bidiServerIP, bidiClientIP, 7443, 50001, 9100, 1500, false, middle), false, false},
		"the followed host as a client of that port":  {tcpSegment(t, bidiServerIP, otherHost, 50001, 6443, 9100, 1500, false, middle), false, false},
		"a reply to the followed host as that client": {tcpSegment(t, otherHost, bidiServerIP, 6443, 50001, 9100, 1500, false, middle), false, false},
		// The main handle's business, and none of the follow handle's.
		"a ClientHello to another endpoint":   {tcpSegment(t, bidiClientIP, otherHost, 50001, 9443, 1001, 9001, false, clientHelloOf("x.example.test", 0)), true, false},
		"a SYN-ACK from another endpoint":     {tcpSegment(t, otherHost, bidiClientIP, 9443, 50001, 9000, 1001, true, nil), true, false},
		"a segment of a port admitted whole":  {tcpSegment(t, otherHost, bidiClientIP, 443, 50001, 9100, 1500, false, middle), true, false},
		"an IPv6 ClientHello on another port": {ip6Packet(t, false, 50001, 9443, clientHelloOf("x.example.test", 0)), true, false},
	} {
		if got := admits(main, c.pkt); got != c.main {
			t.Errorf("%s: the main handle admits=%v, want %v", name, got, c.main)
		}
		if got := admits(follow, c.pkt); got != c.follow {
			t.Errorf("%s: the handle following %s:6443 admits=%v, want %v", name, bidiServerIP, got, c.follow)
		}
	}
}

// An IPv6 endpoint is followed the same way.
func TestTheFollowFilterAdmitsAnIPv6Endpoint(t *testing.T) {
	follow := compileExpr(t, followFilterOf(t, "2001:db8::20", 9443)) // ip6Packet's destination
	middle := []byte("the middle of a certificate chain, which begins with nothing recognisable")
	if !admits(follow, ip6Packet(t, false, 50001, 9443, middle)) {
		t.Fatal("a segment to the followed IPv6 endpoint is not admitted")
	}
	if admits(follow, ip6Packet(t, false, 50001, 9444, middle)) {
		t.Fatal("another port of the followed IPv6 host is admitted")
	}
}

// The kernel takes a filter of at most 4096 instructions. The fullest follow
// filter (the most endpoints, all of them IPv6, which cost the most) has to
// fit with room to spare, or the day it does not the change is refused and
// nothing more is followed.
func TestTheFullestFollowFilterFitsTheKernel(t *testing.T) {
	const kernelLimit = 4096 // BPF_MAXINSNS
	f := newEndpointFollower(nil)
	for i := 0; i < maxFollowedEndpoints; i++ {
		f.want(fmt.Sprintf("2001:db8:%x::%x", i, i+1), 10000+i, "TLS", time.Now())
	}
	_, terms := f.terms()
	if len(terms) != maxFollowedEndpoints {
		t.Fatalf("%d endpoints followed, want %d", len(terms), maxFollowedEndpoints)
	}
	start := time.Now()
	full, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, 65535, followFilter(terms))
	if err != nil {
		t.Fatalf("the fullest follow filter does not compile: %v", err)
	}
	t.Logf("%d IPv6 endpoints followed: %d instructions (compiled in %s)", maxFollowedEndpoints, len(full), time.Since(start).Round(time.Millisecond))
	if len(full) > kernelLimit/2 {
		t.Errorf("the fullest follow filter is %d instructions; the kernel takes %d and half of that is kept spare", len(full), kernelLimit)
	}
}

// A follow handle whose reads never return without a packet never gives its
// loop a turn: on a handle that admits nothing yet, no packet ever arrives, so
// the first endpoint would never be followed and nothing would say so. The
// library blocks on a timeout of zero and on a negative one.
func TestTheFollowReadTimeoutLetsTheLoopRun(t *testing.T) {
	if pcapFollowReadTimeout <= 0 || pcapFollowReadTimeout > time.Second {
		t.Fatalf("pcapFollowReadTimeout is %s: want a read that returns, and soon", pcapFollowReadTimeout)
	}
}

// pcapSetFilter through libpcap itself, on a capture file: "" admits nothing
// (which the filter language cannot say), and an expression admits what it
// says.
func TestSetFilterAdmitsNothingOrTheExpression(t *testing.T) {
	path := filepath.Join(t.TempDir(), "frames.pcap")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(out)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frames := []gopacket.Packet{
		tcpSegment(t, bidiClientIP, bidiServerIP, 50001, 6443, 1001, 9001, false, clientHelloOf("x.example.test", 0)),
		tcpSegment(t, bidiServerIP, bidiClientIP, 6443, 50001, 9100, 1500, false, certMiddle()),
		tcpSegment(t, bidiClientIP, "203.0.113.77", 50001, 443, 1001, 9001, false, clientHelloOf("y.example.test", 0)),
	}
	for _, p := range frames {
		d := p.Data()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(d), Length: len(d)}, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	read := func(expr string, set bool) int {
		h, err := pcapOpenOffline(path)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if set {
			if err := pcapSetFilter(h, expr); err != nil {
				t.Fatalf("pcapSetFilter(%q): %v", expr, err)
			}
		}
		n := 0
		for {
			if _, _, err := h.ReadPacketData(); err != nil {
				return n
			}
			n++
		}
	}
	if n := read("", false); n != len(frames) {
		t.Fatalf("with no filter the file gives %d frames, want %d", n, len(frames))
	}
	if n := read("", true); n != 0 {
		t.Fatalf("the filter that admits nothing admitted %d frames", n)
	}
	if n := read(followFilterOf(t, bidiServerIP, 6443), true); n != 2 {
		t.Fatalf("the filter following %s:6443 admitted %d frames, want its 2", bidiServerIP, n)
	}
}

// wire is one interface as a capture's two handles see it. Every frame that
// crosses is offered to the main handle's filter, which never changes, and to
// the follow handle's, which is whatever readFollowed set last. readFollowed
// reads the follow handle (NextPacket); the main handle's copy goes to the
// workers the way pumpPackets sends it.
type wire struct {
	t      *testing.T
	pc     *PacketCapture
	main   *pcap.BPF
	follow *pcap.BPF // nil admits nothing
	// filters are the follow handle's filters, in the order they were set.
	filters []string
	script  []wireStep
	next    int
	// mainCopy says when the workers get the main handle's copy of a frame
	// both handles admit.
	mainCopy mainCopyOrder
	held     []gopacket.Packet
}

type mainCopyOrder int

const (
	mainCopyFirst mainCopyOrder = iota // just before the follow handle's
	mainCopyNext                       // just after it
	mainCopyLate                       // at the next quiet moment: after the whole connection
)

// wireStep is a frame crossing the wire, or a quiet moment in which fn runs
// and the follow handle's read times out, so its loop gets a turn.
type wireStep struct {
	frame gopacket.Packet
	quiet func()
}

func (w *wire) setFollowFilter(expr string) error {
	w.filters = append(w.filters, expr)
	if expr == "" {
		w.follow = nil
		return nil
	}
	w.follow = compileExpr(w.t, expr)
	return nil
}

func (w *wire) releaseHeld() {
	for _, p := range w.held {
		w.pc.enqueue(p, "eth9")
	}
	w.held = nil
}

func (w *wire) NextPacket() (gopacket.Packet, error) {
	if w.mainCopy == mainCopyNext {
		w.releaseHeld()
	}
	for {
		if w.next >= len(w.script) {
			w.releaseHeld()
			return nil, io.EOF
		}
		step := w.script[w.next]
		w.next++
		if step.quiet != nil {
			w.releaseHeld()
			step.quiet()
			return nil, pcapTimeoutError()
		}
		p := step.frame
		toMain, toFollow := admits(w.main, p), w.follow != nil && admits(w.follow, p)
		if toMain {
			if toFollow && w.mainCopy != mainCopyFirst {
				w.held = append(w.held, p)
			} else {
				w.pc.enqueue(p, "eth9")
			}
		}
		if toFollow {
			return p, nil
		}
	}
}

// decodeQueued decodes what has been queued, in order, on the calling
// goroutine: the workers' job, done here so the test has no clock in it.
func decodeQueued(pc *PacketCapture) {
	for _, lane := range pc.lanes {
		for len(lane) > 0 {
			cp := <-lane
			pc.analyzePacket(cp.pkt, cp.iface)
		}
	}
}

// tls12ConnectionFrames is every frame of one TLS 1.2 connection, SYN to FIN,
// with the server's flight in two segments (the second begins inside the
// certificate).
func tls12ConnectionFrames(t *testing.T, serverIP string, clientPort, serverPort int, hello, flight []byte, cut int) []gopacket.Packet {
	t.Helper()
	cEnd, sEnd := 1001+uint32(len(hello)), 9001+uint32(len(flight))
	return []gopacket.Packet{
		tcpSegment(t, bidiClientIP, serverIP, clientPort, serverPort, 1000, 0, true, nil),
		tcpSegment(t, serverIP, bidiClientIP, serverPort, clientPort, 9000, 1001, true, nil),
		tcpSegment(t, bidiClientIP, serverIP, clientPort, serverPort, 1001, 9001, false, nil),
		tcpSegment(t, bidiClientIP, serverIP, clientPort, serverPort, 1001, 9001, false, hello),
		tcpSegment(t, serverIP, bidiClientIP, serverPort, clientPort, 9001, cEnd, false, flight[:cut]),
		tcpSegment(t, serverIP, bidiClientIP, serverPort, clientPort, 9001+uint32(cut), cEnd, false, flight[cut:]),
		tcpSegment(t, bidiClientIP, serverIP, clientPort, serverPort, cEnd, sEnd, false, nil),
		finSegment(t, bidiClientIP, serverIP, clientPort, serverPort, cEnd, sEnd),
		finSegment(t, serverIP, bidiClientIP, serverPort, clientPort, sEnd, cEnd+1),
	}
}

// The whole mechanism through the real read loop. Two identical TLS 1.2
// connections to one endpoint cross the wire, each complete. The main handle
// admits only the start of each handshake message of the first, so its record
// has no certificate. That record asks for the endpoint; the follow handle's
// loop sets its filter; the second connection is read whole through it and
// its record has the certificate; the endpoint is let go and the follow
// handle admits nothing again.
//
// Both handles admit the packets that begin a handshake, so the decoders get
// those twice, in an order two readers do not fix: the main handle's copy
// first, the follow handle's first, or the main handle's after the connection
// has closed. Each must give the same two records and no third.
func TestAnEndpointIsFollowedThroughItsOwnHandle(t *testing.T) {
	ports := map[string]struct {
		port          int
		handshakeOnly bool
	}{
		"a port no table lists":                    {anyPortServerPort, false},
		"port 443 with handshake packets only":     {443, true},
		"an unlisted port, handshake packets only": {anyPortServerPort, true},
	}
	orders := map[string]mainCopyOrder{
		"the main handle's copy first":           mainCopyFirst,
		"the follow handle's copy first":         mainCopyNext,
		"the main handle's copy after the close": mainCopyLate,
	}
	for portName, c := range ports {
		for orderName, order := range orders {
			t.Run(portName+", "+orderName, func(t *testing.T) {
				pc := followCapture(t, func(cfg *config.Config) { cfg.Capture.HandshakePacketsOnly = c.handshakeOnly })
				hello := clientHelloOf("api.example.test", 0)
				flight, cut := tls12Flight(t, false)

				w := &wire{t: t, pc: pc, main: compileFilter(t, pc.config), mainCopy: order}
				for _, p := range tls12ConnectionFrames(t, bidiServerIP, 50001, c.port, hello, flight, cut) {
					w.script = append(w.script, wireStep{frame: p})
				}
				// The first connection is decoded and its session goes idle.
				w.script = append(w.script, wireStep{quiet: func() {
					decodeQueued(pc)
					pc.streamFactory.FlushOldSessions(-time.Second)
				}})
				for _, p := range tls12ConnectionFrames(t, bidiServerIP, 50002, c.port, hello, flight, cut) {
					w.script = append(w.script, wireStep{frame: p})
				}
				w.script = append(w.script, wireStep{quiet: func() { decodeQueued(pc) }}, wireStep{quiet: func() { decodeQueued(pc) }})
				pc.readFollowed(w, w.setFollowFilter, "eth9")
				decodeQueued(pc)
				// Whatever the repeats left behind goes idle too.
				pc.flushStale(-time.Second)

				got := protocolDiscoveries(drainDiscoveries(pc), "TLS")
				if len(got) != 2 {
					t.Fatalf("%d records, want 2 (the cut connection, then the whole one)", len(got))
				}
				if certificatesOf(got[0]) != 0 {
					t.Fatalf("the first connection's record has a certificate: the main handle admitted more than the start of each handshake message")
				}
				if certificatesOf(got[1]) != 1 || got[1].Version != "TLS 1.2" || got[1].RawMetadata["sni"] != "api.example.test" {
					t.Fatalf("the second connection's record has %d certificates (version %q): the endpoint was not read whole",
						certificatesOf(got[1]), got[1].Version)
				}
				want := fmt.Sprintf("dst host %s and tcp dst port %d", bidiServerIP, c.port)
				if len(w.filters) != 2 || !strings.Contains(w.filters[0], want) || w.filters[1] != "" {
					t.Fatalf("the follow handle's filters were %q, want the endpoint (%s) and then nothing", w.filters, want)
				}
				if terms := followedTerms(pc); len(terms) != 0 {
					t.Fatalf("an endpoint is still followed at the end: %v", terms)
				}
			})
		}
	}
}

// The same connection on a port the main handle admits whole: its record
// already has the certificate, and the follow handle is never asked for
// anything.
func TestAPortAdmittedWholeNeedsNoFollowing(t *testing.T) {
	pc := followCapture(t, nil)
	hello := clientHelloOf("www.example.test", 0)
	flight, cut := tls12Flight(t, false)
	w := &wire{t: t, pc: pc, main: compileFilter(t, pc.config)}
	for _, p := range tls12ConnectionFrames(t, bidiServerIP, 50001, 443, hello, flight, cut) {
		w.script = append(w.script, wireStep{frame: p})
	}
	w.script = append(w.script, wireStep{quiet: func() { decodeQueued(pc) }})
	pc.readFollowed(w, w.setFollowFilter, "eth9")
	got := drainDiscoveries(pc)
	if len(got) != 1 || certificatesOf(got[0]) != 1 {
		t.Fatalf("%d records, want one with its certificate", len(got))
	}
	if len(w.filters) != 0 {
		t.Fatalf("the follow handle's filter was set %d times for a port admitted whole", len(w.filters))
	}
}

// With no second handle on any interface nothing can be read whole, so
// nothing is followed: an endpoint counted as followed and never read would
// be a number that means nothing.
func TestFollowingIsOffWhenNoSecondHandleOpens(t *testing.T) {
	prev, prevActivate := pcapOpenLive, pcapActivateLive
	t.Cleanup(func() { pcapOpenLive, pcapActivateLive = prev, prevActivate })
	pcapActivateLive = func(string, liveOptions) (*pcapHandle, error) {
		return nil, errors.New("no such device")
	}
	pcapOpenLive = func(string, int32, bool, time.Duration) (*pcapHandle, error) {
		return nil, errors.New("no such device")
	}
	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	pc.enableFollowing()
	pc.startFollowing("eth9")
	pc.settleFollowing()
	if pc.follower != nil || pc.streamFactory.follow != nil || pc.sshStreamFactory.follow != nil {
		t.Fatal("following is still on with no handle to read a followed endpoint through")
	}

	// And it stays on when a handle did open.
	other := NewPacketCapture(anyPortConfig(nil))
	defer other.cancel()
	other.enableFollowing()
	other.followHandles = append(other.followHandles, nil)
	other.settleFollowing()
	other.followHandles = nil
	if other.follower == nil || other.streamFactory.follow == nil {
		t.Fatal("following was turned off although a second handle was open")
	}
}
