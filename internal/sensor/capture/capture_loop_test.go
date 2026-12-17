package capture

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
)

// A closed packet channel must be reported and end the loop, not spin.
func TestPumpPackets_ClosedChannelReportsErrorAndReturns(t *testing.T) {
	pc := NewPacketCapture(&config.Config{SensorID: "s"})
	defer pc.cancel()

	ch := make(chan gopacket.Packet)
	close(ch)
	done := make(chan struct{})
	go func() { pc.pumpPackets(ch, "eth9"); close(done) }()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pumpPackets did not return after its channel closed (busy-spin)")
	}
	select {
	case err := <-pc.GetErrors():
		if !strings.Contains(err.Error(), "eth9") {
			t.Fatalf("error should name the interface: %v", err)
		}
	default:
		t.Fatal("no error reported for a closed packet source")
	}
	if got := pc.FailedInterfaces(); len(got) != 1 || got[0] != "eth9" {
		t.Fatalf("FailedInterfaces = %v, want [eth9]", got)
	}
}

// Shutdown closes the handle, which closes the channel; that is not an error.
func TestPumpPackets_ClosedChannelDuringShutdownIsSilent(t *testing.T) {
	pc := NewPacketCapture(&config.Config{SensorID: "s"})
	pc.cancel()
	ch := make(chan gopacket.Packet)
	close(ch)
	pc.pumpPackets(ch, "eth9")
	select {
	case err := <-pc.GetErrors():
		t.Fatalf("unexpected error during shutdown: %v", err)
	default:
	}
}

func feedKerberosSegment(t *testing.T, pc *PacketCapture, ts time.Time) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 88, Seq: 1, ACK: true}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip, tcp, gopacket.Payload([]byte{0, 0, 0, 1})); err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	dec := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	pc.assemblerMu.Lock()
	pc.krbTCPAssembler.AssembleWithTimestamp(pkt.NetworkLayer().NetworkFlow(), dec, ts)
	pc.assemblerMu.Unlock()
}

// An idle flow with no FIN/RST must be evicted by the periodic flush.
func TestFlushStale_EvictsIdleTCPFlows(t *testing.T) {
	cfg := &config.Config{SensorID: "s"}
	cfg.Capture.EnableKerberos = true
	pc := NewPacketCapture(cfg)
	defer pc.cancel()

	feedKerberosSegment(t, pc, time.Now().Add(-5*time.Minute))
	count := func() int {
		pc.kerberosTCPFactory.mu.Lock()
		defer pc.kerberosTCPFactory.mu.Unlock()
		return len(pc.kerberosTCPFactory.sessions)
	}
	if count() != 1 {
		t.Fatalf("setup: sessions = %d, want 1", count())
	}
	pc.flushStale(assemblerMaxIdle)
	if n := count(); n != 0 {
		t.Fatalf("idle flow still present after flushStale: sessions = %d", n)
	}

	// A fresh flow survives.
	feedKerberosSegment(t, pc, time.Now())
	pc.flushStale(assemblerMaxIdle)
	if n := count(); n != 1 {
		t.Fatalf("active flow evicted: sessions = %d, want 1", n)
	}
}

func TestKerberosTCPFactory_FlushOldSessions(t *testing.T) {
	f := NewKerberosTCPStreamFactory(nil, "s")
	f.sessions[tlsFlowKey{}] = &kerberosTCPState{lastSeen: time.Now().Add(-time.Hour)}
	f.FlushOldSessions(time.Minute)
	if len(f.sessions) != 0 {
		t.Fatal("stale Kerberos TCP session was not flushed")
	}
}

// fakeReader is a follow handle for readFollowed: it gives the packets and
// errors it was loaded with, then io.EOF.
type fakeReader struct {
	steps []fakeRead
	next  int
	// onRead runs before each read, with the index of the read.
	onRead func(i int)
}

type fakeRead struct {
	pkt gopacket.Packet
	err error
}

func (r *fakeReader) NextPacket() (gopacket.Packet, error) {
	if r.onRead != nil {
		r.onRead(r.next)
	}
	if r.next >= len(r.steps) {
		return nil, io.EOF
	}
	st := r.steps[r.next]
	r.next++
	return st.pkt, st.err
}

func noFilter(string) error { return nil }

// errReadTimeout is what a read of a follow handle returns when its timeout
// passes with no packet.
var errReadTimeout = pcapTimeoutError()

// A follow handle that fails ends following on its interface and nothing
// more: the capture is the main handle's, so the interface is not reported
// as failed and the owner is sent no error.
func TestReadFollowed_AFailedFollowHandleIsNotACaptureFailure(t *testing.T) {
	pc := NewPacketCapture(anyPortConfig(nil))
	defer pc.cancel()
	pc.enableFollowing()

	done := make(chan struct{})
	go func() { pc.readFollowed(&fakeReader{}, noFilter, "eth9"); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("readFollowed did not return after its handle failed (busy-spin)")
	}
	select {
	case err := <-pc.GetErrors():
		t.Fatalf("a failed follow handle was reported as a capture error: %v", err)
	default:
	}
	if failed := pc.FailedInterfaces(); len(failed) != 0 {
		t.Fatalf("a failed follow handle marked the interface failed: %v", failed)
	}
}
