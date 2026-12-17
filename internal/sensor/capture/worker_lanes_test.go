//go:build !nocapture

package capture

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// ip6Segment is a TCP segment over IPv6 between two documentation addresses.
func ip6Segment(t *testing.T, src, dst string, srcPort, dstPort int, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), Seq: 1, ACK: true, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// Both directions of a connection go to the same worker, whatever the size of
// the pool, and different connections are spread over it.
func TestBothDirectionsOfAConnectionShareAWorker(t *testing.T) {
	for lanes := 2; lanes <= 33; lanes++ {
		used := map[int]bool{}
		for port := 40000; port < 40200; port++ {
			out := laneFor(tcpSegment(t, bidiClientIP, bidiServerIP, port, 443, 1, 0, true, nil), lanes)
			back := laneFor(tcpSegment(t, bidiServerIP, bidiClientIP, 443, port, 1, 2, false, []byte("x")), lanes)
			if out != back {
				t.Fatalf("%d workers, client port %d: the request went to worker %d and the reply to worker %d", lanes, port, out, back)
			}
			if out < 0 || out >= lanes {
				t.Fatalf("%d workers: worker %d does not exist", lanes, out)
			}
			used[out] = true
		}
		if len(used) < 2 {
			t.Errorf("%d workers: 200 connections all went to one worker", lanes)
		}

		out6 := laneFor(ip6Segment(t, "2001:db8::10", "2001:db8::5", 40000, 443, []byte("x")), lanes)
		back6 := laneFor(ip6Segment(t, "2001:db8::5", "2001:db8::10", 443, 40000, []byte("y")), lanes)
		if out6 != back6 {
			t.Fatalf("%d workers, IPv6: the request went to worker %d and the reply to worker %d", lanes, out6, back6)
		}
	}
	if got := laneFor(tcpSegment(t, bidiClientIP, bidiServerIP, 40000, 443, 1, 0, true, nil), 1); got != 0 {
		t.Errorf("one worker: got worker %d", got)
	}
}

// The capture loop's own hand-off uses that choice: every packet of a
// connection waits in one worker's queue, in the order it was captured.
func TestEnqueueKeepsAConnectionInCaptureOrder(t *testing.T) {
	pc := NewPacketCapture(plainConfig())
	t.Cleanup(pc.cancel)
	if len(pc.lanes) < 2 {
		pc.lanes = newLanes(4) // a one-CPU machine would prove nothing
	}
	const clientPort = 40123
	sent := []gopacket.Packet{
		tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, 22, 1000, 0, true, nil),
		tcpSegment(t, bidiServerIP, bidiClientIP, 22, clientPort, 9000, 1001, true, nil),
		tcpSegment(t, bidiClientIP, bidiServerIP, clientPort, 22, 1001, 9001, false, []byte(sshClientBanner+"\r\n")),
		tcpSegment(t, bidiServerIP, bidiClientIP, 22, clientPort, 9001, 1001, false, []byte(sshServerBanner+"\r\n")),
		tcpSegment(t, bidiServerIP, bidiClientIP, 22, clientPort, 9001+uint32(len(sshServerBanner)+2), 1001, false, sshServerKex()),
	}
	for _, p := range sent {
		if !pc.enqueue(p, "eth0") {
			t.Fatal("a packet was dropped with every queue empty")
		}
	}
	holding := -1
	for i, lane := range pc.lanes {
		switch {
		case len(lane) == 0:
		case holding >= 0:
			t.Fatalf("the connection's packets are in two workers' queues (%d and %d)", holding, i)
		default:
			holding = i
		}
	}
	if holding < 0 || len(pc.lanes[holding]) != len(sent) {
		t.Fatalf("worker %d holds %d packets, want all %d", holding, len(pc.lanes[holding]), len(sent))
	}
	for i, want := range sent {
		if got := <-pc.lanes[holding]; got.pkt != want {
			t.Fatalf("packet %d left the queue out of capture order", i)
		}
	}
}

// Through the running pool: many SSH connections at once, each server sending
// its identification string and then its key exchange a moment apart. Every
// record names its server, because no connection's packets overtake each other.
func TestWorkersReadEachConnectionInOrder(t *testing.T) {
	const conns = 150
	for round := 0; round < 5; round++ {
		pc := NewPacketCapture(plainConfig())
		// Four workers whatever the machine has, each queue deep enough for
		// every packet below: the packets are queued before a worker starts,
		// and the queue a machine's CPU count gives is smaller than that on
		// a machine with few CPUs.
		pc.lanes = make([]chan capturedPacket, 4)
		for i := range pc.lanes {
			pc.lanes[i] = make(chan capturedPacket, conns*6)
		}
		for i := 0; i < conns; i++ {
			server := net.IPv4(198, 51, 100, byte(i+1)).String()
			port := 41000 + i
			cSeq, sSeq := uint32(1001), uint32(9001)
			for _, step := range []string{"syn", "synack", "cb", "sb", "sk", "ck"} {
				var p gopacket.Packet
				switch step {
				case "syn":
					p = tcpSegment(t, bidiClientIP, server, port, 22, 1000, 0, true, nil)
				case "synack":
					p = tcpSegment(t, server, bidiClientIP, 22, port, 9000, 1001, true, nil)
				case "cb":
					b := []byte(sshClientBanner + "\r\n")
					p = tcpSegment(t, bidiClientIP, server, port, 22, cSeq, sSeq, false, b)
					cSeq += uint32(len(b))
				case "ck":
					p = tcpSegment(t, bidiClientIP, server, port, 22, cSeq, sSeq, false, sshClientKex())
				case "sb":
					b := []byte(sshServerBanner + "\r\n")
					p = tcpSegment(t, server, bidiClientIP, 22, port, sSeq, cSeq, false, b)
					sSeq += uint32(len(b))
				case "sk":
					p = tcpSegment(t, server, bidiClientIP, 22, port, sSeq, cSeq, false, sshServerKex())
				}
				if !pc.enqueue(p, "eth0") {
					t.Fatal("a packet was dropped; the queues are too small for this test")
				}
			}
		}
		pc.startWorkers()
		pc.Stop()

		got := 0
		for d := range pc.GetDiscoveries() {
			got++
			if d.RawMetadata["ssh_banner"] != sshServerBanner {
				t.Fatalf("round %d, %s: ssh_banner = %v, want the server's %q", round, d.DestIP, d.RawMetadata["ssh_banner"], sshServerBanner)
			}
			if d.RawMetadata["ssh_kex_algorithm"] == nil {
				t.Fatalf("round %d, %s: nothing negotiated, although both key exchanges were captured", round, d.DestIP)
			}
		}
		if got != conns {
			t.Fatalf("round %d: %d records, want %d", round, got, conns)
		}
	}
}
