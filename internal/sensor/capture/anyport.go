package capture

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/tcpassembly"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
)

// Handshakes on any port.
//
// The port tables (getProtocolFromPort, getUDPProtocolFromPort) decide what a
// packet is from where it is going, so a TLS service on 6443, an SSH server on
// 2222 or a WireGuard tunnel on 41641 is invisible: the capture filter never
// admits the packet and no decoder is offered it. This file recognises the
// same handshakes by their first bytes instead:
//
//   - the capture filter gains terms that match the START of a handshake on
//     any port (anyPortBPFTerms), so the kernel hands up one or two packets
//     per connection rather than the connection;
//   - analyzePacket asks anyPortFlows what a TCP segment on an unclaimed port
//     is, and the TLS stream factory asks it which side is the server, since
//     no port says so.
//
// The port tables still win for the ports they name. Nothing here sends a
// packet.

// identifiedByKey marks, in a discovery's metadata, an endpoint that was named
// by its handshake rather than by its port.
const (
	identifiedByKey       = "identified_by"
	identifiedByHandshake = "handshake"
)

// The protocols content recognition can name. They are the same strings the
// port tables return, so dispatch needs no second vocabulary.
const (
	protoTLS = "TLS"
	protoSSH = "SSH"
)

// anyPortMaxFlows bounds the flow table. A flow is forgotten after
// assemblerMaxIdle of silence, so the bound is only reached under a burst of
// new connections; past it the oldest entries make room.
const anyPortMaxFlows = 16384

// tlsHelloKind reports whether p begins a TLS record that carries a
// ClientHello (1) or a ServerHello (2), and 0 otherwise.
//
// The capture filter tests four of these bytes; the rest is checked here
// because a filter is advisory (see hostObsPipeline.Offer) and because a file
// is read with no filter at all. The record and message lengths and the
// legacy version inside the hello are what separate a handshake from a
// payload that merely starts 16 03.
func tlsHelloKind(p []byte) byte {
	// record: type(1) version(2) length(2); handshake: type(1) length(3);
	// hello: legacy_version(2) random(32) ...
	if len(p) < 11 || p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04 {
		return 0
	}
	if p[5] != 0x01 && p[5] != 0x02 {
		return 0
	}
	recordLen := int(binary.BigEndian.Uint16(p[3:5]))
	if recordLen < 4+2+32 || recordLen > maxTLSRecordLen {
		return 0
	}
	msgLen := int(p[6])<<16 | int(p[7])<<8 | int(p[8])
	if msgLen < 2+32 || msgLen > maxTLSHandshakeBuffer {
		return 0
	}
	if p[9] != 0x03 || p[10] > 0x04 {
		return 0
	}
	return p[5]
}

// isSSHBanner reports whether p begins an SSH identification string
// (RFC 4253 §4.2). Both ends send one.
func isSSHBanner(p []byte) bool {
	return len(p) >= 8 && p[0] == 'S' && p[1] == 'S' && p[2] == 'H' && p[3] == '-' &&
		(p[4] == '2' || p[4] == '1') && p[5] == '.'
}

// isSSHKexInit reports whether p begins an SSH_MSG_KEXINIT packet (RFC 4253
// §7.1): a packet length that fits one segment, a padding length, message 20.
// On its own this is a weak signature, so it is only ever used to follow a
// flow that an identification string already named.
func isSSHKexInit(p []byte) bool {
	if len(p) < 6+16 || p[0] != 0 || p[1] != 0 || p[5] != 20 {
		return false
	}
	pktLen := int(binary.BigEndian.Uint32(p[0:4]))
	return pktLen >= 1+1+16 && pktLen <= 35000 && int(p[4]) < pktLen
}

// isQUICv1Initial reports whether p begins a QUIC version 1 long-header
// Initial packet (RFC 9000 §17.2.2). Client and server Initials look alike
// here; only the client's decrypts with the keys its own connection ID
// derives, which is what analyzePacket relies on to tell them apart.
func isQUICv1Initial(p []byte) bool {
	return len(p) >= 7 && p[0]&0xf0 == 0xc0 && binary.BigEndian.Uint32(p[1:5]) == 1
}

// isWireGuardInitiation reports whether p is a WireGuard handshake initiation:
// type 1, three reserved zero bytes, exactly 148 bytes. Only the initiation is
// recognised off the well-known port because it is the one message whose
// destination is certainly the responder.
func isWireGuardInitiation(p []byte) bool {
	return len(p) == wgHandshakeInitiationSize && p[0] == wgTypeHandshakeInitiation &&
		p[1] == 0 && p[2] == 0 && p[3] == 0
}

// udpContentProtocol names the protocol a datagram on a port no table claims
// begins, or "".
func udpContentProtocol(p []byte, cfg *config.Config) string {
	switch {
	case isQUICv1Initial(p):
		return "QUIC"
	case cfg.Capture.EnableWireGuard && isWireGuardInitiation(p):
		return "WireGuard"
	}
	return ""
}

// anyPortFlow is one TCP connection recognised by content.
type anyPortFlow struct {
	protocol string
	// primed records, per direction, that the assembler has been given this
	// direction's starting sequence number. Index 0 is client -> server.
	primed   [2]bool
	lastSeen time.Time
}

// anyPortFlows remembers the TCP connections recognised by content, keyed by
// their client -> server orientation. It answers two questions the port
// tables answer for a well-known port: which decoder a segment belongs to
// (so the rest of a recognised connection follows its first packet when the
// capture holds it, as a capture file does), and which side is the server.
type anyPortFlows struct {
	mu    sync.Mutex
	flows map[tlsFlowKey]*anyPortFlow
	// counts by protocol, for the run's log line
	learned map[string]int
	// listeners are the endpoints seen accepting a connection (see
	// noteListener), by when they last did.
	listeners map[listenerKey]time.Time
}

// listenerKey is one end of a TCP connection: an address and a port.
type listenerKey struct {
	addr gopacket.Endpoint
	port layers.TCPPort
}

// anyPortMaxListeners bounds the listener table. An entry is an address and a
// timestamp; the oldest are dropped first.
const anyPortMaxListeners = 32768

func newAnyPortFlows() *anyPortFlows {
	return &anyPortFlows{
		flows:     make(map[tlsFlowKey]*anyPortFlow),
		learned:   make(map[string]int),
		listeners: make(map[listenerKey]time.Time),
	}
}

// noteListener records that addr:port accepted a connection: it sent a
// SYN-ACK, which only the listening side of a TCP connection ever does. This
// is the one observation that says which end is the server without reading a
// port number, and it is what orients a protocol whose two sides open alike.
func (a *anyPortFlows) noteListener(addr gopacket.Endpoint, port layers.TCPPort, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := listenerKey{addr: addr, port: port}
	if _, ok := a.listeners[k]; !ok && len(a.listeners) >= anyPortMaxListeners {
		// Same sampled eviction as the flow table: random map order makes a
		// handful of candidates a fair sample.
		for n := 0; n < anyPortMaxListeners/8; n++ {
			var oldestKey listenerKey
			var oldest time.Time
			i, found := 0, false
			for lk, seen := range a.listeners {
				if !found || seen.Before(oldest) {
					oldestKey, oldest, found = lk, seen, true
				}
				if i++; i >= 16 {
					break
				}
			}
			delete(a.listeners, oldestKey)
		}
	}
	a.listeners[k] = at
}

// serverIsDst reports whether the destination of a segment is the server of
// its connection, for a protocol whose opening bytes do not say. An endpoint
// seen accepting connections is the server. Failing that the port decides, as
// it does for a well-known port: the lower one is taken to be the server's.
// Must be called with a.mu held.
func (a *anyPortFlows) serverIsDst(netFlow gopacket.Flow, tcp *layers.TCP) bool {
	if _, ok := a.listeners[listenerKey{addr: netFlow.Dst(), port: tcp.DstPort}]; ok {
		return true
	}
	if _, ok := a.listeners[listenerKey{addr: netFlow.Src(), port: tcp.SrcPort}]; ok {
		return false
	}
	return tcp.DstPort <= tcp.SrcPort
}

// anyPortVerdict is what classify decided about one segment.
type anyPortVerdict struct {
	protocol string
	// fromServer is set when the segment travels server -> client.
	fromServer bool
	// prime is set when this is the first segment the assembler will see of
	// this direction: it was never shown the SYN, so it must be told where the
	// byte stream starts (see primeAssembler).
	prime bool
	// primeReverse is set with prime on the segment a flow is first
	// recognised by, when it acknowledges the other side: the assembler is
	// told where the OTHER direction starts too (see primeAssemblerReverse).
	primeReverse bool
}

// classify names the decoder for a TCP segment whose ports no table claims.
// A segment of a known flow follows it; otherwise the payload has to begin a
// handshake, and the flow is remembered. An empty protocol means "not ours".
func (a *anyPortFlows) classify(netFlow gopacket.Flow, tcp *layers.TCP, at time.Time) anyPortVerdict {
	fwd := tlsFlowKey{net: netFlow, transport: tcp.TransportFlow()}
	rev := tlsFlowKey{net: netFlow.Reverse(), transport: tcp.TransportFlow().Reverse()}
	payload := tcp.Payload

	a.mu.Lock()
	defer a.mu.Unlock()

	if f, ok := a.flows[fwd]; ok {
		return a.follow(f, 0, payload, at)
	}
	if f, ok := a.flows[rev]; ok {
		return a.follow(f, 1, payload, at)
	}
	if len(payload) == 0 {
		return anyPortVerdict{}
	}

	var (
		key   tlsFlowKey
		dir   int
		proto string
	)
	switch kind := tlsHelloKind(payload); {
	case kind == 0x01:
		key, dir, proto = fwd, 0, protoTLS
	case kind == 0x02:
		// The ClientHello was not captured (it preceded the capture, or it
		// spanned segments and only its first was admitted elsewhere): the
		// sender of a ServerHello is the server all the same.
		key, dir, proto = rev, 1, protoTLS
	case isSSHBanner(payload):
		// Both ends send an identification string and nothing in it says
		// which is which.
		if a.serverIsDst(netFlow, tcp) {
			key, dir = fwd, 0
		} else {
			key, dir = rev, 1
		}
		proto = protoSSH
	default:
		return anyPortVerdict{}
	}

	if len(a.flows) >= anyPortMaxFlows {
		a.evictOldestLocked(anyPortMaxFlows / 8)
	}
	f := &anyPortFlow{protocol: proto, lastSeen: at}
	f.primed[dir] = true
	// The segment acknowledges the other side's bytes, so it says where that
	// direction continues: both directions are opened now.
	f.primed[1-dir] = tcp.ACK
	a.flows[key] = f
	a.learned[proto]++
	return anyPortVerdict{protocol: proto, fromServer: dir == 1, prime: true, primeReverse: tcp.ACK}
}

// follow is classify for a segment of a flow already known.
func (a *anyPortFlows) follow(f *anyPortFlow, dir int, payload []byte, at time.Time) anyPortVerdict {
	if at.After(f.lastSeen) {
		f.lastSeen = at
	}
	v := anyPortVerdict{protocol: f.protocol, fromServer: dir == 1}
	if !f.primed[dir] && len(payload) > 0 {
		f.primed[dir] = true
		v.prime = true
	}
	return v
}

// orientation tells a stream factory about a flow no port table names:
// whether it was recognised as protocol, and whether this direction of it
// carries the server's bytes.
func (a *anyPortFlows) orientation(netFlow, transportFlow gopacket.Flow, protocol string) (known, fromServer bool) {
	if a == nil {
		return false, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if f, ok := a.flows[tlsFlowKey{net: netFlow, transport: transportFlow}]; ok && f.protocol == protocol {
		return true, false
	}
	if f, ok := a.flows[tlsFlowKey{net: netFlow.Reverse(), transport: transportFlow.Reverse()}]; ok && f.protocol == protocol {
		return true, true
	}
	return false, false
}

// tlsOrientation is orientation for the TLS stream factory.
func (a *anyPortFlows) tlsOrientation(netFlow, transportFlow gopacket.Flow) (known, fromServer bool) {
	return a.orientation(netFlow, transportFlow, protoTLS)
}

// evictOlderThan forgets the flows whose last segment is older than cutoff, in
// packet time, alongside the assemblers' own eviction.
func (a *anyPortFlows) evictOlderThan(cutoff time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, f := range a.flows {
		if f.lastSeen.Before(cutoff) {
			delete(a.flows, k)
		}
	}
}

// evictOldestLocked drops the n flows that have been quiet longest.
func (a *anyPortFlows) evictOldestLocked(n int) {
	for ; n > 0 && len(a.flows) > 0; n-- {
		var (
			oldestKey tlsFlowKey
			oldest    time.Time
			found     bool
		)
		// A sample, not a scan: map iteration order is random, and exactness
		// is not worth walking sixteen thousand entries per eviction.
		i := 0
		for k, f := range a.flows {
			if !found || f.lastSeen.Before(oldest) {
				oldestKey, oldest, found = k, f.lastSeen, true
			}
			if i++; i >= 16 {
				break
			}
		}
		delete(a.flows, oldestKey)
	}
}

// summary is the run's one log line: how many connections content named.
func (a *anyPortFlows) summary() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return fmt.Sprintf("TLS %d, SSH %d", a.learned[protoTLS], a.learned[protoSSH])
}

// primeAssembler tells a TCP assembler where a direction's byte stream starts
// when the SYN was never captured.
//
// tcpassembly learns a connection's first sequence number from its SYN and
// holds every segment of a connection it has not seen one for until a flush,
// thirty seconds later. A handshake recognised by content arrives with no SYN
// (the filter admits the handshake, not the connection), yet its first byte IS
// where the stream this decoder cares about starts. So the assembler is shown
// a SYN that ends one byte before it; the handshake segment that follows is
// then in order and is delivered at once.
func primeAssembler(a *tcpassembly.Assembler, netFlow gopacket.Flow, tcp *layers.TCP, at time.Time) {
	syn := *tcp // a copy keeps the decoded ports the transport flow is built from
	syn.SYN, syn.ACK, syn.FIN, syn.RST, syn.PSH = true, false, false, false, false
	syn.Seq = tcp.Seq - 1
	syn.Payload = nil
	a.AssembleWithTimestamp(netFlow, &syn, at)
}

// primeAssemblerReverse opens the OTHER direction of a connection recognised
// by content, from the acknowledgement number of the segment that named it:
// the next byte that side sends is the one this segment says it is waiting
// for.
//
// Without it the other direction did not exist until its first payload
// arrived. A client that closed before the server answered was then the
// connection's only direction, the record was written when it closed, and the
// server's hello made a second record of its own. A connection on a listed
// port never had that problem, because both of its directions are opened by
// the SYN and the SYN-ACK.
func primeAssemblerReverse(a *tcpassembly.Assembler, netFlow gopacket.Flow, tcp *layers.TCP, at time.Time) {
	// A TCP header decoded from bytes, so that it carries the ports its
	// transport flow is built from.
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:], uint16(tcp.DstPort))
	binary.BigEndian.PutUint16(hdr[2:], uint16(tcp.SrcPort))
	binary.BigEndian.PutUint32(hdr[4:], tcp.Ack-1)
	hdr[12] = 5 << 4 // data offset: 20 bytes
	hdr[13] = 0x02   // SYN
	var syn layers.TCP
	if err := syn.DecodeFromBytes(hdr, gopacket.NilDecodeFeedback); err != nil {
		return
	}
	a.AssembleWithTimestamp(netFlow.Reverse(), &syn, at)
}

// anyPortBPFTerms are the capture-filter terms that admit the start of a
// handshake on any port.
//
// Each term tests bytes at a fixed place in the payload, which the kernel does
// for every packet it sees anyway; what reaches the sensor is the packet that
// begins a handshake and nothing else of that connection. IPv4 uses pcap's
// tcp[]/udp[] accessors. Those do not exist for IPv6, so the IPv6 terms index
// from the fixed header and match only packets without extension headers,
// which is how TCP and UDP normally travel.
func anyPortBPFTerms(cfg *config.Config) []string {
	const (
		// payload offset of a TCP segment: the data-offset nibble, in bytes
		tcp4 = "((tcp[12:1] & 0xf0) >> 2)"
		tcp6 = "(40 + ((ip6[52:1] & 0xf0) >> 2))"
	)
	// TLS record carrying a ClientHello or a ServerHello.
	tlsHello := func(acc, off string) string {
		return fmt.Sprintf("%[1]s[%[2]s:2] = 0x1603 and %[1]s[%[2]s + 2:1] <= 4 and %[1]s[%[2]s + 5:1] >= 1 and %[1]s[%[2]s + 5:1] <= 2", acc, off)
	}
	// "SSH-", and SSH_MSG_KEXINIT (length under 64 KiB, message 20).
	sshStart := func(acc, off string) string {
		return fmt.Sprintf("%[1]s[%[2]s:4] = 0x5353482d or (%[1]s[%[2]s:2] = 0 and %[1]s[%[2]s + 5:1] = 20)", acc, off)
	}
	terms := []string{
		// A SYN-ACK: the one packet per connection that says which end
		// listens (noteListener). These two terms come FIRST. A SYN-ACK
		// carries no payload, and a filter that reads past the end of a
		// packet rejects it outright, whatever terms follow: placed after the
		// payload tests below, they would never be reached.
		"(tcp[tcpflags] & (tcp-syn|tcp-ack) = (tcp-syn|tcp-ack))",
		"(ip6[6:1] = 6 and ip6[53:1] & 0x12 = 0x12)",
		"(" + tlsHello("tcp", tcp4) + ")",
		"(" + sshStart("tcp", tcp4) + ")",
		"(ip6[6:1] = 6 and ((" + tlsHello("ip6", tcp6) + ") or " + sshStart("ip6", tcp6) + "))",
		// QUIC v1 long-header Initial.
		"(udp[8:1] & 0xf0 = 0xc0 and udp[9:4] = 1)",
		"(ip6[6:1] = 17 and ip6[48:1] & 0xf0 = 0xc0 and ip6[49:4] = 1)",
	}
	if cfg.Capture.EnableWireGuard {
		// Handshake initiation: UDP length 8 + 148, type 1, reserved zero.
		terms = append(terms,
			"(udp[4:2] = 156 and udp[8:4] = 0x01000000)",
			"(ip6[6:1] = 17 and ip6[44:2] = 156 and ip6[48:4] = 0x01000000)",
		)
	}
	return terms
}

// handshakeOnlyPortTerm replaces the whole-port terms of the TLS and SSH ports
// when capture.handshakePacketsOnly is set: of those ports only the packets
// that open and close a connection are admitted, so the assemblers still see
// every connection start and end, and the handshake itself arrives through
// anyPortBPFTerms like any other port's.
func handshakeOnlyPortTerm(ports []string) string {
	if len(ports) == 0 {
		return ""
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = "tcp port " + p
	}
	return "((" + strings.Join(parts, " or ") + ") and tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst) != 0)"
}
