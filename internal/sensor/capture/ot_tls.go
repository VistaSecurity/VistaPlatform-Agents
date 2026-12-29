package capture

import (
	"encoding/binary"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/tcpassembly"
)

// TLS on the industrial ports.
//
// getProtocolFromPort names a plaintext protocol for 102, 502, 4840, 5094,
// 20000 and 44818, and the same protocols are also run inside TLS on those
// same ports (IEC 62351-3 for DNP3 and MMS, among others). The port cannot say
// which it is; the first bytes of the connection can. So every TCP connection
// on one of these ports goes through an otStream, which reads each direction's
// first bytes and hands that direction either to the port's plaintext decoder,
// exactly as it always was, or to the TLS decoder every other TLS connection
// uses. There is no second TLS parser here.
//
// The two directions of a connection share an otConnection, because each
// decides for the other: once either has shown TLS, nothing more of the
// connection reaches a plaintext decoder. Without that, ciphertext holding a
// chance 05 64 would be reported as plaintext DNP3.
//
// Server -> client bytes are read to recognise TLS. They are given to no
// plaintext decoder but OPC UA's, which takes the server's certificate from them
// (serverHalves): the others orient a flow by its destination port.

// isOTTCPProtocol reports whether a port-table name is one of the industrial
// protocols that may be plaintext or inside TLS on its port.
func isOTTCPProtocol(protocol string) bool {
	switch protocol {
	case "Modbus", "MMS", "DNP3", "OPC_UA", "EtherNet_IP", "HART_IP":
		return true
	}
	return false
}

// isOTPort is isOTTCPProtocol for a port number.
func isOTPort(port int) bool {
	return isOTTCPProtocol(getProtocolFromPort(port, false, nil))
}

// tlsStart is what the first bytes of a run say about TLS.
type tlsStart int

const (
	tlsStartNo    tlsStart = iota
	tlsStartShort          // too few bytes to say
	tlsStartRecord
	tlsStartClientHello
	tlsStartServerHello
)

// tlsStartOf judges the first bytes of a direction, or of a segment. A hello
// is recognised as on any other port (tlsHelloKind). Any other TLS record is
// recognised by its header, so that a connection whose handshake was not
// captured is known to be ciphertext; it is claimed as nothing, because the
// TLS decoder reports only a connection it saw a handshake message of.
//
// None of the plaintext protocols can begin this way. The nearest is Modbus,
// whose first two bytes are a transaction number and may be 16 03, but whose
// next two are always zero: a record header with version 3.0 and, for any
// Modbus length, no room for a hello.
func tlsStartOf(p []byte) tlsStart {
	if len(p) == 0 {
		return tlsStartShort
	}
	if p[0] < 0x14 || p[0] > 0x18 || (len(p) > 1 && p[1] != 0x03) || (len(p) > 2 && p[2] > 0x04) {
		return tlsStartNo
	}
	if len(p) < 11 {
		// A hello needs eleven bytes to be told from its neighbours. The other
		// records are judged by their header.
		if p[0] == 0x16 || len(p) < 5 {
			return tlsStartShort
		}
	}
	switch tlsHelloKind(p) {
	case 0x01:
		return tlsStartClientHello
	case 0x02:
		return tlsStartServerHello
	}
	if p[2] == 0 || binary.BigEndian.Uint16(p[3:5]) == 0 || !isTLSRecordHeader(p) {
		return tlsStartNo
	}
	return tlsStartRecord
}

// maxOTConnections bounds the connection table, as anyPortMaxFlows does the
// any-port one. A connection is forgotten after assemblerMaxIdle of silence.
const maxOTConnections = 16384

// otConnection is one TCP connection on an industrial port, shared by the
// streams of its two directions.
type otConnection struct {
	// key is the orientation of direction 0, whichever was seen first.
	key tlsFlowKey
	// streams are the two directions, 0 in key's orientation.
	streams [2]*otStream
	// tls is set once either direction has shown a TLS record, and never
	// cleared. serverDir then says which direction carries the server's bytes.
	tls       bool
	serverDir int
	lastSeen  time.Time
}

// otConnections is the table of them. It is used only from the stream
// factories and the eviction, all of which run under
// PacketCapture.assemblerMu.
type otConnections struct {
	byKey map[tlsFlowKey]*otConnection
	tls   *TLSStreamFactory
}

func newOTConnections(tls *TLSStreamFactory) *otConnections {
	return &otConnections{byKey: make(map[tlsFlowKey]*otConnection), tls: tls}
}

// decoder wraps a port's plaintext stream factory. It may give
// no stream (nil) for one that has no plaintext decoder: the server's half of a
// connection, except OPC UA's, and a port whose decoder is turned off.
func (t *otConnections) decoder(inner tcpassembly.StreamFactory) tcpassembly.StreamFactory {
	return &otStreamFactory{table: t, inner: inner}
}

// attach gives a stream its place in its connection.
func (t *otConnections) attach(s *otStream) {
	c, dir := t.byKey[s.flow], 0
	if c == nil {
		if c = t.byKey[s.flow.reverse()]; c != nil {
			dir = 1
		}
	}
	if c == nil {
		if len(t.byKey) >= maxOTConnections {
			t.evictOldest(maxOTConnections / 8)
		}
		c = &otConnection{key: s.flow}
		t.byKey[s.flow] = c
	}
	s.reused = c.streams[dir] != nil
	s.conn, s.dir = c, dir
	c.streams[dir] = s
}

// begun reports whether a direction's bytes are already being read.
func (t *otConnections) begun(flow tlsFlowKey) bool {
	c, dir := t.byKey[flow], 0
	if c == nil {
		c, dir = t.byKey[flow.reverse()], 1
	}
	return c != nil && c.streams[dir] != nil && c.streams[dir].begun
}

// renew starts a new connection for a stream that began with a SYN on ports an
// earlier connection used: what that one was says nothing about this one.
func (t *otConnections) renew(s *otStream) {
	if t.byKey[s.conn.key] == s.conn {
		delete(t.byKey, s.conn.key)
	}
	t.attach(s)
}

// evictOlderThan forgets the connections whose last segment is older than
// cutoff, in packet time, alongside the assemblers' own eviction. A stream
// still open keeps its connection. One with no time yet has segments waiting
// in an assembler, which will deliver them.
func (t *otConnections) evictOlderThan(cutoff time.Time) {
	for k, c := range t.byKey {
		if !c.lastSeen.IsZero() && c.lastSeen.Before(cutoff) {
			delete(t.byKey, k)
		}
	}
}

// evictOldest drops about the n connections that have been quiet longest, by
// sampling, as anyPortFlows.evictOldestLocked does.
func (t *otConnections) evictOldest(n int) {
	for ; n > 0 && len(t.byKey) > 0; n-- {
		var oldest *otConnection
		i := 0
		for _, c := range t.byKey {
			if oldest == nil || c.lastSeen.Before(oldest.lastSeen) {
				oldest = c
			}
			if i++; i >= 16 {
				break
			}
		}
		delete(t.byKey, oldest.key)
	}
}

// serverHalves is the plaintext side of the server -> client streams: a decoder
// for the protocols that read that half, nil for the rest.
type serverHalves struct{ opcua *OPCUAStreamFactory }

func (f *serverHalves) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	if f.opcua != nil && portFromEndpoint(transportFlow.Src()) == 4840 && portFromEndpoint(transportFlow.Dst()) != 4840 {
		return f.opcua.New(netFlow, transportFlow)
	}
	return nil
}

type otStreamFactory struct {
	table *otConnections
	inner tcpassembly.StreamFactory
}

// New is called once per direction. The plaintext decoder's own stream is
// created now, whatever the connection turns out to be, so that it starts from
// the same place it always has.
func (f *otStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	s := &otStream{table: f.table, flow: tlsFlowKey{net: netFlow, transport: transportFlow}}
	if f.inner != nil {
		s.plain = f.inner.New(netFlow, transportFlow)
	}
	f.table.attach(s)
	if s.conn.tls && !s.reused {
		s.join()
	}
	return s
}

// otStream is one direction of a connection on an industrial port.
type otStream struct {
	table *otConnections
	flow  tlsFlowKey
	conn  *otConnection
	dir   int
	// reused is set when this direction of the connection had a stream before.
	reused bool

	// plain is the port's plaintext decoder, nil when there is none for this
	// direction; tls is this direction's place in the TLS session, taken as
	// soon as either direction shows TLS.
	plain tcpassembly.Stream
	tls   *TLSStream

	// fromStart is set when this direction's SYN was seen and nothing has been
	// lost since: its next byte is then the first the peer sent, and what it
	// is settles the question. Until it is settled, held keeps the bytes that
	// are too few to judge (fewer than eleven).
	fromStart bool
	settled   bool
	begun     bool // bytes, or the start, have been delivered
	held      []byte
	closed    bool
}

// Reassembled receives this direction's bytes in order.
func (s *otStream) Reassembled(reassembly []tcpassembly.Reassembly) {
	if len(reassembly) == 0 {
		return
	}
	s.begun = true
	if reassembly[0].Start {
		if s.reused {
			s.table.renew(s)
		}
		s.fromStart = true
	}
	if seen := reassembly[len(reassembly)-1].Seen; seen.After(s.conn.lastSeen) {
		s.conn.lastSeen = seen
	}
	if s.conn.tls {
		s.forwardTLS(reassembly)
		return
	}
	for i, r := range reassembly {
		if r.Skip != 0 {
			// Bytes are missing here: what follows is no longer the start.
			s.fromStart = false
		}
		if len(r.Bytes) == 0 || (s.fromStart && s.settled) {
			continue
		}
		start := r.Bytes
		if s.fromStart {
			start = append(s.held, r.Bytes...)
		}
		kind := tlsStartOf(start)
		if kind >= tlsStartRecord {
			// Elements before this one are the unread middle of the same
			// connection: ciphertext, so they go nowhere.
			s.upgrade(kind)
			s.forwardTLS(reassembly[i:])
			return
		}
		if !s.fromStart {
			// A direction joined part way through is never settled: each
			// segment is looked at, because the first may have been the middle
			// of a record.
			continue
		}
		if kind == tlsStartShort {
			// Too few to judge. The assembler reuses its bytes: keep a copy.
			s.held = append([]byte(nil), start...)
			reassembly[i].Bytes = nil
			continue
		}
		s.settled = true
	}
	if s.fromStart && !s.settled && len(s.held) > 0 {
		return // nothing is handed on until the first bytes are judged
	}
	s.forwardPlain(reassembly)
}

// forwardPlain gives bytes to the port's own decoder, with any that were held
// back in front of them.
func (s *otStream) forwardPlain(reassembly []tcpassembly.Reassembly) {
	held := s.held
	s.held = nil
	if s.plain == nil {
		return
	}
	if len(held) > 0 {
		reassembly = append([]tcpassembly.Reassembly{{Bytes: held}}, reassembly...)
	}
	s.plain.Reassembled(reassembly)
}

// forwardTLS gives bytes to the TLS decoder, likewise.
func (s *otStream) forwardTLS(reassembly []tcpassembly.Reassembly) {
	s.join()
	held := s.held
	s.held = nil
	if len(held) > 0 {
		reassembly = append([]tcpassembly.Reassembly{{Bytes: held}}, reassembly...)
	}
	s.tls.Reassembled(reassembly)
}

// upgrade records that the connection is TLS and gives both directions their
// place in one TLS session. Both now, not each on its first bytes: a client
// that closes before the server's hello has been read would otherwise be the
// session's only direction, and the record would be written without the answer.
func (s *otStream) upgrade(kind tlsStart) {
	c := s.conn
	c.tls = true
	fromServer := false
	switch kind {
	case tlsStartClientHello:
	case tlsStartServerHello:
		fromServer = true
	default:
		// No hello to say so: the server is the side on the industrial port.
		fromServer = isOTPort(portFromEndpoint(s.flow.transport.Src())) &&
			!isOTPort(portFromEndpoint(s.flow.transport.Dst()))
	}
	c.serverDir = 1 - s.dir
	if fromServer {
		c.serverDir = s.dir
	}
	s.join()
	if peer := c.streams[1-s.dir]; peer != nil && !peer.closed {
		peer.join()
		if len(peer.held) > 0 {
			peer.forwardTLS(nil)
		}
	}
}

// join takes this direction's place in the connection's TLS session.
func (s *otStream) join() {
	if s.tls != nil {
		return
	}
	fromServer := s.dir == s.conn.serverDir
	key := s.flow
	if fromServer {
		key = key.reverse()
	}
	s.tls = s.table.tls.adoptByContent(key, fromServer)
}

// ReassemblyComplete is called when this direction ends.
func (s *otStream) ReassemblyComplete() {
	if s.closed {
		return
	}
	s.closed = true
	if s.tls == nil && len(s.held) > 0 {
		s.forwardPlain(nil)
	}
	if s.plain != nil {
		// In a TLS connection the plaintext decoder was given nothing, and this
		// only releases its session.
		s.plain.ReassemblyComplete()
	}
	if s.tls != nil {
		s.tls.ReassemblyComplete()
	}
}

var _ tcpassembly.Stream = (*otStream)(nil)
var _ tcpassembly.StreamFactory = (*otStreamFactory)(nil)
