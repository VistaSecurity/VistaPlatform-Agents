package capture

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/tcpassembly"
)

const (
	// maxSTARTTLSPlaintextBuffer is the maximum number of bytes buffered
	// before a STARTTLS upgrade is detected. If exceeded, the stream is discarded.
	maxSTARTTLSPlaintextBuffer = 4096

	// maxConcurrentSTARTTLSStreams limits memory consumption on high-volume
	// STARTTLS ports (e.g., SMTP relays). Once reached, new streams are ignored.
	maxConcurrentSTARTTLSStreams = 1000
)

// starttlsSession is one connection on a STARTTLS port, shared by the two
// streams (one per direction) that carry it.
type starttlsSession struct {
	// upgraded is set once either direction has shown the switch to TLS.
	upgraded bool
	// streams are the connection's two directions: 0 is client -> server.
	streams  [2]*STARTTLSStream
	open     int
	lastSeen time.Time
}

// STARTTLSStreamFactory creates STARTTLSStream instances for TCP flows on
// plaintext ports that may upgrade to TLS via STARTTLS.
//
// It decodes no TLS itself. A stream watches the plaintext for the upgrade and
// from there hands its bytes to a TLSStream of the TLS factory, so an upgraded
// connection is read by the same code as a connection that began with TLS:
// both hellos, the TLS <= 1.2 certificate chain, the key exchange.
type STARTTLSStreamFactory struct {
	mu          sync.Mutex
	sessions    map[tlsFlowKey]*starttlsSession // keyed client -> server
	tls         *TLSStreamFactory
	ports       []int // configured STARTTLS ports
	activeCount int64 // atomic: current number of active streams
}

// NewSTARTTLSStreamFactory creates a new factory for STARTTLS detection. tls
// is the factory that reads a connection once it has upgraded.
func NewSTARTTLSStreamFactory(tls *TLSStreamFactory, ports []int) *STARTTLSStreamFactory {
	return &STARTTLSStreamFactory{
		sessions: make(map[tlsFlowKey]*starttlsSession),
		tls:      tls,
		ports:    ports,
	}
}

// New creates a new STARTTLSStream for one direction of a TCP flow. Both
// directions share a session: the client's command and the server's go-ahead
// travel in opposite directions, and so do the two hellos that follow.
func (f *STARTTLSStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	// Enforce concurrent stream limit
	if atomic.LoadInt64(&f.activeCount) >= maxConcurrentSTARTTLSStreams {
		return &discardStream{}
	}
	atomic.AddInt64(&f.activeCount, 1)

	// The server is the side on the STARTTLS port.
	dstPort := portFromEndpoint(transportFlow.Dst())
	srcPort := portFromEndpoint(transportFlow.Src())
	fromServer := !portInList(dstPort, f.ports) && portInList(srcPort, f.ports)
	key := tlsFlowKey{net: netFlow, transport: transportFlow}
	serverPort := dstPort
	if fromServer {
		key = tlsFlowKey{net: netFlow.Reverse(), transport: transportFlow.Reverse()}
		serverPort = srcPort
	}

	s := &STARTTLSStream{
		factory:    f,
		key:        key,
		fromServer: fromServer,
		proto:      protocolForPort(serverPort),
		serverPort: serverPort,
	}
	dir := 0
	if fromServer {
		dir = 1
	}

	f.mu.Lock()
	sess, ok := f.sessions[key]
	if !ok {
		sess = &starttlsSession{}
		f.sessions[key] = sess
	}
	sess.lastSeen = time.Now()
	sess.streams[dir] = s
	sess.open++
	upgraded := sess.upgraded
	f.mu.Unlock()

	s.sess = sess
	if upgraded {
		// The other direction showed the upgrade before this one's first
		// segment was processed.
		s.join()
	}
	return s
}

// FlushOldSessions removes stale STARTTLS sessions. A session that upgraded
// lives on in the TLS factory, which flushes (and emits) it itself.
func (f *STARTTLSStreamFactory) FlushOldSessions(maxAge time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cutoff := time.Now().Add(-maxAge)
	for key, sess := range f.sessions {
		if sess.lastSeen.Before(cutoff) {
			delete(f.sessions, key)
		}
	}
}

// STARTTLSStream handles one direction of a TCP flow on a STARTTLS port. It
// buffers plaintext looking for the upgrade, then forwards everything to a
// TLSStream.
type STARTTLSStream struct {
	factory    *STARTTLSStreamFactory
	key        tlsFlowKey // the session's client -> server key
	sess       *starttlsSession
	fromServer bool
	proto      *starttlsProtocol
	serverPort int
	buf        []byte // plaintext buffer before upgrade
	// tls is this direction's place in the TLS session. It is taken as soon as
	// EITHER direction shows the upgrade, so the session stays open until both
	// have ended; feeding says this direction has reached its own hello and
	// passes its bytes on.
	tls     *TLSStream
	feeding bool
	done    bool
}

// Reassembled is called by tcpassembly with reassembled bytes.
func (s *STARTTLSStream) Reassembled(reassembly []tcpassembly.Reassembly) {
	for _, r := range reassembly {
		s.sess.lastSeen = time.Now()
		if s.feeding {
			s.tls.Reassembled([]tcpassembly.Reassembly{r})
			continue
		}
		s.buf = append(s.buf, r.Bytes...)
		if len(s.buf) > maxSTARTTLSPlaintextBuffer {
			// Too much plaintext without upgrade — discard
			s.buf = nil
			return
		}
		s.tryUpgrade()
	}
}

// tryUpgrade looks for the switch to TLS in this direction's buffered bytes
// and, having found it, forwards the TLS part to a TLSStream.
//
// A direction can show the upgrade by itself (the client's STARTTLS command
// followed by its ClientHello). The other direction often cannot: a
// PostgreSQL server answers the SSLRequest with one byte, 'S', and then sends
// its ServerHello. So once either direction has upgraded, the other's TLS
// starts at the first hello in its bytes, whatever preceded it.
func (s *STARTTLSStream) tryUpgrade() {
	if s.feeding || len(s.buf) == 0 {
		return
	}
	offset := -1
	if s.sess.upgraded {
		offset = findTLSHello(s.buf)
	} else if s.proto != nil {
		if detected, at := s.proto.Detect(s.buf); detected {
			offset = at
			s.sess.upgraded = true
			log.Printf("STARTTLS upgrade detected: %s on port %d (%s:%d)",
				s.proto.Name, s.serverPort, s.key.net.Dst().String(), s.serverPort)
		}
	}
	if offset < 0 {
		return
	}
	s.join()
	s.feeding = true
	rest := s.buf[offset:]
	s.buf = nil
	s.tls.Reassembled([]tcpassembly.Reassembly{{Bytes: rest}})

	// The other direction joins the TLS session now, before it has reached its
	// own hello. Packets of the two directions are not processed in wire
	// order: this direction can end (the client's FIN) before the server's
	// hello has been read, and a session that only the client had joined would
	// be written then, without the server's answer. The peer may also already
	// hold its hello.
	dir := 0
	if s.fromServer {
		dir = 1
	}
	if peer := s.sess.streams[1-dir]; peer != nil && !peer.done {
		peer.join()
		peer.tryUpgrade()
	}
}

// join takes this direction's place in the connection's TLS session.
func (s *STARTTLSStream) join() {
	if s.tls != nil {
		return
	}
	protoName := "unknown"
	if s.proto != nil {
		protoName = s.proto.Name
	}
	s.tls = s.factory.tls.adoptSTARTTLS(s.key, s.fromServer, protoName, s.serverPort)
}

// findTLSHello returns the offset of the first TLS record in buf that carries
// a ClientHello or a ServerHello, or -1. Stricter than findTLSRecord: with no
// protocol keyword in front of it, the hello itself has to be the evidence.
func findTLSHello(buf []byte) int {
	for i := 0; i+11 <= len(buf); i++ {
		if buf[i] == 0x16 && tlsHelloKind(buf[i:]) != 0 {
			return i
		}
	}
	return -1
}

// ReassemblyComplete is called when one direction of the TCP stream ends.
func (s *STARTTLSStream) ReassemblyComplete() {
	atomic.AddInt64(&s.factory.activeCount, -1)
	s.done = true
	if s.tls != nil {
		// Emits the session when its last direction completes.
		s.tls.ReassemblyComplete()
	}
	s.factory.mu.Lock()
	defer s.factory.mu.Unlock()
	s.sess.open--
	if s.sess.open <= 0 && s.factory.sessions[s.key] == s.sess {
		delete(s.factory.sessions, s.key)
	}
}

// discardStream is a no-op stream used when the concurrent stream limit is reached.
type discardStream struct{}

func (d *discardStream) Reassembled([]tcpassembly.Reassembly) {}
func (d *discardStream) ReassemblyComplete()                  {}

// Compile-time interface checks
var _ tcpassembly.Stream = (*STARTTLSStream)(nil)
var _ tcpassembly.StreamFactory = (*STARTTLSStreamFactory)(nil)
var _ tcpassembly.Stream = (*discardStream)(nil)
