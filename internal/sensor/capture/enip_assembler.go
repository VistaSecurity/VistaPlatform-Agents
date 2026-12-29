package capture

import (
	"encoding/binary"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/tcpassembly"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/cache"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
	"github.com/vistasecurity/vistaplatform-agents/shared/otsecurity"
)

// EtherNet/IP CIP passive detector for TCP port 44818.
//
// EtherNet/IP is the Allen-Bradley / Rockwell-ecosystem industrial
// protocol — manufacturing, water/wastewater, automotive. Explicit
// messaging (long-lived engineering / configuration sessions) rides
// TCP 44818 wrapped in a small encapsulation header; implicit cyclic
// I/O messaging runs over UDP 2222 (out of scope here — different
// sensor placement story).
//
// The active prober (ot_probers.go::probeEtherNetIP) already covers
// the List-Identity discovery flow on UDP 44818. This is the symmetric
// passive counterpart so tenants who don't run active probes still see
// their existing EtherNet/IP traffic in the inventory.
//
// Encapsulation header (24 bytes, all integers little-endian):
//
//	Command(2)  Length(2)  SessionHandle(4)  Status(4)
//	SenderContext(8)  Options(4)
//
// Recognized commands:
//
//	0x0063 ListIdentity
//	0x0064 ListServices
//	0x0065 RegisterSession   — first message in any session
//	0x0066 UnRegisterSession
//	0x006F SendRRData        — CIP request/response (one-shot)
//	0x0070 SendUnitData      — CIP messaging on a registered session
//
// Classic CIP is plaintext — we emit `security: "none"`. CIP Security
// (Volume 8 of the CIP spec) wraps the same encapsulation in TLS/DTLS
// and is handled separately (#136).
//
// Reference: ODVA "EtherNet/IP CIP" specification, encapsulation
// protocol §2.

const (
	enipPort           = 44818
	enipHeaderLen      = 24
	enipMaxPayloadSize = 65511 // 65535 - header
	enipMaxBufferLen   = 4096
)

// EtherNet/IP encapsulation commands we recognize. A valid initial frame
// from either client or server must use one of these. Foreign command
// codes mean this isn't an EtherNet/IP stream and we drop the buffer.
const (
	enipCmdNOP               = 0x0000
	enipCmdListServices      = 0x0004
	enipCmdListIdentityCmd   = 0x0063
	enipCmdListInterfaces    = 0x0064
	enipCmdRegisterSession   = 0x0065
	enipCmdUnRegisterSession = 0x0066
	enipCmdSendRRData        = 0x006F
	enipCmdSendUnitData      = 0x0070
)

// enipCommandName returns a human-readable label for a recognized
// command code, or "" when the code is not one we expect on a valid
// EtherNet/IP stream.
func enipCommandName(cmd uint16) string {
	switch cmd {
	case enipCmdNOP:
		return "NOP"
	case enipCmdListServices:
		return "ListServices"
	case enipCmdListIdentityCmd:
		return "ListIdentity"
	case enipCmdListInterfaces:
		return "ListInterfaces"
	case enipCmdRegisterSession:
		return "RegisterSession"
	case enipCmdUnRegisterSession:
		return "UnRegisterSession"
	case enipCmdSendRRData:
		return "SendRRData"
	case enipCmdSendUnitData:
		return "SendUnitData"
	}
	return ""
}

// enipSessionState tracks one TCP flow's accumulated bytes plus the
// session-handle / command observed in the first valid frame, which
// becomes finding metadata.
type enipSessionState struct {
	sessionID  string
	serverIP   string
	serverPort int
	clientIP   string
	direction  string
	iface      string
	buffer     []byte
	emitted    bool // the flow has its final record; nothing more to parse
	lastSeen   time.Time
}

// ENIPStreamFactory creates one ENIPStream per TCP flow on port 44818.
// Reuses tlsFlowKey for the (net, transport) flow tuple — no semantic
// dependency on TLS.
type ENIPStreamFactory struct {
	mu           sync.Mutex
	sessions     map[tlsFlowKey]*enipSessionState
	ifacePending sync.Map
	discoveries  chan<- *models.CryptoDiscovery
	sensorID     string
	cache        *cache.ConnectionCache
}

// NewENIPStreamFactory builds the factory.
func NewENIPStreamFactory(discoveries chan<- *models.CryptoDiscovery, sensorID string, connCache *cache.ConnectionCache) *ENIPStreamFactory {
	return &ENIPStreamFactory{
		sessions:    make(map[tlsFlowKey]*enipSessionState),
		discoveries: discoveries,
		sensorID:    sensorID,
		cache:       connCache,
	}
}

// RegisterIfaceForFlow records the capture interface for the next New().
func (f *ENIPStreamFactory) RegisterIfaceForFlow(key tlsFlowKey, iface string) {
	if iface != "" {
		f.ifacePending.Store(key, iface)
	}
}

// New satisfies tcpassembly.StreamFactory.
func (f *ENIPStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	key := tlsFlowKey{net: netFlow, transport: transportFlow}
	dstPort := portFromEndpoint(transportFlow.Dst())
	srcPort := portFromEndpoint(transportFlow.Src())

	serverIP := netFlow.Dst().String()
	serverPort := dstPort
	clientIP := netFlow.Src().String()
	if srcPort == enipPort && dstPort != enipPort {
		serverIP = netFlow.Src().String()
		serverPort = srcPort
		clientIP = netFlow.Dst().String()
	}

	iface := ""
	if v, ok := f.ifacePending.LoadAndDelete(key); ok {
		iface, _ = v.(string)
	}

	f.mu.Lock()
	state, exists := f.sessions[key]
	if !exists {
		state = &enipSessionState{
			sessionID:  uuid.New().String(),
			serverIP:   serverIP,
			serverPort: serverPort,
			clientIP:   clientIP,
			direction:  otFlowDirection(srcPort, dstPort, enipPort),
			iface:      iface,
			lastSeen:   time.Now(),
		}
		f.sessions[key] = state
	} else if iface != "" && state.iface == "" {
		state.iface = iface
	}
	f.mu.Unlock()

	return &ENIPStream{factory: f, key: key, state: state}
}

// FlushOldSessions removes stale sessions older than maxAge.
func (f *ENIPStreamFactory) FlushOldSessions(maxAge time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cutoff := time.Now().Add(-maxAge)
	for key, state := range f.sessions {
		if state.lastSeen.Before(cutoff) {
			delete(f.sessions, key)
		}
	}
}

// ENIPStream consumes reassembled bytes for one TCP flow.
type ENIPStream struct {
	factory *ENIPStreamFactory
	key     tlsFlowKey
	state   *enipSessionState
}

func (s *ENIPStream) Reassembled(reassembly []tcpassembly.Reassembly) {
	for _, r := range reassembly {
		s.state.buffer = append(s.state.buffer, r.Bytes...)
		s.state.lastSeen = time.Now()
	}
	// Cap buffer growth — one encapsulation header + a small CIP payload
	// is all we need to confirm and emit. Pathological streams can't
	// burn unbounded memory.
	if len(s.state.buffer) > enipMaxBufferLen {
		s.state.buffer = s.state.buffer[:enipMaxBufferLen]
	}
	s.processBuffer()
}

func (s *ENIPStream) ReassemblyComplete() {
	s.processBuffer()
	s.factory.mu.Lock()
	delete(s.factory.sessions, s.key)
	s.factory.mu.Unlock()
}

// processBuffer consumes complete encapsulation frames from the buffer. It
// stops at the first session or CIP message it decodes. A discovery command
// (ListIdentity and its siblings) is reported too, but parsing goes on past
// it: a CIP Security device answers those in the clear as well.
func (s *ENIPStream) processBuffer() {
	for !s.state.emitted {
		buf := s.state.buffer
		if len(buf) < enipHeaderLen {
			return
		}
		cmd, payloadLen, sessionHandle, status, ok := parseENIPHeader(buf)
		totalLen := enipHeaderLen + payloadLen
		if !ok || totalLen > enipMaxBufferLen {
			// Not an EtherNet/IP encapsulation header (non-EtherNet/IP traffic
			// that landed on port 44818), or a frame the bounded buffer can
			// never hold — drop the whole buffer.
			break
		}
		if len(buf) < totalLen {
			return // wait for more bytes
		}
		s.emitDiscovery(cmd, sessionHandle, status, enipMessageDecoded(cmd, buf[:totalLen]))
		s.state.buffer = buf[totalLen:]
	}
	s.state.buffer = nil
}

// enipMessageDecoded reports whether a complete frame is a session or CIP
// message whose body has the shape the encapsulation protocol gives it.
func enipMessageDecoded(cmd uint16, frame []byte) bool {
	// Options must be zero; a receiver discards the frame otherwise.
	if binary.LittleEndian.Uint32(frame[20:24]) != 0 {
		return false
	}
	body := frame[enipHeaderLen:]
	switch cmd {
	case enipCmdRegisterSession: // protocol version 1, option flags 0
		return len(body) == 4 && binary.LittleEndian.Uint16(body) == 1 && binary.LittleEndian.Uint16(body[2:]) == 0
	case enipCmdUnRegisterSession:
		return len(body) == 0
	case enipCmdSendRRData, enipCmdSendUnitData:
		// Interface handle 0 (CIP), timeout, then item count and items, each
		// a type, a length and that many bytes, filling the body exactly.
		if len(body) < 8 || binary.LittleEndian.Uint32(body) != 0 {
			return false
		}
		items, rest := int(binary.LittleEndian.Uint16(body[6:])), body[8:]
		if items < 2 {
			return false
		}
		for ; items > 0; items-- {
			if len(rest) < 4 {
				return false
			}
			n := 4 + int(binary.LittleEndian.Uint16(rest[2:]))
			if len(rest) < n {
				return false
			}
			rest = rest[n:]
		}
		return len(rest) == 0
	}
	return false
}

// parseENIPHeader validates and parses the 24-byte EtherNet/IP
// encapsulation header. Returns (cmd, payloadLen, sessionHandle, status,
// true) on success; the boolean is false when the bytes don't look like
// an EtherNet/IP header (caller should drop the buffer).
func parseENIPHeader(buf []byte) (cmd uint16, payloadLen int, sessionHandle, status uint32, ok bool) {
	if len(buf) < enipHeaderLen {
		return 0, 0, 0, 0, false
	}
	cmd = binary.LittleEndian.Uint16(buf[0:2])
	if enipCommandName(cmd) == "" {
		return 0, 0, 0, 0, false
	}
	payloadLen = int(binary.LittleEndian.Uint16(buf[2:4]))
	if payloadLen > enipMaxPayloadSize {
		return 0, 0, 0, 0, false
	}
	sessionHandle = binary.LittleEndian.Uint32(buf[4:8])
	status = binary.LittleEndian.Uint32(buf[8:12])
	return cmd, payloadLen, sessionHandle, status, true
}

// emitDiscovery reports the EtherNet/IP session. Dedup via
// ConnectionCache so repeated connections to the same server collapse
// to one finding per TTL window.
func (s *ENIPStream) emitDiscovery(cmd uint16, sessionHandle, status uint32, decodedClear bool) {
	s.state.emitted = decodedClear
	if !shouldReportOT(s.factory.cache, s.state.serverIP, s.state.serverPort, "EtherNet_IP", decodedClear) {
		return
	}

	metadata := map[string]interface{}{
		"session_id":        s.state.sessionID,
		"reassembled":       true,
		"transport":         "tcp",
		"enip_command":      int(cmd),
		"enip_command_name": enipCommandName(cmd),
		"session_handle":    int(sessionHandle),
		"enip_status":       int(status),
		// Classic CIP is plaintext — absence of crypto is itself the
		// finding for the OT lens / BP-011 evaluation. CIP Security
		// (TLS/DTLS-wrapped EtherNet/IP, ODVA Volume 8) is handled
		// separately by the TLS assembler.
		"security":     "none",
		otsecurity.Key: otsecurity.FrameWithDirection(time.Now(), decodedClear, s.state.direction),
	}
	if s.state.iface != "" {
		metadata["interface"] = s.state.iface
	}

	discovery := &models.CryptoDiscovery{
		ID:              uuid.New().String(),
		SensorID:        s.factory.sensorID,
		Timestamp:       time.Now(),
		SourceIP:        s.state.clientIP,
		DestIP:          s.state.serverIP,
		Port:            s.state.serverPort,
		Protocol:        "EtherNet_IP",
		Version:         "CIP",
		CipherSuite:     "",
		DiscoveryMethod: "passive",
		Confidence:      0.95,
		RawMetadata:     metadata,
		SessionID:       s.state.sessionID,
		CreatedAt:       time.Now(),
	}
	select {
	case s.factory.discoveries <- discovery:
	default:
		log.Printf("Warning: EtherNet/IP discovery channel full, dropping session %s", s.state.sessionID)
	}
}

// Compile-time interface checks
var _ tcpassembly.Stream = (*ENIPStream)(nil)
var _ tcpassembly.StreamFactory = (*ENIPStreamFactory)(nil)
