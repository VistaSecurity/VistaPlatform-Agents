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
)

// SSH message types
const (
	sshMsgKexInit = 20
)

// sshFlowKey identifies a TCP flow
type sshFlowKey struct {
	net, transport gopacket.Flow
}

// sshKexInitData holds parsed SSH_MSG_KEXINIT fields
type sshKexInitData struct {
	kexAlgorithms            []string
	serverHostKeyAlgorithms  []string
	encryptionAlgorithmsC2S  []string
	encryptionAlgorithmsS2C  []string
	macAlgorithmsC2S         []string
	macAlgorithmsS2C         []string
	compressionAlgorithmsC2S []string
	compressionAlgorithmsS2C []string
}

// sshSessionState is one SSH connection's handshake, shared by the two
// streams (one per direction) that carry it.
type sshSessionState struct {
	sessionID  string
	serverIP   string
	serverPort int
	clientIP   string
	iface      string
	// byContent is set when the connection was named by its identification
	// string, not its port.
	byContent bool
	// serverBanner and clientBanner are the identification strings each side
	// sent. Only the server's describes the service at serverIP:serverPort.
	serverBanner string
	clientBanner string
	clientKex    *sshKexInitData
	serverKex    *sshKexInitData
	// openStreams counts the streams sharing this session; it is finished
	// when the last one completes.
	openStreams int
	lastSeen    time.Time
	complete    bool
}

// SSHStreamFactory creates SSHStream instances for each new TCP flow
type SSHStreamFactory struct {
	mu          sync.Mutex
	sessions    map[sshFlowKey]*sshSessionState
	discoveries chan<- *models.CryptoDiscovery
	sensorID    string
	cache       *cache.ConnectionCache // shared dedup cache
	// isServerPort reports whether a port is one the port tables give to SSH.
	// nil means port 22 only.
	isServerPort func(port int) bool
	// anyPort names the connections recognised as SSH by content, on ports
	// isServerPort does not claim. nil when that is off.
	anyPort *anyPortFlows
	// follow asks for an endpoint to be captured whole when a record of it
	// comes out incomplete; nil when nothing is followed. See follow.go.
	follow *endpointFollower
}

// setFollower sets what incomplete records ask to be followed by.
func (f *SSHStreamFactory) setFollower(follow *endpointFollower) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.follow = follow
}

// sshDedupKey is the dedup label of an SSH endpoint.
const sshDedupKey = "SSH"

// whole reports whether the record has both sides' key exchange lists and
// the server's identification string: everything a passive capture reads.
func (st *sshSessionState) whole() bool {
	return st.clientKex != nil && st.serverKex != nil && st.serverBanner != ""
}

// NewSSHStreamFactory creates a new SSHStreamFactory
func NewSSHStreamFactory(discoveries chan<- *models.CryptoDiscovery, sensorID string, connCache *cache.ConnectionCache) *SSHStreamFactory {
	return &SSHStreamFactory{
		sessions:    make(map[sshFlowKey]*sshSessionState),
		discoveries: discoveries,
		sensorID:    sensorID,
		cache:       connCache,
	}
}

func (f *SSHStreamFactory) serverPort(port int) bool {
	if f.isServerPort != nil {
		return f.isServerPort(port)
	}
	return port == 22
}

// New creates a new SSHStream for a TCP flow.
//
// tcpassembly calls New once per DIRECTION of a connection, and both must
// share one session: each side sends its own identification string and its
// own SSH_MSG_KEXINIT, and what the connection uses is the first algorithm on
// the client's list that the server's list also has. A session built from the
// client's half alone recorded the client's software as the server's and
// could name no algorithm at all. The session is therefore keyed by the
// client -> server orientation of the flow.
func (f *SSHStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	fromServer, byContent := false, false
	switch {
	case f.serverPort(portFromEndpoint(transportFlow.Dst())):
	case f.serverPort(portFromEndpoint(transportFlow.Src())):
		fromServer = true
	default:
		// No port names this flow: it is here because its bytes began an SSH
		// exchange, and the flow table recorded which side is the server.
		if known, srv := f.anyPort.orientation(netFlow, transportFlow, protoSSH); known {
			fromServer, byContent = srv, true
		}
	}
	key := sshFlowKey{net: netFlow, transport: transportFlow}
	if fromServer {
		key = sshFlowKey{net: netFlow.Reverse(), transport: transportFlow.Reverse()}
	}

	f.mu.Lock()
	state, ok := f.sessions[key]
	if !ok {
		state = &sshSessionState{
			sessionID:  uuid.New().String(),
			serverIP:   key.net.Dst().String(),
			serverPort: portFromEndpoint(key.transport.Dst()),
			clientIP:   key.net.Src().String(),
			byContent:  byContent,
			lastSeen:   time.Now(),
		}
		f.sessions[key] = state
	}
	state.openStreams++
	f.mu.Unlock()
	return &SSHStream{
		factory:    f,
		key:        key,
		state:      state,
		fromServer: fromServer,
	}
}

// FlushOldSessions flushes incomplete sessions older than maxAge
func (f *SSHStreamFactory) FlushOldSessions(maxAge time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cutoff := time.Now().Add(-maxAge)
	for key, state := range f.sessions {
		if state.lastSeen.Before(cutoff) && !state.complete {
			if state.hasContent() {
				f.emitDiscovery(state)
			}
			state.complete = true // a stream still holding the state must not emit it again
			delete(f.sessions, key)
		}
	}
}

func (st *sshSessionState) hasContent() bool {
	return st.clientKex != nil || st.serverKex != nil || st.serverBanner != "" || st.clientBanner != ""
}

// sshNegotiated is the first name on the client's list that the server's list
// also has: RFC 4253 section 7.1's rule for every algorithm the two KEXINIT
// messages settle. Empty when the lists share nothing or one is missing.
//
// For the key exchange and host key the RFC adds conditions the two lists
// alone cannot decide (the exchange method must be compatible with a host key
// both sides have). Implementations order their lists so that the first common
// name is the one chosen, and that is what is reported.
func sshNegotiated(client, server []string) string {
	for _, c := range client {
		for _, s := range server {
			if c == s {
				return c
			}
		}
	}
	return ""
}

// emitDiscovery creates and sends a CryptoDiscovery for an SSH session.
// Must be called with f.mu held.
func (f *SSHStreamFactory) emitDiscovery(state *sshSessionState) {
	// Dedup check: skip if the same server endpoint was recently reported.
	if state.serverIP != "" {
		whole := state.whole()
		if whole {
			f.follow.done(state.serverIP, state.serverPort, sshDedupKey)
		}
		if f.cache != nil && !reportOnce(f.cache, state.serverIP, state.serverPort, sshDedupKey, whole) {
			return
		}
		if !whole {
			f.follow.want(state.serverIP, state.serverPort, sshDedupKey, time.Now())
		}
	}
	metadata := map[string]interface{}{
		"session_id":  state.sessionID,
		"reassembled": true,
	}
	if state.byContent {
		metadata[identifiedByKey] = identifiedByHandshake
	}
	// ssh_banner is the SERVER's identification string, as it is from the
	// active probe: it describes the service this record is about. The
	// client's goes under its own key and is never a stand-in for it.
	if state.serverBanner != "" {
		metadata["ssh_banner"] = state.serverBanner
	}
	if state.clientBanner != "" {
		metadata["ssh_client_banner"] = state.clientBanner
	}
	if state.clientKex != nil {
		if len(state.clientKex.kexAlgorithms) > 0 {
			metadata["ssh_kex_algorithms_client"] = state.clientKex.kexAlgorithms
		}
		if len(state.clientKex.encryptionAlgorithmsC2S) > 0 {
			metadata["ssh_encryption_algs_c2s_client"] = state.clientKex.encryptionAlgorithmsC2S
		}
		if len(state.clientKex.macAlgorithmsC2S) > 0 {
			metadata["ssh_mac_algs_c2s_client"] = state.clientKex.macAlgorithmsC2S
		}
	}
	if state.serverKex != nil {
		if len(state.serverKex.kexAlgorithms) > 0 {
			metadata["ssh_kex_algorithms_server"] = state.serverKex.kexAlgorithms
		}
		if len(state.serverKex.serverHostKeyAlgorithms) > 0 {
			metadata["ssh_host_key_algs_server"] = state.serverKex.serverHostKeyAlgorithms
		}
		if len(state.serverKex.encryptionAlgorithmsC2S) > 0 {
			metadata["ssh_encryption_algs_c2s_server"] = state.serverKex.encryptionAlgorithmsC2S
		}
		if len(state.serverKex.encryptionAlgorithmsS2C) > 0 {
			metadata["ssh_encryption_algs_s2c_server"] = state.serverKex.encryptionAlgorithmsS2C
		}
		if len(state.serverKex.macAlgorithmsC2S) > 0 {
			metadata["ssh_mac_algs_c2s_server"] = state.serverKex.macAlgorithmsC2S
		}
		if len(state.serverKex.macAlgorithmsS2C) > 0 {
			metadata["ssh_mac_algs_s2c_server"] = state.serverKex.macAlgorithmsS2C
		}
		if len(state.serverKex.compressionAlgorithmsC2S) > 0 {
			metadata["ssh_compression_algs"] = state.serverKex.compressionAlgorithmsC2S
		}
	}
	// What the connection settled on, under the active probe's key names.
	// Only with both lists in hand: one side's preferences are an offer.
	cipher := ""
	if c, s := state.clientKex, state.serverKex; c != nil && s != nil {
		cipher = sshNegotiated(c.encryptionAlgorithmsC2S, s.encryptionAlgorithmsC2S)
		for key, value := range map[string]string{
			"ssh_kex_algorithm":      sshNegotiated(c.kexAlgorithms, s.kexAlgorithms),
			"ssh_host_key_algorithm": sshNegotiated(c.serverHostKeyAlgorithms, s.serverHostKeyAlgorithms),
			"ssh_encryption_alg_c2s": cipher,
			"ssh_encryption_alg_s2c": sshNegotiated(c.encryptionAlgorithmsS2C, s.encryptionAlgorithmsS2C),
			"ssh_mac_alg_c2s":        sshNegotiated(c.macAlgorithmsC2S, s.macAlgorithmsC2S),
			"ssh_mac_alg_s2c":        sshNegotiated(c.macAlgorithmsS2C, s.macAlgorithmsS2C),
		} {
			if value != "" {
				metadata[key] = value
			}
		}
	}
	if state.iface != "" {
		metadata["interface"] = state.iface
	}

	confidence := 0.75
	if state.serverKex != nil {
		confidence = 0.90
	}

	discovery := &models.CryptoDiscovery{
		ID:              uuid.New().String(),
		SensorID:        f.sensorID,
		Timestamp:       time.Now(),
		SourceIP:        state.clientIP,
		DestIP:          state.serverIP,
		Port:            state.serverPort,
		Protocol:        "SSH",
		CipherSuite:     cipher,
		DiscoveryMethod: "passive",
		Confidence:      confidence,
		RawMetadata:     metadata,
		SessionID:       state.sessionID,
		CreatedAt:       time.Now(),
	}

	select {
	case f.discoveries <- discovery:
	default:
		log.Printf("Warning: SSH assembler discovery channel full, dropping session %s", state.sessionID)
	}
}

// SSHStream receives reassembled bytes for one direction of an SSH TCP flow.
// The session is shared with the opposite direction's stream; the byte buffer
// is not, since each direction is its own stream.
type SSHStream struct {
	factory    *SSHStreamFactory
	key        sshFlowKey // the session's client -> server key
	state      *sshSessionState
	fromServer bool // this stream carries server -> client bytes
	buffer     []byte
	// kexSeen is set once this direction's KEXINIT has been read. Everything
	// a direction sends after its key exchange is ciphertext, so nothing
	// further is parsed or buffered.
	kexSeen bool
}

// maxSSHHandshakeBuffer bounds what one direction may buffer before its
// KEXINIT is complete: the identification string plus one maximum-size packet.
const maxSSHHandshakeBuffer = 40000

// Reassembled receives reassembled byte slices
func (s *SSHStream) Reassembled(reassembly []tcpassembly.Reassembly) {
	for _, r := range reassembly {
		s.state.lastSeen = time.Now()
		if s.kexSeen {
			continue
		}
		if r.Skip != 0 {
			// Bytes were lost: what is buffered no longer joins what follows.
			s.buffer = nil
		}
		s.buffer = append(s.buffer, r.Bytes...)
	}
	if len(s.buffer) > maxSSHHandshakeBuffer {
		s.buffer, s.kexSeen = nil, true
		return
	}
	s.processSSHBuffer()
}

// ReassemblyComplete is called when one direction of the TCP stream closes.
// The session is emitted when its LAST direction completes, so a reply still
// in flight joins the client's half rather than being reported apart.
func (s *SSHStream) ReassemblyComplete() {
	s.processSSHBuffer()
	s.factory.mu.Lock()
	defer s.factory.mu.Unlock()
	state := s.state
	state.openStreams--
	if state.openStreams > 0 {
		return
	}
	if !state.complete && state.hasContent() {
		state.complete = true
		s.factory.emitDiscovery(state)
	}
	if s.factory.sessions[s.key] == state {
		delete(s.factory.sessions, s.key)
	}
}

// processSSHBuffer parses this direction's accumulated bytes.
func (s *SSHStream) processSSHBuffer() {
	if s.kexSeen {
		return
	}
	buf := s.buffer
	offset := 0

	// Check for SSH banner at the start (ASCII "SSH-")
	if offset < len(buf) && len(buf) >= 4 && string(buf[offset:offset+4]) == "SSH-" {
		// Find end of banner line
		end := offset
		for end < len(buf) && buf[end] != '\n' {
			end++
		}
		if end < len(buf) {
			banner := string(buf[offset:end])
			// Trim carriage return
			if len(banner) > 0 && banner[len(banner)-1] == '\r' {
				banner = banner[:len(banner)-1]
			}
			if s.fromServer {
				s.state.serverBanner = banner
			} else {
				s.state.clientBanner = banner
			}
			offset = end + 1
		} else {
			// Banner not complete yet
			return
		}
	}

	// Parse SSH binary packets
	// Format: packet_length(4) + padding_length(1) + payload(packet_length-padding_length-1) + padding
	for !s.kexSeen && offset+5 <= len(buf) {
		pktLen := int(binary.BigEndian.Uint32(buf[offset : offset+4]))
		if pktLen < 1 || pktLen > 35000 { // sanity check
			// Invalid packet, skip ahead
			offset++
			continue
		}
		total := 4 + pktLen
		if offset+total > len(buf) {
			break // Wait for more data
		}

		paddingLen := int(buf[offset+4])
		payloadLen := pktLen - paddingLen - 1
		if payloadLen < 1 {
			offset += total
			continue
		}

		payloadStart := offset + 5
		payloadEnd := payloadStart + payloadLen
		if payloadEnd > len(buf) {
			break
		}

		payload := buf[payloadStart:payloadEnd]
		msgType := payload[0]

		if msgType == sshMsgKexInit {
			s.parseKexInit(payload[1:]) // skip msg type byte
		}

		offset += total
	}

	if s.kexSeen {
		s.buffer = nil
		return
	}
	s.buffer = buf[offset:]
}

// parseKexInit parses SSH_MSG_KEXINIT payload (after the message type byte)
// Format: cookie(16) + name-list fields (each: uint32 length + string data) x 10 + follows(bool) + reserved(uint32)
func (s *SSHStream) parseKexInit(payload []byte) {
	if len(payload) < 17 { // 16 cookie + at least 1 byte
		return
	}
	offset := 16 // skip cookie

	readNameList := func() ([]string, int) {
		if offset+4 > len(payload) {
			return nil, -1
		}
		listLen := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
		offset += 4
		if listLen == 0 {
			return nil, 0
		}
		if offset+listLen > len(payload) {
			return nil, -1
		}
		listStr := string(payload[offset : offset+listLen])
		offset += listLen
		if listStr == "" {
			return nil, 0
		}
		return splitNameList(listStr), 0
	}

	kex := &sshKexInitData{}
	var ok int

	if kex.kexAlgorithms, ok = readNameList(); ok < 0 {
		return
	}
	if kex.serverHostKeyAlgorithms, ok = readNameList(); ok < 0 {
		return
	}
	if kex.encryptionAlgorithmsC2S, ok = readNameList(); ok < 0 {
		return
	}
	if kex.encryptionAlgorithmsS2C, ok = readNameList(); ok < 0 {
		return
	}
	if kex.macAlgorithmsC2S, ok = readNameList(); ok < 0 {
		return
	}
	if kex.macAlgorithmsS2C, ok = readNameList(); ok < 0 {
		return
	}
	if kex.compressionAlgorithmsC2S, ok = readNameList(); ok < 0 {
		return
	}
	if kex.compressionAlgorithmsS2C, ok = readNameList(); ok < 0 {
		return
	}

	// Whose KEXINIT this is follows from the direction it travelled, never
	// from the order the two were read in.
	s.kexSeen = true
	s.factory.mu.Lock()
	defer s.factory.mu.Unlock()
	if s.fromServer {
		s.state.serverKex = kex
	} else {
		s.state.clientKex = kex
	}
	// Both KEXINIT messages received: nothing readable follows.
	if s.state.clientKex != nil && s.state.serverKex != nil && !s.state.complete {
		s.state.complete = true
		s.factory.emitDiscovery(s.state)
		if s.factory.sessions[s.key] == s.state {
			delete(s.factory.sessions, s.key)
		}
	}
}

// splitNameList splits a comma-separated SSH name-list string into individual names
func splitNameList(s string) []string {
	if s == "" {
		return nil
	}
	var result []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				result = append(result, s[start:i])
			}
			start = i + 1
		}
	}
	return result
}

// Compile-time interface checks
var _ tcpassembly.Stream = (*SSHStream)(nil)
var _ tcpassembly.StreamFactory = (*SSHStreamFactory)(nil)
