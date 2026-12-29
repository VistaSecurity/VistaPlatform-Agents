package capture

import (
	"crypto/x509"
	"encoding/binary"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/tcpassembly"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/cache"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/discovery"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
	"github.com/vistasecurity/vistaplatform-agents/shared/otsecurity"
)

// OPC UA Binary passive detector for TCP port 4840.
//
// OPC UA is the modern OT secure protocol — x509 certs, configurable
// SecurityPolicies, message signing/encryption modes. The passive parser
// here recognizes the framing:
//
//   Hello (HEL)     — first client → server message; confirms OPC UA service
//   Acknowledge (ACK) — server → client; confirms server speaks OPC UA Binary
//   OpenSecureChannel (OPN) — carries the SecurityPolicy URI
//   Message (MSG)   — the requests made over the channel
//
// From the client's half we extract the SecurityPolicy URI (e.g.
// "...#Basic256Sha256") in the OPN, and the MessageSecurityMode from the OPN and
// the MSGs after it (opcua_mode.go). From the server's half we take one thing:
// the certificate in its OPN. Each side's OPN carries its own sender's
// certificate, and the record is about the server, so the client's is not
// recorded: it would name the client's key as the server's. One record is written per channel,
// once the mode is established, or without a mode when the connection ends or
// has carried many messages without establishing it.
//
// Reference: OPC 10000-6 §7 (Mappings) for binary message structure;
// OPC 10000-7 §6 for SecurityPolicies.

// OPC UA Binary message types we parse. The 4th byte is "F" (final),
// "C" (intermediate chunk), or "A" (abort) — we only care about the
// 3-letter prefix for classification.
const (
	opcuaHeaderLen = 8 // 4-byte type + 4-byte LE size
	// opcuaMaxHeld is the largest HEL/ACK/OPN read. An OPN carries a
	// certificate chain at most. A MSG is never held: only its first bytes are.
	opcuaMaxHeld = 16384
	// opcuaMaxMessage is the largest believable size field. Beyond it the
	// bytes are not OPC UA framing.
	opcuaMaxMessage = 1 << 24
)

// opcuaSessionState tracks one TCP flow's accumulated bytes and the
// strongest OPC UA classification reached.
type opcuaSessionState struct {
	sessionID  string
	serverIP   string
	serverPort int
	clientIP   string
	direction  string
	iface      string
	buffer     []byte
	skip       int // bytes of the current message still to pass over

	helSeen      bool
	ackSeen      bool
	emittedBasic bool // emitted the bare OPC UA finding (HEL/ACK level)
	channel      opcuaChannel
	settled      bool                     // the latest channel's mode was established
	recorded     bool                     // something was recorded for a policy on this connection
	serverCerts  []models.CertificateInfo // from the server's OPN, leaf first

	lastSeen time.Time
}

// OPCUAStreamFactory creates one OPCUAStream per TCP flow on port 4840.
type OPCUAStreamFactory struct {
	mu           sync.Mutex
	sessions     map[tlsFlowKey]*opcuaSessionState
	ifacePending sync.Map
	discoveries  chan<- *models.CryptoDiscovery
	sensorID     string
	cache        *cache.ConnectionCache
}

func NewOPCUAStreamFactory(discoveries chan<- *models.CryptoDiscovery, sensorID string, connCache *cache.ConnectionCache) *OPCUAStreamFactory {
	return &OPCUAStreamFactory{
		sessions:    make(map[tlsFlowKey]*opcuaSessionState),
		discoveries: discoveries,
		sensorID:    sensorID,
		cache:       connCache,
	}
}

func (f *OPCUAStreamFactory) RegisterIfaceForFlow(key tlsFlowKey, iface string) {
	if iface != "" {
		f.ifacePending.Store(key, iface)
	}
}

func (f *OPCUAStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	key := tlsFlowKey{net: netFlow, transport: transportFlow}
	dstPort := portFromEndpoint(transportFlow.Dst())
	srcPort := portFromEndpoint(transportFlow.Src())

	serverIP := netFlow.Dst().String()
	serverPort := dstPort
	clientIP := netFlow.Src().String()
	direction := otsecurity.DirectionUnknown
	if dstPort == 4840 && srcPort != 4840 {
		direction = otsecurity.DirectionClientToServer
	}
	if srcPort == 4840 && dstPort != 4840 {
		serverIP = netFlow.Src().String()
		serverPort = srcPort
		clientIP = netFlow.Dst().String()
		direction = otsecurity.DirectionServerToClient
	}

	iface := ""
	if v, ok := f.ifacePending.LoadAndDelete(key); ok {
		iface, _ = v.(string)
	}

	f.mu.Lock()
	state, exists := f.sessions[key]
	if !exists {
		state = &opcuaSessionState{
			sessionID:  uuid.New().String(),
			serverIP:   serverIP,
			serverPort: serverPort,
			clientIP:   clientIP,
			direction:  direction,
			iface:      iface,
			lastSeen:   time.Now(),
		}
		f.sessions[key] = state
	} else if iface != "" && state.iface == "" {
		state.iface = iface
	}
	f.mu.Unlock()

	return &OPCUAStream{factory: f, key: key, state: state}
}

func (f *OPCUAStreamFactory) FlushOldSessions(maxAge time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cutoff := time.Now().Add(-maxAge)
	for key, state := range f.sessions {
		if state.lastSeen.Before(cutoff) {
			delete(f.sessions, key)
		}
	}
}

// OPCUAStream consumes reassembled bytes for one TCP flow.
type OPCUAStream struct {
	factory *OPCUAStreamFactory
	key     tlsFlowKey
	state   *opcuaSessionState
}

func (s *OPCUAStream) Reassembled(reassembly []tcpassembly.Reassembly) {
	for _, r := range reassembly {
		if r.Skip != 0 {
			// Bytes are missing: what is held will not be completed.
			s.state.buffer, s.state.skip = nil, 0
			s.state.channel.lost()
		}
		s.state.lastSeen = time.Now()
		data := r.Bytes
		if n := min(s.state.skip, len(data)); n > 0 {
			s.state.skip -= n
			data = data[n:]
		}
		if len(data) > 0 {
			s.state.buffer = append(s.state.buffer, data...)
			s.processBuffer()
		}
	}
}

func (s *OPCUAStream) ReassemblyComplete() {
	s.recordUnsettled()
	s.factory.mu.Lock()
	delete(s.factory.sessions, s.key)
	s.factory.mu.Unlock()
}

// processBuffer walks the OPC UA Binary messages in the buffer. What it leaves
// there is the start of one message, no longer than opcuaMaxHeld.
func (s *OPCUAStream) processBuffer() {
	buf := s.state.buffer
	for len(buf) >= opcuaHeaderLen {
		// Validate: first 3 bytes must be a known message type prefix and
		// the 4th byte must be ASCII 'F'/'C'/'A'. If not, this isn't OPC
		// UA Binary — drop the buffer.
		typ := string(buf[0:3])
		flag := buf[3]
		size := int(binary.LittleEndian.Uint32(buf[4:8]))
		if (flag != 'F' && flag != 'C' && flag != 'A') || !isOPCUAType(typ) ||
			size < opcuaHeaderLen || size > opcuaMaxMessage {
			s.state.channel.lost()
			buf = nil
			break
		}
		need := size
		switch {
		case typ == "MSG" || typ == "CLO" || typ == "ERR":
			need = min(size, opcuaMessagePrefix)
		case size > opcuaMaxHeld:
			// Too long to hold. If it was an OPN, its channel is unknown.
			s.state.channel = opcuaChannel{}
			typ, need = "", opcuaHeaderLen
		}
		if len(buf) < need {
			break // wait for more bytes
		}
		s.handleMessage(typ, buf[:need], size)
		n := min(size, len(buf))
		s.state.skip = size - n
		buf = buf[n:]
	}
	// A copy, so that a short remainder does not keep a long run alive.
	s.state.buffer = append([]byte(nil), buf...)
}

func isOPCUAType(t string) bool {
	switch t {
	case "HEL", "ACK", "OPN", "MSG", "CLO", "ERR":
		return true
	}
	return false
}

// handleMessage dispatches one OPC UA Binary message of size bytes. HEL/ACK
// confirm the service is OPC UA; OPN carries the SecurityPolicyURI, and the MSGs
// after it settle the MessageSecurityMode. msg is the whole message, or for a
// MSG its first bytes.
func (s *OPCUAStream) handleMessage(typ string, msg []byte, size int) {
	if s.state.direction == otsecurity.DirectionServerToClient {
		if typ == "OPN" {
			s.handOverServerCertificate(msg)
		}
		return
	}
	switch typ {
	case "HEL":
		s.state.helSeen = true
	case "ACK":
		s.state.ackSeen = true
		// Once we've seen at least one of HEL/ACK, emit a basic OPC UA
		// finding. The SecurityPolicy URI from OPN will upgrade it.
		if !s.state.emittedBasic {
			s.emit("hello-ack", 0)
		}
	case "OPN":
		// OPN body layout (after the 8-byte header):
		//   ChannelID(4 LE) SecurityPolicyURI(string)
		//     SenderCert(byteString) ReceiverCertThumbprint(byteString) ...
		// String / ByteString encoding: 4-byte LE length (-1 = null),
		// then UTF-8 / DER bytes.
		uri, _ := opcuaParseOPNBody(msg)
		// A long-lived connection renews its channel with another OPN, about
		// hourly. Its mode is then established again, and reported again when
		// the dedup window has passed.
		s.state.channel.open(uri, msg)
		s.state.settled = false
		if uri == "" && !s.state.emittedBasic {
			s.emit("open-secure-channel", 0)
		}
	case "MSG":
		if s.state.settled || s.state.direction != otsecurity.DirectionClientToServer {
			return
		}
		if mode := s.state.channel.message(msg, size); mode != 0 {
			s.state.settled = true
			s.emit("session", mode)
		} else if s.state.channel.messages == opcuaUnsettledAfter {
			s.recordUnsettled()
		}
	}
}

// handOverServerCertificate gives the certificate in the server's OPN to the
// client's half of the connection, which writes the record. The server answers
// before the client sends its first request, so it is there in time. Nothing is
// recorded from a capture that holds the server's half alone.
func (s *OPCUAStream) handOverServerCertificate(msg []byte) {
	_, der := opcuaParseOPNBody(msg)
	if len(der) == 0 {
		return
	}
	// A sender may append its issuers to its own certificate.
	certs, err := x509.ParseCertificates(der)
	if err != nil || len(certs) == 0 {
		return
	}
	s.factory.mu.Lock()
	defer s.factory.mu.Unlock()
	if client := s.factory.sessions[s.key.reverse()]; client != nil {
		client.serverCerts = discovery.ExtractCertificatesFromX509(certs)
	}
}

// recordUnsettled records the channel's policy without a mode, unless this
// connection has already recorded one: a renewal whose mode has not been read
// yet says less than the record before it.
func (s *OPCUAStream) recordUnsettled() {
	if s.state.channel.policy != "" && !s.state.recorded {
		s.emit("open-secure-channel", 0)
	}
}

// opcuaParseSecurityPolicyURI extracts the SecurityPolicy URI from an OPN
// message. Returns "" when the body is too short or the string length
// indicates null.
func opcuaParseSecurityPolicyURI(msg []byte) string {
	uri, _ := opcuaParseOPNBody(msg)
	return uri
}

// opcuaParseOPNBody extracts the SecurityPolicy URI and the sender's DER
// certificate bytes from an OpenSecureChannel message. Returns ("", nil) on
// malformed or truncated input. The sender certificate is the ByteString
// immediately following the URI; -1 length means null (typical for #None
// policy sessions).
//
// OPN body layout (after the 8-byte header):
//
//	ChannelID(4 LE)
//	SecurityPolicyURI: 4-byte LE length, then UTF-8 bytes (-1 = null)
//	SenderCertificate: 4-byte LE length, then DER bytes (-1 = null)
//	ReceiverCertificateThumbprint: ByteString ...
func opcuaParseOPNBody(msg []byte) (string, []byte) {
	if len(msg) < opcuaHeaderLen+4+4 {
		return "", nil
	}
	uriLenRaw := int32(binary.LittleEndian.Uint32(msg[opcuaHeaderLen+4 : opcuaHeaderLen+8]))
	uriStart := opcuaHeaderLen + 8
	var uri string
	cursor := uriStart
	if uriLenRaw > 0 {
		uriLen := int(uriLenRaw)
		if uriStart+uriLen > len(msg) {
			return "", nil
		}
		uri = string(msg[uriStart : uriStart+uriLen])
		cursor = uriStart + uriLen
	}
	if cursor+4 > len(msg) {
		return uri, nil
	}
	certLenRaw := int32(binary.LittleEndian.Uint32(msg[cursor : cursor+4]))
	cursor += 4
	if certLenRaw <= 0 {
		return uri, nil
	}
	certLen := int(certLenRaw)
	if cursor+certLen > len(msg) {
		return uri, nil
	}
	cert := make([]byte, certLen)
	copy(cert, msg[cursor:cursor+certLen])
	return uri, cert
}

// emit constructs a CryptoDiscovery for the OPC UA session. `phase` says what
// was read: the bare HEL/ACK, the OpenSecureChannel's policy, or the session's
// messages, which is when `mode` is not 0.
func (s *OPCUAStream) emit(phase string, mode uint32) {
	policyURI := s.state.channel.policy
	s.state.emittedBasic = true
	version, dedupKey := "OPC UA Binary", "OPC_UA"
	if policyURI != "" {
		s.state.recorded = true
		version = opcuaVersion(policyURI, mode)
		dedupKey = opcuaDedupKey(version)
	}
	if !s.shouldReport(dedupKey, policyURI, mode) {
		return
	}

	metadata := map[string]interface{}{
		"session_id":     s.state.sessionID,
		"reassembled":    true,
		"opcua_phase":    phase,
		"opcua_hel_seen": s.state.helSeen,
		"opcua_ack_seen": s.state.ackSeen,
	}
	metadata[otsecurity.Key] = otsecurity.OPCUAMode(time.Now(), opcuaModeNames[mode], s.state.direction)
	if mode != 0 {
		metadata["opcua_security_mode"] = opcuaModeNames[mode]
	}
	if policyURI != "" {
		metadata["security_policy"] = policyURI
		metadata["security_policy_short"] = opcuaPolicyShortName(policyURI)
	}
	if s.state.iface != "" {
		metadata["interface"] = s.state.iface
	}
	if len(s.state.serverCerts) > 0 {
		certsSlice := make([]interface{}, len(s.state.serverCerts))
		for i, cert := range s.state.serverCerts {
			certsSlice[i] = map[string]interface{}{
				"serial_number":             cert.SerialNumber,
				"subject_dn":                cert.SubjectDN,
				"issuer_dn":                 cert.IssuerDN,
				"not_before":                cert.NotBefore.Format(time.RFC3339),
				"not_after":                 cert.NotAfter.Format(time.RFC3339),
				"key_algorithm":             cert.KeyAlgorithm,
				"signature_alg":             cert.SignatureAlg,
				"is_ca":                     cert.IsCA,
				"certificate_pem":           cert.CertificatePEM,
				"fingerprint_sha256":        cert.FingerprintSHA256,
				"fingerprint_sha1":          cert.FingerprintSHA1,
				"subject_alternative_names": cert.SubjectAlternativeNames,
				"key_usage":                 cert.KeyUsage,
				"extended_key_usage":        cert.ExtendedKeyUsage,
				"key_size":                  cert.KeySize,
				"chain_order":               cert.ChainOrder,
			}
		}
		metadata["certificates"] = certsSlice
	}

	discovery := &models.CryptoDiscovery{
		ID:              uuid.New().String(),
		SensorID:        s.factory.sensorID,
		Timestamp:       time.Now(),
		SourceIP:        s.state.clientIP,
		DestIP:          s.state.serverIP,
		Port:            s.state.serverPort,
		Protocol:        "OPC_UA",
		Version:         version,
		CipherSuite:     "",
		DiscoveryMethod: "passive",
		Confidence:      0.9,
		RawMetadata:     metadata,
		SessionID:       s.state.sessionID,
		CreatedAt:       time.Now(),
	}
	select {
	case s.factory.discoveries <- discovery:
	default:
		log.Printf("Warning: OPC UA discovery channel full, dropping session %s", s.state.sessionID)
	}
}

// shouldReport is the per-endpoint dedup: once per TTL for each policy and
// mode. A record without a mode does not follow one that established a mode of
// the same policy, and does not keep that one from being reported.
func (s *OPCUAStream) shouldReport(key, policyURI string, mode uint32) bool {
	c, ip, port := s.factory.cache, s.state.serverIP, s.state.serverPort
	if c == nil || ip == "" {
		return true
	}
	if policyURI != "" && mode == 0 {
		for m := range opcuaModeNames {
			if c.RecentlyReported(ip, port, opcuaDedupKey(opcuaVersion(policyURI, m))) {
				return false
			}
		}
		key += "-undecoded" // the policy None is named the same with and without its mode
	}
	report, _ := c.ShouldReport(ip, port, key)
	if policyURI != "" && len(s.state.serverCerts) > 0 {
		// A certificate not reported yet is news whatever else is known: the
		// server's half of an earlier connection may not have been captured,
		// or the server has a new certificate.
		report, _ = c.ShouldReport(ip, port, key+"-"+s.state.serverCerts[0].FingerprintSHA256)
	}
	return report
}

func opcuaDedupKey(version string) string { return "OPC_UA-OPN-" + version }

// opcuaPolicyShortName returns the trailing identifier of an OPC UA
// SecurityPolicy URI (e.g. "Basic256Sha256" from
// "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"). Returns
// the input unchanged when there's no '#' fragment.
func opcuaPolicyShortName(uri string) string {
	for i := len(uri) - 1; i >= 0; i-- {
		if uri[i] == '#' {
			return uri[i+1:]
		}
	}
	return uri
}

// Compile-time interface checks
var _ tcpassembly.Stream = (*OPCUAStream)(nil)
var _ tcpassembly.StreamFactory = (*OPCUAStreamFactory)(nil)
