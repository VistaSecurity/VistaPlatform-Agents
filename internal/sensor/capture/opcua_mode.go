package capture

import (
	"encoding/binary"
	"strings"

	"github.com/vistasecurity/vistaplatform-agents/shared/otsecurity"
)

// The MessageSecurityMode of an OPC UA channel, read from the client's half of
// the conversation.
//
// The SecurityPolicy URI does not say it: the same policy is used to sign
// messages and to sign and encrypt them. Two things together do.
//
// The OpenSecureChannel request. It is sent in the clear only when the mode is
// None (OPC 10000-6 §6.7.4: "not signed or encrypted if the SecurityMode is
// None", and "signed and encrypted if the SecurityMode is not None (even if
// the SecurityMode is Sign)"). Its SecurityMode field can then be read, and
// when it cannot be, None is excluded.
//
// The messages that follow. Under None and Sign their bodies are readable;
// under SignAndEncrypt everything after the 16 header bytes, the sequence
// header included, is ciphertext.
//
// A mode is stated only for a channel that is being used. A client may open a
// None channel to ask a server for its endpoints, then connect again securely,
// and a server that refuses None sessions still answers that. So None and Sign
// need a request that a client sends only inside an activated session, and
// SignAndEncrypt needs as many messages as setting one up takes.
type opcuaChannel struct {
	policy     string // SecurityPolicy URI of the latest OpenSecureChannel
	openMode   uint32 // SecurityMode read from it, 0 when not read
	openOpaque bool   // its body was ciphertext

	lastSeq    uint32
	haveSeq    bool
	ciphertext int // messages in a row that can only be ciphertext
	messages   int
}

// MessageSecurityMode values, OPC 10000-4 §7.20.
const (
	opcuaModeNone           uint32 = 1
	opcuaModeSign           uint32 = 2
	opcuaModeSignAndEncrypt uint32 = 3
)

var opcuaModeNames = map[uint32]string{
	opcuaModeNone:           otsecurity.OPCUAModeNone,
	opcuaModeSign:           otsecurity.OPCUAModeSign,
	opcuaModeSignAndEncrypt: otsecurity.OPCUAModeSignAndEncrypt,
}

const (
	// opcuaMessagePrefix is as much of a MSG as is read: message header (8),
	// channel and token IDs (8), sequence header (8), and the NodeId naming the
	// request, 7 bytes at most.
	opcuaMessagePrefix = 31
	// opcuaCiphertextRun is how many unreadable messages in a row prove
	// SignAndEncrypt: CreateSession, ActivateSession and one request.
	opcuaCiphertextRun = 3
	// opcuaUnsettledAfter is how many messages may pass before the channel is
	// recorded without a mode.
	opcuaUnsettledAfter = 16

	opcuaOpenSecureChannelRequest = 446
)

// opcuaRSAPolicies are the policies whose OpenSecureChannel is encrypted with
// RSA and whose messages are encrypted in 16-byte AES-CBC blocks, which is what
// the ciphertext checks rely on. The elliptic-curve policies are not among
// them, and neither Sign nor SignAndEncrypt is claimed for one.
var opcuaRSAPolicies = map[string]bool{
	"http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15":         true,
	"http://opcfoundation.org/UA/SecurityPolicy#Basic256":              true,
	"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256":        true,
	"http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep": true,
	"http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss":  true,
}

// opcuaSessionRequests are the binary encoding IDs (the OPC Foundation's
// NodeIds.csv) of the requests a client sends only inside an activated session.
// The discovery requests, and the ones that open and close a channel or a
// session, are deliberately absent.
var opcuaSessionRequests = map[uint32]bool{
	488: true, 494: true, 500: true, 506: true, // Add/Delete Nodes and References
	527: true, 533: true, 554: true, // Browse, BrowseNext, TranslateBrowsePaths
	560: true, 566: true, // RegisterNodes, UnregisterNodes
	615: true, 621: true, // QueryFirst, QueryNext
	631: true, 664: true, 673: true, 700: true, // Read, HistoryRead, Write, HistoryUpdate
	712: true,                                             // Call
	751: true, 763: true, 769: true, 775: true, 781: true, // MonitoredItems
	787: true, 793: true, 799: true, // Create/Modify Subscription, SetPublishingMode
	826: true, 832: true, 841: true, 847: true, // Publish, Republish, Transfer/Delete Subscriptions
}

// open starts the reading of a channel from its OpenSecureChannel request.
func (c *opcuaChannel) open(policy string, msg []byte) {
	*c = opcuaChannel{policy: policy}
	c.openMode, c.openOpaque = opcuaOpenRequestMode(msg)
}

// lost forgets what depended on having every message: some were not captured.
func (c *opcuaChannel) lost() {
	c.haveSeq = false
	c.ciphertext = 0
}

// message reads the start of one MSG, whose whole length is size, and returns
// the mode when it is now established, 0 otherwise.
func (c *opcuaChannel) message(prefix []byte, size int) uint32 {
	if c.policy == "" || len(prefix) < opcuaMessagePrefix {
		return 0
	}
	c.messages++
	seq := binary.LittleEndian.Uint32(prefix[16:20])
	follows := c.haveSeq && seq == c.lastSeq+1
	first := !c.haveSeq
	c.lastSeq, c.haveSeq = seq, true

	id, _, named := opcuaNumericID(prefix[24:])
	if named && opcuaSessionRequests[id] {
		switch {
		case c.openMode == opcuaModeNone:
			return opcuaModeNone
		case c.openOpaque && opcuaRSAPolicies[c.policy]:
			return opcuaModeSign
		}
		return 0
	}

	// Readable sequence numbers count up by one, so a message that follows the
	// last one is not ciphertext even when its body is not recognised (the rest
	// of a request sent in several chunks, or a service not listed here).
	switch {
	case named || follows || (size-16)%16 != 0:
		c.ciphertext = 0
	case first || c.ciphertext > 0:
		c.ciphertext++
	default:
		c.ciphertext = 1
	}
	if c.ciphertext >= opcuaCiphertextRun && c.openOpaque && opcuaRSAPolicies[c.policy] {
		return opcuaModeSignAndEncrypt
	}
	return 0
}

// opcuaOpenRequestMode reads SecurityMode from an OpenSecureChannel request
// that was sent in the clear. opaque is true when the body is ciphertext: it
// does not begin with the request's type, and its length is one RSA produces.
// Neither is set for a body that is cut short or does not parse.
func opcuaOpenRequestMode(msg []byte) (mode uint32, opaque bool) {
	r := opcuaReader{b: msg}
	r.skip(opcuaHeaderLen + 4) // message header, SecureChannelId
	r.bytes()                  // SecurityPolicyUri
	r.bytes()                  // SenderCertificate
	r.bytes()                  // ReceiverCertificateThumbprint
	if r.bad {
		return 0, false
	}
	rest := len(r.b)
	r.skip(8) // sequence header
	if r.bad {
		return 0, false
	}
	id, _, named := opcuaNumericID(r.b)
	if !named {
		// RSA keys are 1024 bits and up, in steps no smaller than 1024.
		return 0, rest >= 128 && rest%128 == 0
	}
	if id != opcuaOpenSecureChannelRequest {
		return 0, false
	}
	r.nodeID()
	// RequestHeader
	r.nodeID()        // AuthenticationToken
	r.skip(8 + 4 + 4) // Timestamp, RequestHandle, ReturnDiagnostics
	r.bytes()         // AuditEntryId
	r.skip(4)         // TimeoutHint
	r.nodeID()        // AdditionalHeader: type, then encoding
	if enc := r.skip(1); len(enc) == 1 && enc[0] != 0 {
		r.bytes()
	}
	// OpenSecureChannelRequest
	r.skip(4 + 4) // ClientProtocolVersion, RequestType
	v := r.skip(4)
	if r.bad {
		return 0, false
	}
	return binary.LittleEndian.Uint32(v), false
}

// opcuaNumericID reads a NodeId of the OPC UA namespace in the two encodings a
// request's type is written in (OPC 10000-6 §5.2.2.9).
func opcuaNumericID(b []byte) (id uint32, length int, ok bool) {
	switch {
	case len(b) >= 4 && b[0] == 0x01 && b[1] == 0:
		return uint32(binary.LittleEndian.Uint16(b[2:4])), 4, true
	case len(b) >= 7 && b[0] == 0x02 && b[1] == 0 && b[2] == 0:
		return binary.LittleEndian.Uint32(b[3:7]), 7, true
	}
	return 0, 0, false
}

// opcuaReader walks OPC UA Binary fields. bad is set, and stays set, once a
// field does not fit.
type opcuaReader struct {
	b   []byte
	bad bool
}

func (r *opcuaReader) skip(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// bytes steps over a String or ByteString: a 4-byte length, -1 for null.
func (r *opcuaReader) bytes() {
	if l := r.skip(4); l != nil {
		if n := int32(binary.LittleEndian.Uint32(l)); n > 0 { //nolint:gosec // -1 is null
			r.skip(int(n))
		} else if n < -1 {
			r.bad = true
		}
	}
}

// nodeID steps over a NodeId.
func (r *opcuaReader) nodeID() {
	enc := r.skip(1)
	if enc == nil {
		return
	}
	switch enc[0] {
	case 0x00:
		r.skip(1)
	case 0x01:
		r.skip(3)
	case 0x02:
		r.skip(6)
	case 0x03, 0x05: // string, opaque
		r.skip(2)
		r.bytes()
	case 0x04: // GUID
		r.skip(18)
	default:
		r.bad = true
	}
}

// opcuaVersion names a channel's configuration. A server offers a policy in
// Sign and in SignAndEncrypt as two endpoints, so the mode is part of the name:
// otherwise a signed session and an encrypted one would be one configuration
// whose protection depended on which was seen last. The policy None has one
// mode, and keeps its name.
func opcuaVersion(policyURI string, mode uint32) string {
	short := opcuaPolicyShortName(policyURI)
	if mode == 0 || (mode == opcuaModeNone && strings.EqualFold(short, "None")) {
		return short
	}
	return short + " (" + opcuaModeNames[mode] + ")"
}
