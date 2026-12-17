package capture

import "encoding/binary"

// A ClientHello does not always arrive whole. Where the capture admits only
// the packet that begins a handshake (a port no table lists, or
// capture.handshakePacketsOnly), a hello larger than one TCP segment loses its
// tail, and a hello with a post-quantum key share is larger than one segment.
// The record layer then waits for bytes that never come, and the connection
// used to be reported with nothing of the client's: no server name, no offer.
//
// What did arrive is still good evidence, because a ClientHello is laid out
// front to back: the cipher suites, then the extensions one after another.
// partialClientHello holds the fields that were COMPLETE in the bytes seen.
// Nothing is inferred from a field that was cut: a cipher list missing its end
// is not reported as the offer, and no JA3 or JA4 fingerprint is computed,
// since both are hashes over the whole message.
type partialClientHello struct {
	sni              string
	alpnProtocols    []string
	supportedCiphers []string
	maxVersion       string
}

// minClientHelloPrefix is the handshake header, the legacy version and the
// random: less than this is not enough to call the bytes a ClientHello.
const minClientHelloPrefix = 4 + 2 + 32

// readPartialClientHello reads the complete fields of a ClientHello from hs,
// the handshake-layer bytes seen so far (handshake header first). It returns
// nil when hs is not the start of a ClientHello.
func readPartialClientHello(hs []byte) *partialClientHello {
	if len(hs) < minClientHelloPrefix || hs[0] != 0x01 {
		return nil
	}
	if hs[4] != 0x03 { // legacy_version is 3.x in every TLS version
		return nil
	}
	p := &partialClientHello{}
	msg := hs[4:]
	offset := 34 // version + random
	if offset >= len(msg) {
		return p
	}
	offset += 1 + int(msg[offset]) // session id
	if offset+2 > len(msg) {
		return p
	}
	csLen := int(binary.BigEndian.Uint16(msg[offset : offset+2]))
	offset += 2
	if csLen%2 != 0 || offset+csLen > len(msg) {
		return p // the list was cut: what is here is not the offer
	}
	for i := offset; i+1 < offset+csLen; i += 2 {
		if name := tlsCipherName(binary.BigEndian.Uint16(msg[i : i+2])); name != "" {
			p.supportedCiphers = append(p.supportedCiphers, name)
		}
	}
	offset += csLen
	if offset >= len(msg) {
		return p
	}
	offset += 1 + int(msg[offset]) // compression methods
	if offset+2 > len(msg) {
		return p
	}
	extEnd := offset + 2 + int(binary.BigEndian.Uint16(msg[offset:offset+2]))
	offset += 2
	// Extension by extension, stopping at the first one that was cut.
	for offset+4 <= len(msg) && offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(msg[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(msg[offset+2 : offset+4]))
		offset += 4
		if offset+extLen > len(msg) || offset+extLen > extEnd {
			break
		}
		body := msg[offset : offset+extLen]
		switch extType {
		case 0x0000:
			if name := parseServerNameExtensionBody(body); name != "" {
				p.sni = name
			}
		case 0x0010:
			if protos := parseALPNExtensionBody(body); len(protos) > 0 {
				p.alpnProtocols = protos
			}
		case 0x002b:
			if v := parseSupportedVersionsExtensionBody(body); v != "" {
				p.maxVersion = v
			}
		}
		offset += extLen
	}
	return p
}

// notePartialClientHello looks at what this direction is still holding and,
// when that is the start of a ClientHello whose end has not arrived, keeps the
// fields it can read. A hello that later arrives whole replaces it.
func (s *TLSStream) notePartialClientHello() {
	if s.fromServer || s.done || s.state.handshakeTypes[0x01] {
		return
	}
	hs := s.hsBuf
	if len(s.buffer) >= 5 && s.buffer[0] == 0x16 && isTLSRecordHeader(s.buffer) {
		// An incomplete handshake record: its bytes so far continue hsBuf.
		hs = append(append([]byte(nil), hs...), s.buffer[5:]...)
	}
	if p := readPartialClientHello(hs); p != nil {
		s.state.partialHello = p
	}
}

// settlePartialClientHello makes a cut-short ClientHello the session's
// ClientHello when no whole one was read, and says so. It is called wherever
// the session is about to be judged complete or written.
func (state *tlsSessionState) settlePartialClientHello() {
	p := state.partialHello
	if p == nil || state.handshakeTypes[0x01] {
		return
	}
	state.partialHello = nil
	state.handshakeTypes[0x01] = true
	state.clientHelloTruncated = true
	if state.sniServerName == "" {
		state.sniServerName = p.sni
	}
	if len(state.alpnProtocols) == 0 {
		state.alpnProtocols = p.alpnProtocols
	}
	if len(state.supportedCiphers) == 0 {
		state.supportedCiphers = p.supportedCiphers
	}
	if state.clientMaxOfferedVersion == "" {
		state.clientMaxOfferedVersion = p.maxVersion
	}
}
