// Package otsecurity defines the bounded, factual OT observation object that
// is carried in CryptoDiscovery.RawMetadata. It contains parser evidence only;
// policy evaluation remains a Platform concern.
package otsecurity

import (
	"strings"
	"time"
)

const (
	Key    = "ot_security"
	Schema = "vista.ot-security-observation/v1"
)

const (
	DirectionUnknown        = "unknown"
	DirectionClientToServer = "client_to_server"
	DirectionServerToClient = "server_to_client"
)

// New returns the normalized object for a complete parser observation. The
// caller supplies only values established by that parser; omitted values are
// represented as unknown so consumers do not confuse absence with success.
func New(observedAt time.Time) map[string]interface{} {
	return NewWithDirection(observedAt, DirectionUnknown)
}

// NewWithDirection returns the normalized object with packet-flow provenance.
// Callers must pass unknown when the parser cannot establish the direction;
// this field is provenance, not a role guess derived from a protocol name.
func NewWithDirection(observedAt time.Time, direction string) map[string]interface{} {
	if direction == "" {
		direction = DirectionUnknown
	}
	return map[string]interface{}{
		"schema":                          Schema,
		"ot_confidentiality_state":        "unknown",
		"ot_confidentiality_capability":   "unknown",
		"ot_message_authentication_state": "unknown",
		"parser_status":                   "complete",
		"direction":                       direction,
		"observed_at":                     observedAt.UTC().Format(time.RFC3339Nano),
	}
}

// DNP3 returns evidence for one decoded DNP3 frame. A complete frame without
// Secure Authentication is clear-frame evidence, but the absence of an SA
// object in one frame cannot establish session-wide authentication absence.
func DNP3(observedAt time.Time, plaintext, secureAuthentication bool) map[string]interface{} {
	return DNP3WithDirection(observedAt, plaintext, secureAuthentication, DirectionUnknown)
}

// DNP3WithDirection returns evidence for one decoded DNP3 frame and preserves
// the packet direction supplied by the capture assembler.
func DNP3WithDirection(observedAt time.Time, plaintext, secureAuthentication bool, direction string) map[string]interface{} {
	observation := NewWithDirection(observedAt, direction)
	observation["observation_scope"] = "frame"
	if plaintext {
		observation["ot_confidentiality_state"] = "clear"
		observation["ot_confidentiality_evidence"] = "clear_frame"
	}
	if secureAuthentication {
		observation["ot_message_authentication_state"] = "present"
		observation["ot_message_authentication_evidence"] = "dnp3_sa"
	}
	return observation
}

// FrameWithDirection returns evidence for one message of a control protocol
// that has no encryption of its own (Modbus, S7Comm, MMS, EtherNet/IP,
// HART-IP, BACnet/IP). decodedClear is true only when the parser decoded the
// application protocol's own message in the clear. Recognising a port, a
// transport header or a protocol byte is not that, and leaves the state
// unknown. Message authentication stays unknown either way: one message
// without an authenticator says nothing about the session.
func FrameWithDirection(observedAt time.Time, decodedClear bool, direction string) map[string]interface{} {
	observation := NewWithDirection(observedAt, direction)
	observation["observation_scope"] = "frame"
	if decodedClear {
		observation["ot_confidentiality_state"] = "clear"
		observation["ot_confidentiality_evidence"] = "clear_frame"
	}
	return observation
}

// The OPC UA MessageSecurityModes a parser can establish (OPC 10000-4 §7.20).
const (
	OPCUAModeNone           = "None"
	OPCUAModeSign           = "Sign"
	OPCUAModeSignAndEncrypt = "SignAndEncrypt"
)

// OPCUA returns evidence for an OPC UA observation without a mode. A
// SecurityPolicy URI is intentionally not used to infer MessageSecurityMode:
// one policy is used in more than one mode.
func OPCUA(observedAt time.Time) map[string]interface{} {
	return OPCUAWithDirection(observedAt, DirectionUnknown)
}

// OPCUAWithDirection returns an OPC UA observation without a mode, with packet
// provenance. Both states stay unknown.
func OPCUAWithDirection(observedAt time.Time, direction string) map[string]interface{} {
	return OPCUAMode(observedAt, "", direction)
}

// OPCUAMode returns evidence for the MessageSecurityMode a session was seen to
// use. The caller passes a mode only when the session's own messages
// established it; any other value leaves both states unknown. Sign
// authenticates messages without hiding them, so it is clear and authenticated.
func OPCUAMode(observedAt time.Time, mode, direction string) map[string]interface{} {
	observation := NewWithDirection(observedAt, direction)
	observation["observation_scope"] = "message_security_mode"
	set := func(confidentiality, evidence, authentication, authenticationEvidence string) {
		observation["ot_confidentiality_state"] = confidentiality
		observation["ot_confidentiality_evidence"] = evidence
		observation["ot_message_authentication_state"] = authentication
		observation["ot_message_authentication_evidence"] = authenticationEvidence
	}
	switch mode {
	case OPCUAModeNone:
		set("clear", "protocol_mode", "absent", "opcua_none")
	case OPCUAModeSign:
		set("clear", "protocol_mode", "present", "opcua_sign")
	case OPCUAModeSignAndEncrypt:
		set("protected", "protocol_mode", "present", "opcua_sign")
	}
	return observation
}

// TLS returns selected-suite capability evidence. A ServerHello alone does
// not prove protected application traffic, so the confidentiality state stays
// unknown. Unknown or absent suite names remain unknown. NULL suites are a
// known no-encryption capability, while every other known suite is non-NULL.
func TLS(observedAt time.Time, cipherSuite string) map[string]interface{} {
	return TLSWithDirection(observedAt, cipherSuite, DirectionUnknown)
}

// TLSWithDirection returns selected-suite capability evidence with packet
// provenance for the ServerHello that established the selected suite.
func TLSWithDirection(observedAt time.Time, cipherSuite, direction string) map[string]interface{} {
	observation := NewWithDirection(observedAt, direction)
	observation["observation_scope"] = "selected_suite_capability"
	observation["ot_confidentiality_evidence"] = "protected_capability"
	normalizedCipher := strings.ToLower(strings.TrimSpace(cipherSuite))
	switch {
	case normalizedCipher == "" || strings.HasPrefix(normalizedCipher, "unknown-") || strings.HasPrefix(normalizedCipher, "0x"):
		observation["ot_confidentiality_capability"] = "unknown"
	case strings.Contains(cipherSuite, "_NULL_") || strings.HasPrefix(cipherSuite, "TLS_NULL_"):
		observation["ot_confidentiality_capability"] = "none"
	default:
		observation["ot_confidentiality_capability"] = "non_null"
	}
	return observation
}
