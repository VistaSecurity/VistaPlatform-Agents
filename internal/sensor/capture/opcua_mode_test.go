package capture

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// These tests replay recorded sessions of a real client and server
// (testdata/opcua/README.md) through the capture path.

func opcuaRecording(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "opcua", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	return fromHex(t, strings.Join(strings.Fields(string(b)), ""))
}

// opcuaMessages splits a recording into its messages.
func opcuaMessages(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= opcuaHeaderLen {
		n := int(binary.LittleEndian.Uint32(b[4:8]))
		out = append(out, bytes.Clone(b[:n]))
		b = b[n:]
	}
	return out
}

// opcuaSession sends a client's payloads and ends the connection.
func opcuaSession(t *testing.T, pc *PacketCapture, clientPort int, payloads ...[]byte) []*models.CryptoDiscovery {
	t.Helper()
	got := otFlow(t, pc, clientPort, 4840, payloads...)
	pc.opcuaAssembler.FlushAll()
	return append(got, drainDiscoveries(pc)...)
}

type opcuaWant struct{ version, mode, confidentiality, authentication, evidence string }

var (
	wantNone    = opcuaWant{"None", "None", "clear", "absent", "opcua_none"}
	wantSign    = opcuaWant{"Basic256Sha256 (Sign)", "Sign", "clear", "present", "opcua_sign"}
	wantEncrypt = opcuaWant{"Basic256Sha256 (SignAndEncrypt)", "SignAndEncrypt", "protected", "present", "opcua_sign"}
	noModeNone  = opcuaWant{"None", "", "unknown", "unknown", ""}
	noModeRSA   = opcuaWant{"Basic256Sha256", "", "unknown", "unknown", ""}
)

func checkOPCUA(t *testing.T, d *models.CryptoDiscovery, want opcuaWant) {
	t.Helper()
	ot := d.RawMetadata["ot_security"].(map[string]interface{})
	text := func(v interface{}) string { s, _ := v.(string); return s }
	got := opcuaWant{d.Version, text(d.RawMetadata["opcua_security_mode"]), text(ot["ot_confidentiality_state"]),
		text(ot["ot_message_authentication_state"]), text(ot["ot_message_authentication_evidence"])}
	if got != want {
		t.Errorf("record = %+v, want %+v", got, want)
	}
	if ot["observation_scope"] != "message_security_mode" || ot["direction"] != c2s || ot["parser_status"] != "complete" {
		t.Errorf("ot_security = %v", ot)
	}
}

func edit(msgs [][]byte, i int, f func([]byte) []byte) [][]byte {
	out := make([][]byte, len(msgs))
	for j := range msgs {
		out[j] = bytes.Clone(msgs[j])
	}
	out[i] = f(out[i])
	return out
}

func TestOPCUAMode_RecordedSessions(t *testing.T) {
	none, sign, encrypt := opcuaMessages(opcuaRecording(t, "none")), opcuaMessages(opcuaRecording(t, "sign")), opcuaMessages(opcuaRecording(t, "sign-and-encrypt"))
	endpoints := opcuaMessages(opcuaRecording(t, "none-endpoints-only"))
	const opn, firstMSG = 1, 2
	policy := func(from, to string) func([]byte) []byte { // same length, so nothing else moves
		return func(m []byte) []byte {
			if len(from) != len(to) || !bytes.Contains(m, []byte(from)) {
				t.Fatalf("bad edit %q -> %q", from, to)
			}
			return bytes.Replace(m, []byte(from), []byte(to), 1)
		}
	}
	for name, tc := range map[string]struct {
		in   [][]byte
		want opcuaWant
	}{
		"None":           {none, wantNone},
		"Sign":           {sign, wantSign},
		"SignAndEncrypt": {encrypt, wantEncrypt},

		// Not evidence of use.
		"None, asking for endpoints only":                    {endpoints, noModeNone},
		"None, session opened and nothing asked":             {none[:firstMSG+2], noModeNone},
		"Sign, session opened and nothing asked":             {sign[:firstMSG+2], noModeRSA},
		"SignAndEncrypt, too few messages":                   {encrypt[:firstMSG+2], noModeRSA},
		"SignAndEncrypt, just enough":                        {encrypt[:firstMSG+3], wantEncrypt},
		"channel opened and nothing sent":                    {sign[:opn+1], noModeRSA},
		"None, the request's SecurityMode is not None":       {edit(none, opn, func(m []byte) []byte { m[opcuaModeOffset(t, m)] = 2; return m }), noModeNone},
		"None, the request is cut before its mode":           {edit(none, opn, func(m []byte) []byte { return resize(m[:100]) }), noModeNone},
		"unreadable open, not a length RSA produces":         {edit(encrypt, opn, func(m []byte) []byte { return resize(m[:len(m)-1]) }), noModeRSA},
		"encrypted under a policy whose layout is not known": {edit(encrypt, opn, policy("#Basic256Sha256", "#Ecc_nistP256xx")), opcuaWant{"Ecc_nistP256xx", "", "unknown", "unknown", ""}},
		"readable under a policy whose layout is not known":  {edit(sign, opn, policy("#Basic256Sha256", "#Ecc_nistP256xx")), opcuaWant{"Ecc_nistP256xx", "", "unknown", "unknown", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			checkOPCUA(t, one(t, opcuaSession(t, newOTCapture(t), otClientPort, tc.in...), "OPC_UA"), tc.want)
		})
	}

	// None is a property of the open request, not of the policy's name.
	t.Run("a secure policy opened with mode None", func(t *testing.T) {
		in := edit(none, opn, policy("http://opcfoundation.org/UA/SecurityPolicy#None", "http://opcfoundation.org/UA/SecurityPolicy#Bas0"))
		checkOPCUA(t, one(t, opcuaSession(t, newOTCapture(t), otClientPort, in...), "OPC_UA"),
			opcuaWant{"Bas0 (None)", "None", "clear", "absent", "opcua_none"})
	})
}

// opcuaModeOffset finds SecurityMode in the recorded None request: the byte
// whose change the decoder reads back.
func opcuaModeOffset(t *testing.T, m []byte) int {
	t.Helper()
	for i := len(m) - 4; i > 100; i-- {
		if m[i] != 1 {
			continue
		}
		c := bytes.Clone(m)
		c[i] = 77
		if mode, _ := opcuaOpenRequestMode(c); mode == 77 {
			return i
		}
	}
	t.Fatal("SecurityMode not found")
	return 0
}

// resize rewrites a message's size field to its length.
func resize(m []byte) []byte {
	m = bytes.Clone(m)
	binary.LittleEndian.PutUint32(m[4:8], uint32(len(m))) //nolint:gosec // a test message
	return m
}

// A signed request whose service is not in the list is unreadable to the
// decoder, but its sequence number still counts up.
func TestOPCUAMode_SignedMessagesNotRecognisedAreNotCiphertext(t *testing.T) {
	sign := opcuaMessages(opcuaRecording(t, "sign"))
	in := sign[:2:2]
	for i := uint32(0); i < 30; i++ {
		m := make([]byte, 160) // a whole number of blocks after the header
		copy(m, sign[2][:24])
		binary.LittleEndian.PutUint32(m[16:20], 100+i)
		copy(m[24:], bytes.Repeat([]byte{0xa5}, 136))
		in = append(in, resize(m))
	}
	checkOPCUA(t, one(t, opcuaSession(t, newOTCapture(t), otClientPort, in...), "OPC_UA"), noModeRSA)
}

func TestOPCUAMode_HoweverTheBytesArrive(t *testing.T) {
	big := make([]byte, 60000) // a long Write, bigger than anything held
	for name, want := range map[string]opcuaWant{"none": wantNone, "sign": wantSign, "sign-and-encrypt": wantEncrypt} {
		stream := opcuaRecording(t, name)
		for _, size := range []int{1, 7, 1400, len(stream)} {
			var in [][]byte
			for b := stream; len(b) > 0; b = b[min(size, len(b)):] {
				in = append(in, b[:min(size, len(b))])
			}
			checkOPCUA(t, one(t, opcuaSession(t, newOTCapture(t), otClientPort, in...), "OPC_UA"), want)
		}
	}
	t.Run("a message longer than the buffer is passed over", func(t *testing.T) {
		none := opcuaMessages(opcuaRecording(t, "none"))
		copy(big, none[2][:24]) // CreateSession's headers, unrecognised body
		long := resize(big)
		stream := bytes.Join(append([][]byte{none[0], none[1], long}, none[4:]...), nil)
		var in [][]byte
		for b := stream; len(b) > 0; b = b[min(1400, len(b)):] {
			in = append(in, b[:min(1400, len(b))])
		}
		checkOPCUA(t, one(t, opcuaSession(t, newOTCapture(t), otClientPort, in...), "OPC_UA"), wantNone)
	})
	t.Run("joined part way through, read at the next renewal", func(t *testing.T) {
		pc := newOTCapture(t)
		sign := opcuaMessages(opcuaRecording(t, "sign"))
		seq := uint32(5000)
		for _, m := range append(append([][]byte{}, sign[4:8]...), append([][]byte{sign[1]}, sign[4:8]...)...) {
			pc.analyzePacket(tcpSegment(t, otClientIP, otServerIP, otClientPort, 4840, seq, 1, false, m), "eth0")
			seq += uint32(len(m)) //nolint:gosec // a test message
		}
		pc.opcuaAssembler.FlushAll()
		checkOPCUA(t, one(t, drainDiscoveries(pc), "OPC_UA"), wantSign)
	})
}

func TestOPCUAMode_Dedup(t *testing.T) {
	pc := newOTCapture(t)
	none, sign, encrypt := opcuaMessages(opcuaRecording(t, "none")), opcuaMessages(opcuaRecording(t, "sign")), opcuaMessages(opcuaRecording(t, "sign-and-encrypt"))
	endpoints := opcuaMessages(opcuaRecording(t, "none-endpoints-only"))
	port := otClientPort
	next := func(in [][]byte) []*models.CryptoDiscovery {
		port++
		return opcuaSession(t, pc, port, in...)
	}
	// Discovery first does not hide the session, and nothing weaker follows it.
	checkOPCUA(t, one(t, next(endpoints), "OPC_UA"), noModeNone)
	checkOPCUA(t, one(t, next(none), "OPC_UA"), wantNone)
	// Every mode in use at one server is reported, each once.
	checkOPCUA(t, one(t, next(encrypt), "OPC_UA"), wantEncrypt)
	checkOPCUA(t, one(t, next(sign), "OPC_UA"), wantSign)
	for name, in := range map[string][][]byte{"endpoints": endpoints, "none": none, "sign": sign, "encrypt": encrypt, "sign, open only": sign[:2]} {
		if got := next(in); len(got) != 0 {
			t.Errorf("%s: reported again inside the window: %v", name, got[0].Version)
		}
	}
}

// A long connection renews its channel after the dedup window has passed. A
// renewal not followed by enough to read a mode adds no weaker record; one that
// is reports the mode again.
func TestOPCUAMode_Renewal(t *testing.T) {
	encrypt := opcuaMessages(opcuaRecording(t, "sign-and-encrypt"))
	for name, tc := range map[string]struct {
		after [][]byte
		want  int
	}{
		"nothing after it": {encrypt[1:2], 1},
		"traffic after it": {encrypt[1:6], 2},
	} {
		factory, ch := newTestOPCUAFactory(t)
		factory.cache = nil // as if every window had passed
		stream, _ := preOPCUAStream(factory)
		feedOPCUA(stream, bytes.Join(append(append([][]byte{}, encrypt...), tc.after...), nil))
		stream.ReassemblyComplete()
		if len(ch) != tc.want {
			t.Fatalf("%s: %d records, want %d", name, len(ch), tc.want)
		}
		for range tc.want {
			checkOPCUA(t, <-ch, wantEncrypt)
		}
	}
}

// A lost segment must not let bytes from either side of it be read as one run.
func TestOPCUAMode_LostMessagesBreakTheRun(t *testing.T) {
	encrypt := opcuaMessages(opcuaRecording(t, "sign-and-encrypt"))
	var c opcuaChannel
	c.open("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256", encrypt[1])
	for i, m := range encrypt[2:6] {
		if i%2 == 0 {
			c.lost()
		}
		if mode := c.message(m[:opcuaMessagePrefix], len(m)); mode != 0 {
			t.Fatalf("message %d established mode %d across a loss", i, mode)
		}
	}
}

func FuzzOPCUAMessages(f *testing.F) {
	f.Add([]byte("OPNF\x10\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff"))
	f.Add([]byte("MSGF\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		factory, _ := newTestOPCUAFactory(t)
		stream, state := preOPCUAStream(factory)
		feedOPCUA(stream, b)
		feedOPCUA(stream, b)
		if len(state.buffer) > opcuaMaxHeld {
			t.Fatalf("holds %d bytes", len(state.buffer))
		}
		opcuaOpenRequestMode(b)
	})
}
