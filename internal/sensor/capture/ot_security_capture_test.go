package capture

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/tcpassembly"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// These tests drive packets through the real capture dispatch (analyzePacket)
// and read the ot_security object off the records that come out. What is held
// is the evidence rule: `clear` only for a message whose application protocol
// was decoded in the clear, `unknown` for everything the parser merely
// recognised.

const (
	otClientIP   = "192.0.2.10"
	otServerIP   = "192.0.2.20"
	otClientPort = 49152
)

func otConfig() *config.Config {
	cfg := plainConfig()
	cfg.Capture.EnableModbus = true
	cfg.Capture.EnableMMS = true
	cfg.Capture.EnableENIP = true
	cfg.Capture.EnableHARTIP = true
	cfg.Capture.EnableOPCUA = true
	return cfg
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex in test: %v", err)
	}
	return b
}

// otFlow sends one TCP connection's client payloads to serverPort, one segment
// each, and returns what was emitted.
func otFlow(t *testing.T, pc *PacketCapture, clientPort, serverPort int, payloads ...[]byte) []*models.CryptoDiscovery {
	t.Helper()
	seq := uint32(1000)
	pc.analyzePacket(tcpSegment(t, otClientIP, otServerIP, clientPort, serverPort, seq, 0, true, nil), "eth0")
	seq++
	for _, p := range payloads {
		pc.analyzePacket(tcpSegment(t, otClientIP, otServerIP, clientPort, serverPort, seq, 1, false, p), "eth0")
		seq += uint32(len(p))
	}
	return drainDiscoveries(pc)
}

// otReply feeds one server segment to an assembler. analyzePacket hands the OT
// assemblers the client's half only (it routes by destination port); they
// accept either half, and must name the direction they were given.
func otReply(t *testing.T, pc *PacketCapture, a *tcpassembly.Assembler, serverPort int, payload []byte) []*models.CryptoDiscovery {
	t.Helper()
	for _, pkt := range []gopacket.Packet{
		tcpSegment(t, otServerIP, otClientIP, serverPort, otClientPort, 1000, 1, true, nil),
		tcpSegment(t, otServerIP, otClientIP, serverPort, otClientPort, 1001, 1, false, payload),
	} {
		a.AssembleWithTimestamp(pkt.NetworkLayer().NetworkFlow(), pkt.TransportLayer().(*layers.TCP), pkt.Metadata().Timestamp)
	}
	return drainDiscoveries(pc)
}

func otUDPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort int, payload []byte) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// wantOT asserts the whole ot_security object, so a field that says more than
// the parser proved fails too.
func wantOT(t *testing.T, d *models.CryptoDiscovery, state, direction string) {
	t.Helper()
	ot, ok := d.RawMetadata["ot_security"].(map[string]interface{})
	if !ok {
		t.Fatalf("%s record carries no ot_security object: %v", d.Protocol, d.RawMetadata)
	}
	want := map[string]interface{}{
		"schema":                          "vista.ot-security-observation/v1",
		"ot_confidentiality_state":        state,
		"ot_confidentiality_capability":   "unknown",
		"ot_message_authentication_state": "unknown",
		"observation_scope":               "frame",
		"parser_status":                   "complete",
		"direction":                       direction,
	}
	if state == "clear" {
		want["ot_confidentiality_evidence"] = "clear_frame"
	}
	for k, v := range want {
		if ot[k] != v {
			t.Errorf("%s ot_security[%s] = %v, want %v", d.Protocol, k, ot[k], v)
		}
	}
	for k := range ot {
		if _, known := want[k]; !known && k != "observed_at" {
			t.Errorf("%s ot_security has unexpected key %s = %v", d.Protocol, k, ot[k])
		}
	}
	if s, _ := ot["observed_at"].(string); s == "" {
		t.Errorf("%s ot_security has no observed_at", d.Protocol)
	}
}

func one(t *testing.T, got []*models.CryptoDiscovery, protocol string) *models.CryptoDiscovery {
	t.Helper()
	if len(got) != 1 || got[0].Protocol != protocol {
		names := []string{}
		for _, d := range got {
			names = append(names, d.Protocol)
		}
		t.Fatalf("emitted %v, want exactly one %s", names, protocol)
	}
	return got[0]
}

func newOTCapture(t *testing.T) *PacketCapture {
	t.Helper()
	pc := NewPacketCapture(otConfig())
	t.Cleanup(pc.cancel)
	return pc
}

const (
	c2s = "client_to_server"
	s2c = "server_to_client"
)

func TestOTSecurity_Modbus(t *testing.T) {
	read := "1234 0000 0006 01 03 0000 000a"
	for _, tc := range []struct {
		name, frame string
		fromServer  bool
		state       string
	}{
		{"read holding registers", read, false, "clear"},
		{"response", "1234 0000 0005 01 03 02 002a", true, "clear"},
		{"exception response", "1234 0000 0003 01 83 02", true, "clear"},
		{"function code outside the standard set", "1234 0000 0004 01 63 0000", false, "unknown"},
		{"exception with trailing bytes", "1234 0000 0005 01 83 02 0000", true, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc := newOTCapture(t)
			if tc.fromServer {
				wantOT(t, one(t, otReply(t, pc, pc.modbusAssembler, 502, fromHex(t, tc.frame)), "Modbus"), tc.state, s2c)
				return
			}
			wantOT(t, one(t, otFlow(t, pc, otClientPort, 502, fromHex(t, tc.frame)), "Modbus"), tc.state, c2s)
		})
	}
	t.Run("an undecoded frame does not hide the decoded one after it", func(t *testing.T) {
		got := otFlow(t, newOTCapture(t), otClientPort, 502, fromHex(t, "1234 0000 0004 01 63 0000"), fromHex(t, read))
		if len(got) != 2 {
			t.Fatalf("emitted %d records, want 2", len(got))
		}
		wantOT(t, got[0], "unknown", c2s)
		wantOT(t, got[1], "clear", c2s)
	})
	t.Run("nothing weaker follows a clear record", func(t *testing.T) {
		pc := newOTCapture(t)
		one(t, otFlow(t, pc, otClientPort, 502, fromHex(t, read)), "Modbus")
		if got := otFlow(t, pc, otClientPort+1, 502, fromHex(t, "1234 0000 0004 01 63 0000")); len(got) != 0 {
			t.Fatalf("emitted %d records after the clear one, want none", len(got))
		}
	})
	for name, frame := range map[string]string{
		"other protocol id": "1234 0001 0006 01 03 0000 000a",
		"length too long":   "1234 0000 ffff 01 03 0000 000a",
		"cut short":         "1234 0000 0006 01 03 00",
		"TLS record":        "1603 0100 0601 00 00 0000 00",
	} {
		t.Run("no record: "+name, func(t *testing.T) {
			if got := otFlow(t, newOTCapture(t), otClientPort, 502, fromHex(t, frame)); len(got) != 0 {
				t.Fatalf("emitted %d records, want none", len(got))
			}
		})
	}
}

func enipFrame(cmd uint16, options uint32, body []byte) []byte {
	b := buildENIPHeader(cmd, len(body), 0, 0)
	binary.LittleEndian.PutUint32(b[20:24], options)
	copy(b[enipHeaderLen:], body)
	return b
}

func TestOTSecurity_EtherNetIP(t *testing.T) {
	register := enipFrame(enipCmdRegisterSession, 0, []byte{1, 0, 0, 0})
	// SendRRData: interface handle, timeout, two CPF items (null address and an
	// unconnected message: Get Attributes All on the Identity object).
	rr := enipFrame(enipCmdSendRRData, 0, fromHex(t, "00000000 0500 0200 0000 0000 b200 0600 01 02 2001 2401"))
	for _, tc := range []struct {
		name  string
		frame []byte
		state string
	}{
		{"register session", register, "clear"},
		{"CIP request", rr, "clear"},
		// CIP Security devices still answer the discovery commands in the clear.
		{"list identity", enipFrame(enipCmdListIdentityCmd, 0, nil), "unknown"},
		{"list services", enipFrame(enipCmdListServices, 0, nil), "unknown"},
		{"NOP", enipFrame(enipCmdNOP, 0, nil), "unknown"},
		{"register session, wrong body", enipFrame(enipCmdRegisterSession, 0, []byte{9, 9, 9, 9}), "unknown"},
		{"CIP request, options set", enipFrame(enipCmdSendRRData, 7, rr[enipHeaderLen:]), "unknown"},
		{"CIP request, items do not fit", enipFrame(enipCmdSendRRData, 0, rr[enipHeaderLen:len(rr)-1]), "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantOT(t, one(t, otFlow(t, newOTCapture(t), otClientPort, 44818, tc.frame), "EtherNet_IP"), tc.state, c2s)
		})
	}
	t.Run("discovery command then session", func(t *testing.T) {
		got := otFlow(t, newOTCapture(t), otClientPort, 44818, enipFrame(enipCmdListServices, 0, nil), register)
		if len(got) != 2 {
			t.Fatalf("emitted %d records, want 2", len(got))
		}
		wantOT(t, got[1], "clear", c2s)
	})
}

func TestOTSecurity_HARTIP(t *testing.T) {
	// Session Initiate: the byte count (000d) covers the 8-byte header.
	initiate := "01 00 00 00 0001 000d 01 0000ea60"
	for _, tc := range []struct{ name, msg, state string }{
		{"session initiate", initiate, "clear"},
		{"token-passing PDU", "01 00 03 00 0002 000d 02 80 00 00 82", "clear"},
		{"unknown message id", "01 00 77 00 0001 000d 01 0000ea60", "unknown"},
		{"byte count below the header size", "01 00 00 00 0001 0005 01 0000ea60", "unknown"},
	} {
		t.Run("tcp "+tc.name, func(t *testing.T) {
			// One message and nothing after it: the record must not wait for more.
			wantOT(t, one(t, otFlow(t, newOTCapture(t), otClientPort, 5094, fromHex(t, tc.msg)), "HART_IP"), tc.state, c2s)
		})
		t.Run("udp "+tc.name, func(t *testing.T) {
			pc := newOTCapture(t)
			pc.analyzePacket(otUDPPacket(t, otClientIP, otServerIP, otClientPort, 5094, fromHex(t, tc.msg)), "eth0")
			wantOT(t, one(t, drainDiscoveries(pc), "HART_IP"), tc.state, c2s)
			reply := parseHARTIPPacket(fromHex(t, tc.msg), otServerIP, otClientIP, 5094, otClientPort, "s", "eth0", nil)
			wantOT(t, reply, tc.state, s2c)
		})
	}
	t.Run("udp length mismatch", func(t *testing.T) {
		pc := newOTCapture(t)
		pc.analyzePacket(otUDPPacket(t, otClientIP, otServerIP, otClientPort, 5094, fromHex(t, "01 00 00 00 0001 0040 01 0000ea60")), "eth0")
		wantOT(t, one(t, drainDiscoveries(pc), "HART_IP"), "unknown", c2s)
	})
}

// mmsRead is a COTP DT carrying session give-tokens and data-transfer SPDUs, a
// presentation PDV-list, and an MMS confirmed Read request.
const mmsRead = "01000100 61 13 30 11 02 01 03 a0 0c a0 0a 02 01 01 a4 05 a1 03 a0 01 00"

func TestOTSecurity_Port102(t *testing.T) {
	cr := buildCRPDU([]byte{0, 1}, []byte("MMS"))
	dt := func(s string) []byte { return buildDTPDU(fromHex(t, s)) }
	aarqTASE2 := dt("0d 60 0b" + hex.EncodeToString(tase2OIDPatternPrefix))

	type rec struct{ protocol, version, state string }
	for _, tc := range []struct {
		name string
		in   [][]byte
		want []rec
	}{
		{"COTP connect alone is not proof", [][]byte{cr}, []rec{{"MMS", "", "unknown"}}},
		{"MMS confirmed request", [][]byte{cr, dt(mmsRead)}, []rec{{"MMS", "", "unknown"}, {"MMS", "", "clear"}}},
		{"MMS information report", [][]byte{cr, dt("01000100 61 0e 30 0c 02 01 03 a0 07 a3 05 a0 03 a1 01 00")}, []rec{{"MMS", "", "unknown"}, {"MMS", "", "clear"}}},
		{"presentation data that is not MMS", [][]byte{cr, dt("01000100 61 0d 30 0b 02 01 03 a0 06 04 04 deadbeef")}, []rec{{"MMS", "", "unknown"}}},
		{"MMS request with a length that does not fit", [][]byte{cr, dt("01000100 61 13 30 11 02 01 03 a0 0c a0 09 02 01 01 a4 05 a1 03 a0 01 00")}, []rec{{"MMS", "", "unknown"}}},
		{"TLS inside COTP", [][]byte{cr, dt("16 0303 0004 01020304")}, []rec{{"MMS", "", "unknown"}}},
		{"ICCP association alone", [][]byte{cr, aarqTASE2}, []rec{{"MMS", "", "unknown"}, {"ICCP", "TASE.2", "unknown"}}},
		{"ICCP association then data", [][]byte{cr, aarqTASE2, dt(mmsRead)}, []rec{{"MMS", "", "unknown"}, {"ICCP", "TASE.2", "unknown"}, {"ICCP", "TASE.2", "clear"}}},
		{"S7Comm setup communication", [][]byte{cr, dt("32 01 0000 0000 0008 0000 f0 00 0001 0001 01e0")}, []rec{{"MMS", "", "unknown"}, {"S7", "S7Comm", "clear"}}},
		{"S7Comm ack-data", [][]byte{cr, dt("32 03 0000 0000 0002 0005 0000 04 01 ff 04 0008 2a")}, []rec{{"MMS", "", "unknown"}, {"S7", "S7Comm", "clear"}}},
		{"S7 protocol byte only", [][]byte{cr, dt("32 01 0000 0000")}, []rec{{"MMS", "", "unknown"}, {"S7", "S7Comm", "unknown"}}},
		{"S7 lengths do not add up", [][]byte{cr, dt("32 01 0000 0000 0009 0000 f0 00 0001 0001 01e0")}, []rec{{"MMS", "", "unknown"}, {"S7", "S7Comm", "unknown"}}},
		{"S7-Plus is never called clear", [][]byte{cr, dt("72 01 0004 31000004 72 01 0000")}, []rec{{"MMS", "", "unknown"}, {"S7", "S7Plus", "unknown"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := otFlow(t, newOTCapture(t), otClientPort, 102, tc.in...)
			if len(got) != len(tc.want) {
				t.Fatalf("emitted %d records, want %d", len(got), len(tc.want))
			}
			for i, w := range tc.want {
				if got[i].Protocol != w.protocol || got[i].Version != w.version {
					t.Errorf("record %d is %s/%s, want %s/%s", i, got[i].Protocol, got[i].Version, w.protocol, w.version)
				}
				wantOT(t, got[i], w.state, c2s)
			}
		})
	}
	t.Run("a new connection does not follow a clear record with an unknown one", func(t *testing.T) {
		pc := newOTCapture(t)
		otFlow(t, pc, otClientPort, 102, cr, dt(mmsRead))
		if got := otFlow(t, pc, otClientPort+1, 102, cr); len(got) != 0 {
			t.Fatalf("emitted %d records, want none", len(got))
		}
	})
}

// An OPC UA Hello says nothing about the security mode of the messages that
// follow, whatever the SecurityPolicy URI is.
func TestOTSecurity_OPCUAStaysUnknown(t *testing.T) {
	const uri = "http://opcfoundation.org/UA/SecurityPolicy#None"
	body := make([]byte, 0, 80)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(uri)))
	body = append(body, uri...)
	body = append(body, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	body = append(body, make([]byte, 16)...)
	msg := append([]byte("OPNF"), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(msg[4:8], uint32(8+len(body)))
	msg = append(msg, body...)

	got := one(t, otFlow(t, newOTCapture(t), otClientPort, 4840, msg), "OPC_UA")
	ot := got.RawMetadata["ot_security"].(map[string]interface{})
	if ot["ot_confidentiality_state"] != "unknown" || ot["ot_message_authentication_state"] != "unknown" {
		t.Fatalf("OPC UA observation = %v, want both states unknown", ot)
	}
}

// The whole OT records, as the capture path writes them, one golden per
// protocol under fixtures/discovery-shapes/ot/. A platform test takes its
// input from these rather than from a record somebody typed.
func TestOTRecordsMatchTheirGoldens(t *testing.T) {
	cr := buildCRPDU([]byte{0, 1}, []byte("MMS"))
	for name, c := range map[string]struct {
		port     int
		payloads [][]byte
	}{
		"modbus":      {502, [][]byte{fromHex(t, "1234 0000 0006 01 03 0000 000a")}},
		"ethernet-ip": {44818, [][]byte{enipFrame(enipCmdRegisterSession, 0, []byte{1, 0, 0, 0})}},
		"hart-ip":     {5094, [][]byte{fromHex(t, "01 00 00 00 0001 000d 01 0000ea60")}},
		"mms":         {102, [][]byte{cr, buildDTPDU(fromHex(t, mmsRead))}},
		"s7comm":      {102, [][]byte{cr, buildDTPDU(fromHex(t, "32 01 0000 0000 0008 0000 f0 00 0001 0001 01e0"))}},
		"s7-plus":     {102, [][]byte{cr, buildDTPDU(fromHex(t, "72 01 0004 31000004 72 01 0000"))}},
	} {
		t.Run(name, func(t *testing.T) {
			got := otFlow(t, newOTCapture(t), otClientPort, c.port, c.payloads...)
			if len(got) == 0 {
				t.Fatal("no record")
			}
			out, err := json.MarshalIndent(recordShape(t, got[len(got)-1]), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, '\n')
			golden := filepath.Join(discoveryShapesDir(t), "ot", name+".json")
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, out, 0o644); err != nil { //nolint:gosec // a fixture in the repository
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("reading golden (run with -update to create it): %v", err)
			}
			if string(out) != string(want) {
				t.Errorf("the %s record changed; -update if intended.\n--- golden\n%s\n--- produced\n%s", name, want, out)
			}
		})
	}
}
