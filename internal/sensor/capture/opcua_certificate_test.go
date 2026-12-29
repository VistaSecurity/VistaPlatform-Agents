package capture

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
)

// Each side of an OPC UA connection sends its own certificate. A record is
// about the server, so the only certificate it may carry is the server's. The
// recordings' certificates are CN=client and CN=server.

// opcuaConversation sends both halves of a connection in the order they are
// sent on the wire: the server's first two messages answer the client's first
// two. server may be empty. The connection is then ended.
func opcuaConversation(t *testing.T, pc *PacketCapture, clientPort int, server, client [][]byte) []*models.CryptoDiscovery {
	t.Helper()
	cseq, sseq := uint32(1000), uint32(9000)
	toServer := func(syn bool, b []byte) {
		pc.analyzePacket(tcpSegment(t, otClientIP, otServerIP, clientPort, 4840, cseq, sseq, syn, b), "eth0")
		cseq += uint32(len(b)) //nolint:gosec // a test message
	}
	toClient := func(syn bool, b []byte) {
		pc.analyzePacket(tcpSegment(t, otServerIP, otClientIP, 4840, clientPort, sseq, cseq, syn, b), "eth0")
		sseq += uint32(len(b)) //nolint:gosec // a test message
	}
	toServer(true, nil)
	cseq++
	if len(server) > 0 {
		toClient(true, nil)
		sseq++
	}
	for i := 0; i < max(len(client), len(server)); i++ {
		if i < len(client) {
			toServer(false, client[i])
		}
		if i < len(server) {
			toClient(false, server[i])
		}
	}
	pc.otTLSAssembler.FlushAll()
	pc.opcuaAssembler.FlushAll()
	return drainDiscoveries(pc)
}

func opcuaSubjects(d *models.CryptoDiscovery) string {
	list, _ := d.RawMetadata["certificates"].([]interface{})
	var out []string
	for _, c := range list {
		out = append(out, c.(map[string]interface{})["subject_dn"].(string))
	}
	return strings.Join(out, " ")
}

func TestOPCUACertificateIsTheServers(t *testing.T) {
	load := func(name string) (client, server [][]byte) {
		return opcuaMessages(opcuaRecording(t, name)), opcuaMessages(opcuaRecording(t, name+".server"))
	}
	for name, want := range map[string]opcuaWant{"none": wantNone, "sign": wantSign, "sign-and-encrypt": wantEncrypt} {
		t.Run(name, func(t *testing.T) {
			client, server := load(name)
			subject := "CN=server"
			if name == "none" {
				subject = "" // no certificate is exchanged
			}
			d := one(t, opcuaConversation(t, newOTCapture(t), otClientPort, server, client), "OPC_UA")
			checkOPCUA(t, d, want)
			if got := opcuaSubjects(d); got != subject {
				t.Errorf("certificates = %q, want %q", got, subject)
			}
			if d.DestIP != otServerIP || d.SourceIP != otClientIP {
				t.Errorf("record is %s -> %s, want client -> server", d.SourceIP, d.DestIP)
			}
		})
	}
	client, server := load("sign")
	t.Run("only the client's half captured", func(t *testing.T) {
		d := one(t, opcuaConversation(t, newOTCapture(t), otClientPort, nil, client), "OPC_UA")
		checkOPCUA(t, d, wantSign)
		if _, present := d.RawMetadata["certificates"]; present {
			t.Errorf("certificates = %q, want none: the client's is not the server's", opcuaSubjects(d))
		}
	})
	t.Run("only the server's half captured", func(t *testing.T) {
		if got := opcuaConversation(t, newOTCapture(t), otClientPort, server, nil); len(got) != 0 {
			t.Errorf("emitted %d records, want none", len(got))
		}
	})
	t.Run("a server that sends its issuer too", func(t *testing.T) {
		_, leaf := opcuaParseOPNBody(server[1])
		_, issuer := opcuaParseOPNBody(client[1])
		at := bytes.Index(server[1], leaf)
		m := append(bytes.Clone(server[1][:at]), append(bytes.Clone(leaf), issuer...)...)
		m = append(m, server[1][at+len(leaf):]...)
		binary.LittleEndian.PutUint32(m[at-4:at], uint32(len(leaf)+len(issuer))) //nolint:gosec // a test message
		d := one(t, opcuaConversation(t, newOTCapture(t), otClientPort, [][]byte{server[0], resize(m)}, client), "OPC_UA")
		if got := opcuaSubjects(d); got != "CN=server CN=client" {
			t.Errorf("certificates = %q, want the leaf first, then its issuer", got)
		}
	})
	t.Run("a certificate not reported yet is reported inside the window", func(t *testing.T) {
		pc := newOTCapture(t)
		one(t, opcuaConversation(t, pc, otClientPort, nil, client), "OPC_UA")
		d := one(t, opcuaConversation(t, pc, otClientPort+1, server, client), "OPC_UA")
		if got := opcuaSubjects(d); got != "CN=server" {
			t.Errorf("certificates = %q, want CN=server", got)
		}
		for i, half := range [][][]byte{server, nil} {
			if got := opcuaConversation(t, pc, otClientPort+2+i, half, client); len(got) != 0 {
				t.Errorf("case %d: reported again inside the window", i)
			}
		}
	})
	t.Run("decoder turned off", func(t *testing.T) {
		cfg := otConfig()
		cfg.Capture.EnableOPCUA = false
		pc := NewPacketCapture(cfg)
		t.Cleanup(pc.cancel)
		for _, m := range server {
			pc.analyzePacket(tcpSegment(t, otServerIP, otClientIP, 4840, otClientPort, 1, 1, false, m), "eth0")
		}
		if got := drainDiscoveries(pc); len(got) != 0 {
			t.Errorf("emitted %d records, want none", len(got))
		}
	})
}
