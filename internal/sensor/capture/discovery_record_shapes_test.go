package capture

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
	"github.com/vistasecurity/vistaplatform-agents/internal/testsupport/protocolschema"
	"github.com/vistasecurity/vistaplatform-agents/internal/testsupport/repo"
)

// The platform reads a passive record's metadata by key name, so a key the
// sensor renames, retypes or stops sending is read as empty with no error on
// either side. That is how a client's identification string travelled as
// ssh_banner for several releases.
//
// These tests pin whole records as the real decoders write them, one golden
// per shape under fixtures/discovery-shapes/records/, and hold each to the
// managed protocol's envelope schema with one rule the schema itself cannot
// state (it is open by design): a passive TLS, SSH or SMB record carries no
// metadata key the schema does not name. A new key is added to the schema in
// the same change, where the platform's vendored copy picks it up.
//
// The values that differ on every run (ids, times) are replaced before the
// comparison; everything else is what a sensor sends.

const (
	shapeID      = "00000000-0000-4000-8000-000000000001"
	shapeSession = "00000000-0000-4000-8000-000000000002"
	shapeSensor  = "3f2b8c1e-9a7d-4e65-b0c4-2d1e8f7a6b59" // the fixtures' made-up sensor
	shapeBatch   = "5d0c1e2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f"
	shapeTime    = "2026-01-02T03:04:05Z"
)

// recordShape is one discovery as JSON, with its per-run values replaced.
func recordShape(t *testing.T, d *models.CryptoDiscovery) map[string]any {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["id"], m["sensor_id"], m["timestamp"], m["created_at"] = shapeID, shapeSensor, shapeTime, shapeTime
	if _, ok := m["session_id"]; ok {
		m["session_id"] = shapeSession
	}
	if meta, ok := m["raw_metadata"].(map[string]any); ok {
		if _, ok := meta["session_id"]; ok {
			meta["session_id"] = shapeSession
		}
		if ot, ok := meta["ot_security"].(map[string]any); ok {
			if _, ok := ot["observed_at"]; ok {
				ot["observed_at"] = shapeTime
			}
		}
	}
	return m
}

// passiveRecordShapes produces each shape through the real capture path.
func passiveRecordShapes(t *testing.T) map[string]*models.CryptoDiscovery {
	t.Helper()
	one := func(name string, got []*models.CryptoDiscovery) *models.CryptoDiscovery {
		t.Helper()
		if len(got) != 1 {
			t.Fatalf("%s: the exchange produced %d records, want 1", name, len(got))
		}
		return got[0]
	}
	shapes := map[string]*models.CryptoDiscovery{}

	// SSH on its own port, both halves.
	_, ssh := sshExchange(t, plainConfig(), bidiClientPort, 22, true, "sb", "cb", "ck", "sk")
	shapes["passive-ssh"] = one("passive-ssh", ssh)

	// SMB 3.1.1: the server's negotiate response, signing required.
	cfg := plainConfig()
	cfg.Capture.EnableSMB = true
	pc := NewPacketCapture(cfg)
	t.Cleanup(pc.cancel)
	pc.analyzePacket(tcpSegment(t, bidiClientIP, bidiServerIP, bidiClientPort, 445, 1000, 0, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 445, bidiClientPort, 9000, 1001, true, nil), "eth0")
	pc.analyzePacket(tcpSegment(t, bidiServerIP, bidiClientIP, 445, bidiClientPort, 9001, 1001, false, smb2NegotiateResponse(0x0311, 0x0003)), "eth0")
	shapes["passive-smb"] = one("passive-smb", drainDiscoveries(pc))

	// SMTP that upgrades to TLS 1.3.
	_, starttls := starttlsExchange(t, 25,
		starttlsStep{true, []byte("220 mail.example.test ESMTP\r\n")},
		starttlsStep{false, []byte("EHLO client.example.test\r\n")},
		starttlsStep{true, []byte("250-mail.example.test\r\n250 STARTTLS\r\n")},
		starttlsStep{false, []byte("STARTTLS\r\n")},
		starttlsStep{true, []byte("220 2.0.0 Ready to start TLS\r\n")},
		starttlsStep{false, clientHelloOf("mail.example.test", 0)},
		starttlsStep{true, tls13ServerFlight()},
	)
	shapes["passive-starttls"] = one("passive-starttls", starttls)

	// TLS 1.3 on a port no table lists, recognised by its handshake.
	cfg = plainConfig()
	cfg.Capture.AnyPortHandshakes = true
	pc = NewPacketCapture(cfg)
	t.Cleanup(pc.cancel)
	tlsConnection(t, pc, bidiServerIP, bidiClientPort, 6443, [][]byte{clientHelloOf("api.example.test", 0)}, tls13ServerFlight())
	shapes["passive-tls-unlisted-port"] = one("passive-tls-unlisted-port", drainDiscoveries(pc))

	// TLS 1.3 whose ClientHello was cut after its first segment.
	pc = namesCapture(t, false)
	tlsConnection(t, pc, bidiServerIP, bidiClientPort, 443, [][]byte{clientHelloOf("big.example.test", 1800)[:1400]}, tls13ServerFlight())
	shapes["passive-tls-cut-client-hello"] = one("passive-tls-cut-client-hello", drainDiscoveries(pc))

	// One endpoint reported per server name (capture.recordPerServerName):
	// a TLS 1.2 connection with its certificate chain, a TLS 1.3 connection
	// for another name (no certificate is visible), a connection that named
	// no server, and the first name again as another client wrote it. Each
	// is its own capture, as each would be the first report of its name.
	for name, c := range perServerNameConnections(t) {
		pc = namesCapture(t, true)
		tlsConnection(t, pc, bidiServerIP, bidiClientPort, 443, [][]byte{clientHelloOf(c.sni, 0)}, c.server)
		shapes[name] = one(name, drainDiscoveries(pc))
	}

	return shapes
}

// The per-server-name shapes: the name the client sends and the server's
// flight.
const (
	shapeNameTLS12     = "passive-tls-per-name-tls12-certificate"
	shapeNameTLS13     = "passive-tls-per-name-tls13"
	shapeNameNone      = "passive-tls-per-name-no-server-name"
	shapeNameAsWritten = "passive-tls-per-name-as-written"
)

type perServerNameConnection struct {
	sni    string
	server []byte
}

func perServerNameConnections(t *testing.T) map[string]perServerNameConnection {
	t.Helper()
	return map[string]perServerNameConnection{
		shapeNameTLS12:     {"shop.example.test", tls12ServerFlightRSAOf(longLivedLeafDER(t))},
		shapeNameTLS13:     {"api.example.test", tls13ServerFlight()},
		shapeNameNone:      {"", tls13ServerFlight()},
		shapeNameAsWritten: {"Shop.Example.TEST.", tls13ServerFlight()},
	}
}

// What a platform that stores server names is held to by these records: they
// are one endpoint; a name's record carries that name's certificate and
// negotiated parameters; `sni` is sent as the client wrote it, so two records
// can name the same server in different spellings, and ServerNameKey (the
// rule docs/managed-protocol.md states) is what makes them one.
func TestPerServerNameRecordsAreOneEndpointKeyedByName(t *testing.T) {
	shapes := passiveRecordShapes(t)
	sniOf := func(name string) (string, bool) {
		v, ok := shapes[name].RawMetadata["sni"].(string)
		return v, ok
	}
	for name := range perServerNameConnections(t) {
		d := shapes[name]
		if d.DestIP != bidiServerIP || d.Port != 443 || d.Protocol != "TLS" {
			t.Errorf("%s is %s %s:%d, want TLS on the one endpoint %s:443", name, d.Protocol, d.DestIP, d.Port, bidiServerIP)
		}
	}

	if v := shapes[shapeNameTLS12].Version; v != "TLS 1.2" {
		t.Errorf("%s is %q, want TLS 1.2", shapeNameTLS12, v)
	}
	if n := certificateCount(shapes[shapeNameTLS12]); n != 1 {
		t.Errorf("%s carries %d certificates, want its 1", shapeNameTLS12, n)
	}
	for _, name := range []string{shapeNameTLS13, shapeNameNone, shapeNameAsWritten} {
		if v := shapes[name].Version; v != "TLS 1.3" {
			t.Errorf("%s is %q, want TLS 1.3", name, v)
		}
		if n := certificateCount(shapes[name]); n != 0 {
			t.Errorf("%s carries %d certificates: under TLS 1.3 none is visible", name, n)
		}
	}

	// No server name: the key is absent, not empty.
	if v, ok := sniOf(shapeNameNone); ok {
		t.Errorf("%s carries sni %q: a connection that named no server has no such key", shapeNameNone, v)
	}
	if _, ok := shapes[shapeNameNone].RawMetadata["sni_server_name"]; ok {
		t.Errorf("%s carries sni_server_name", shapeNameNone)
	}

	// As written: the record has the client's spelling, and the key rule
	// makes it the same name as the plain spelling.
	written, _ := sniOf(shapeNameAsWritten)
	plain, _ := sniOf(shapeNameTLS12)
	if written != "Shop.Example.TEST." {
		t.Errorf("%s carries sni %q, want the client's own spelling", shapeNameAsWritten, written)
	}
	if plain != "shop.example.test" {
		t.Errorf("%s carries sni %q", shapeNameTLS12, plain)
	}
	if ServerNameKey(written) != plain || ServerNameKey(plain) != plain {
		t.Errorf("ServerNameKey(%q) = %q and ServerNameKey(%q) = %q: both are the server %q",
			written, ServerNameKey(written), plain, ServerNameKey(plain), plain)
	}
	other, _ := sniOf(shapeNameTLS13)
	if ServerNameKey(other) == ServerNameKey(plain) {
		t.Errorf("%q and %q have one key", other, plain)
	}
}

// certificateCount is how many certificates a record carries.
func certificateCount(d *models.CryptoDiscovery) int {
	v := reflect.ValueOf(d.RawMetadata["certificates"])
	if v.Kind() != reflect.Slice {
		return 0
	}
	return v.Len()
}

func recordShapesDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(discoveryShapesDir(t), "records")
}

func TestPassiveRecordsMatchTheirGoldens(t *testing.T) {
	shapes := passiveRecordShapes(t)
	names := make([]string, 0, len(shapes))
	for name := range shapes {
		names = append(names, name)
	}
	sort.Strings(names)

	check := func(what, golden string, v any) {
		t.Helper()
		got, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, '\n')
		if *updateGolden {
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, got, 0o644); err != nil { //nolint:gosec // a fixture in the repository
				t.Fatalf("writing golden: %v", err)
			}
			t.Logf("golden updated: %s", golden)
			return
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("reading golden (run with -update to create it): %v", err)
		}
		if string(got) != string(want) {
			t.Errorf("%s changed.\n--- golden\n%s\n--- produced\n%s\n"+
				"Re-run with -update if the change is intended: it changes what the platform ingests, "+
				"so it is a managed-protocol change, not a test refresh.", what, want, got)
		}
	}

	records := make([]any, 0, len(names))
	for _, name := range names {
		record := recordShape(t, shapes[name])
		records = append(records, record)
		check("the "+name+" record", filepath.Join(recordShapesDir(t), name+".json"), record)
	}

	// The same records as one upload, among the managed protocol's fixtures:
	// that directory is what a platform holds its discovery route to.
	check("the batch of passive records",
		repo.Path(t, "fixtures", "managed", "v1", "discovery-batch", "valid-passive-records.json"),
		map[string]any{
			"sensor_id":   shapeSensor,
			"batch_id":    shapeBatch,
			"timestamp":   shapeTime,
			"count":       len(records),
			"discoveries": records,
		})

	// A golden nothing produces is a shape nobody is holding to anything.
	if !*updateGolden {
		entries, err := os.ReadDir(recordShapesDir(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if filepath.Ext(name) != ".json" {
				continue
			}
			if _, ok := shapes[name[:len(name)-len(".json")]]; !ok {
				t.Errorf("fixtures/discovery-shapes/records/%s is produced by no test here", name)
			}
		}
	}
}

// typedMetadataKeys is the set of raw_metadata keys the envelope schema names.
func typedMetadataKeys(t *testing.T) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(repo.Path(t, "schemas", "managed", "v1", "defs", "envelope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Defs struct {
			RawMetadata struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"raw_metadata"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for k := range schema.Defs.RawMetadata.Properties {
		keys[k] = true
	}
	if len(keys) == 0 {
		t.Fatal("the envelope schema names no raw_metadata keys: the path to them has changed")
	}
	return keys
}

// Every record the decoders write is a valid envelope, and carries no
// metadata key the schema does not name.
func TestPassiveRecordsCarryOnlyKeysTheSchemaNames(t *testing.T) {
	set, err := protocolschema.Shared()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := set.CompileDef("defs/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	typed := typedMetadataKeys(t)
	for name, d := range passiveRecordShapes(t) {
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var inst any
		if err := json.Unmarshal(raw, &inst); err != nil {
			t.Fatal(err)
		}
		if err := envelope.Validate(inst); err != nil {
			t.Errorf("%s is not a valid discovery envelope: %v", name, err)
		}
		for key := range d.RawMetadata {
			if !typed[key] {
				t.Errorf("%s carries raw_metadata.%s, which schemas/managed/v1/defs/envelope.json does not name: "+
					"add it there with its type, in this change", name, key)
			}
		}
	}
}

// The same connection is the same record every time it is reported. The list
// of handshake messages used to come out in map order, so a platform comparing
// one report with the next saw a change where there was none.
func TestHandshakeTypesAreListedInHandshakeOrder(t *testing.T) {
	for i := 0; i < 40; i++ {
		pc := namesCapture(t, false)
		tlsConnection(t, pc, bidiServerIP, bidiClientPort, 443, [][]byte{clientHelloOf("order.example.test", 0)}, tls12ServerFlightRSA(t))
		got := drainDiscoveries(pc)
		if len(got) != 1 {
			t.Fatalf("run %d: %d records, want 1", i, len(got))
		}
		types, _ := got[0].RawMetadata["handshake_types"].([]string)
		if len(types) != 3 || types[0] != "ClientHello" || types[1] != "ServerHello" || types[2] != "Certificate" {
			t.Fatalf("run %d: handshake_types = %v, want ClientHello, ServerHello, Certificate", i, types)
		}
	}
}

// tls12ServerFlightRSA is a TLS 1.2 server flight with an RSA key exchange,
// which the decoder reports as soon as the certificate has been read.
func tls12ServerFlightRSA(t *testing.T) []byte {
	t.Helper()
	return tls12ServerFlightRSAOf(fixtureLeafDER(t))
}

// longLivedLeafDER is the certificate of the per-server-name golden: a
// self-signed test leaf for shop.example.test that is valid until 2126. What a
// sensor says about a certificate depends on the day it reads it (an expired
// one is "expired" before anything else), so a golden that carries that
// verdict needs a certificate whose verdict does not change; the other
// fixture leaf expires in 2027.
func longLivedLeafDER(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(discoveryShapesDir(t), "passive-tls-leaf-long-lived.der.b64"))
	if err != nil {
		t.Fatalf("reading the long-lived leaf fixture: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		t.Fatalf("decoding the long-lived leaf fixture: %v", err)
	}
	return der
}

// tls12ServerFlightRSAOf is tls12ServerFlightRSA with the given leaf.
func tls12ServerFlightRSAOf(leafDER []byte) []byte {
	var flight []byte
	flight = append(flight, handshakeRecord(0x02, buildServerHello(0x0303, 0x009C, 0))...)
	flight = append(flight, handshakeRecord(0x0B, certificateMsg(leafDER))...)
	flight = append(flight, handshakeRecord(0x0E, nil)...)
	return tlsRecord(0x16, flight)
}

// The certificate in a golden must outlive the golden: the verdict a sensor
// writes for it (raw_metadata.cert_validation_status) changes the day it
// expires, and the golden would change with it.
func TestTheGoldenCertificateOutlivesTheGolden(t *testing.T) {
	cert, err := x509.ParseCertificate(longLivedLeafDER(t))
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(cert.NotAfter); left < 50*365*24*time.Hour {
		t.Errorf("the long-lived leaf expires %s: a golden that carries its verdict changes that day", cert.NotAfter.Format(time.DateOnly))
	}
	if err := cert.VerifyHostname("shop.example.test"); err != nil {
		t.Errorf("the long-lived leaf does not name the server the golden asks for: %v", err)
	}
	d := passiveRecordShapes(t)[shapeNameTLS12]
	if st, _ := d.RawMetadata["cert_validation_status"].(string); st == "expired" || st == "hostname_mismatch" || st == "" {
		t.Errorf("the golden's certificate verdict is %q: it should be the one a self-signed, valid, matching certificate gets", st)
	}
}
