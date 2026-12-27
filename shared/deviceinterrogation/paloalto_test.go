package deviceinterrogation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const panEmptyResultResponse = `<response status="success" code="7"><result/></response>`

const panErrorResponse = `<response status="error" code="403"><result><msg>Invalid credentials</msg></result></response>`

// panDecryptConfig answers a config xpath from the PAN-OS 11.1 lab capture. A
// `type=config&action=get` call does not echo the xpath: PAN-OS roots <result>
// at the xpath's LAST node, and answers a node that is not there with an empty
// result and status success. The previous fixtures were written by hand to a
// config path that does not exist, so the reads they tested found nothing on
// any real firewall.
func panDecryptConfig(t *testing.T, device, xpath string) string {
	t.Helper()
	name := strings.ReplaceAll(strings.TrimPrefix(xpath, "/config/"), "/", "_")
	b, err := os.ReadFile(filepath.Join("testdata", "real", "paloalto", "lab_panos_11_1", device+"__"+name+".xml"))
	if err != nil {
		return panEmptyResultResponse
	}
	return string(b)
}

// newPanTestClient wires a panClient to a fake PAN-OS XML API whose config
// answers come from config.
func newPanTestClient(t *testing.T, config func(xpath string) string) *panClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		q := r.URL.Query()
		switch {
		case q.Get("type") == "keygen" || r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`<response status="success"><result><key>FAKEAPIKEY==</key></result></response>`))
		case q.Get("type") == "op":
			_, _ = w.Write([]byte(`<response status="success"><result><system><hostname>fw-edge-01</hostname></system></result></response>`))
		default:
			_, _ = w.Write([]byte(config(q.Get("xpath"))))
		}
	}))
	t.Cleanup(srv.Close)
	return newPanClient(srv.URL, "admin", "admin", true)
}

func panTLSRows(t *testing.T, config func(xpath string) string) (map[string]CryptoAsset, *InterrogateResult) {
	t.Helper()
	result, err := newPanTestClient(t, config).interrogate(context.Background())
	if err != nil {
		t.Fatalf("interrogate: %v", err)
	}
	rows := map[string]CryptoAsset{}
	for _, a := range result.Assets {
		label, _ := a.Metadata["profile_name"].(string)
		if label == "" {
			label, _ = a.Metadata["rule_name"].(string)
		}
		rows[label] = a
	}
	return rows, result
}

func TestPanInterrogate_DecryptionPosture(t *testing.T) {
	type row struct {
		versions, ciphers    []string
		rule, ca, cert, kind string
	}
	for device, want := range map[string]map[string]row{
		"pa_edge_01": {
			"DEC-STRICT": {versions: []string{"TLS 1.2"}, rule: "DECRYPT-OUTBOUND", ca: "LAB-FORWARD-TRUST", kind: "decryption"},
			"DEC-LEGACY": {versions: []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}, ciphers: []string{"DES-CBC3-SHA"},
				rule: "DECRYPT-SERVERS", ca: "LAB-FORWARD-TRUST", kind: "decryption"},
		},
		// Inbound inspection presents the server's own certificate, not the
		// forward-trust one; the no-decrypt rule is not a TLS configuration.
		"pa_edge_02": {
			"DEC-INBOUND": {versions: []string{"TLS 1.2", "TLS 1.3"}, rule: "INSPECT-SHOP", kind: "decryption"},
			"TLS-PORTAL":  {versions: []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}, cert: "LAB-PORTAL", kind: "ssl-tls-service"},
		},
	} {
		t.Run(device, func(t *testing.T) {
			rows, result := panTLSRows(t, func(xpath string) string { return panDecryptConfig(t, device, xpath) })
			if len(result.Assets) != len(want) {
				t.Errorf("%d TLS rows, want %d: %+v", len(result.Assets), len(want), result.Assets)
			}
			for name, w := range want {
				a, ok := rows[name]
				if !ok {
					t.Errorf("no row for %s", name)
					continue
				}
				str := func(k string) string { v, _ := a.Metadata[k].(string); return v }
				got := row{a.TLSVersions, a.SupportedCiphers, str("rule_name"), str("certificate_ca"), str("certificate_name"), str("profile_type")}
				if !reflect.DeepEqual(got, w) {
					t.Errorf("%s = %+v, want %+v", name, got, w)
				}
				if a.Hostname != "" {
					t.Errorf("%s: the profile name became the hostname %q", name, a.Hostname)
				}
				if versionOf(a) != w.versions[0] {
					t.Errorf("%s: protocol version %s, want %s", name, versionOf(a), w.versions[0])
				}
			}
		})
	}
}

// What a profile does not state is not reported: the defaults differ by
// release. A disabled rule decrypts nothing, and a multi-vsys firewall answers
// with one block per vsys.
func TestPanInterrogate_DecryptionEdges(t *testing.T) {
	config := map[string]string{
		panDecryptProfileXPath: `<decryption><entry name="silent"/></decryption>
<decryption><entry name="vsys2"><ssl-protocol-settings><min-version>tls1-3</min-version><max-version>max</max-version></ssl-protocol-settings></entry></decryption>`,
		panSharedDecryptProfileXPath: `<decryption><entry name="no-rsa"><ssl-protocol-settings><min-version>sslv3</min-version><enc-algo-rc4>yes</enc-algo-rc4><keyxchg-algo-rsa>no</keyxchg-algo-rsa></ssl-protocol-settings></entry></decryption>`,
		panDecryptRulesXPath: `<rules>
<entry name="bare"><action>decrypt</action><type><ssl-forward-proxy/></type></entry>
<entry name="off"><action>decrypt</action><disabled>yes</disabled><type><ssl-forward-proxy/></type></entry>
<entry name="ssh"><action>decrypt</action><type><ssh-proxy/></type></entry>
</rules>`,
	}
	rows, _ := panTLSRows(t, func(xpath string) string {
		return `<response status="success"><result>` + config[xpath] + `</result></response>`
	})
	got := map[string][]string{}
	for name, a := range rows {
		got[name] = a.TLSVersions
		if len(a.SupportedCiphers) > 0 {
			t.Errorf("%s: ciphers %v, want none (RC4 needs the RSA key exchange the profile turns off)", name, a.SupportedCiphers)
		}
	}
	want := map[string][]string{
		"silent": nil, "bare": nil, "vsys2": {"TLS 1.3"},
		"no-rsa": {"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
}

func TestPanInterrogate_RefusedDecryptionConfigIsAWarning(t *testing.T) {
	rows, result := panTLSRows(t, func(xpath string) string {
		if xpath == panDecryptProfileXPath {
			return panErrorResponse
		}
		return panDecryptConfig(t, "pa_edge_02", xpath)
	})
	assertWarning(t, findWarning(t, result, panDecryptProfileXPath), "paloalto", WarningPermissionDenied, "Decryption profiles")
	if _, ok := rows["TLS-PORTAL"]; !ok {
		t.Error("the refusal cost the service profile another read answered")
	}
}

// Every address of an interface, from the real `show interface all`.
func TestLabPAN_SecondaryAddresses(t *testing.T) {
	body := labFixture(t, "paloalto", "lab_panos_11_1", "pa_edge_02__show_interface_all.xml")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`<response status="success"><result><key>FAKEAPIKEY==</key></result></response>`))
		case strings.Contains(r.URL.Query().Get("cmd"), "<interface>"):
			_, _ = w.Write([]byte(body))
		default:
			_, _ = w.Write([]byte(panEmptyResultResponse))
		}
	}))
	defer srv.Close()
	result, err := newPanClient(srv.URL, "admin", "admin", true).interrogate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := labAddrs(labIface(t, result.Network, "ethernet1/2.210")); !reflect.DeepEqual(got, []string{"|10.71.210.1/24", "|10.71.212.1/24"}) {
		t.Errorf("ethernet1/2.210 addresses = %v, want both", got)
	}
}

// TestPanFindElements_ConsumesMatchedElementWhole guards the walker against
// double-counting a same-named descendant.
func TestPanFindElements_ConsumesMatchedElementWhole(t *testing.T) {
	body := `<response status="success"><result><rules><entry name="outer"><rules><entry name="inner"/></rules></entry></rules></result></response>`
	blocks, err := panFindElements[panDecryptRules](body, "rules")
	if err != nil {
		t.Fatalf("panFindElements: %v", err)
	}
	if len(blocks) != 1 {
		t.Fatalf("expected 1 top-level <rules> block, got %d", len(blocks))
	}
	if len(blocks[0].Entry) != 1 || blocks[0].Entry[0].Name != "outer" {
		t.Errorf("expected only the outer entry, got %+v", blocks[0].Entry)
	}
}

// TestPanFindElements_IgnoresElementsOutsideResult keeps the walk scoped to
// <result>, so an element of the same name elsewhere in the envelope cannot be
// mistaken for config data.
func TestPanFindElements_IgnoresElementsOutsideResult(t *testing.T) {
	body := `<response status="success"><rules><entry name="not-config"/></rules><result><rules><entry name="real"/></rules></result></response>`
	blocks, err := panFindElements[panDecryptRules](body, "rules")
	if err != nil {
		t.Fatalf("panFindElements: %v", err)
	}
	if len(blocks) != 1 || len(blocks[0].Entry) != 1 || blocks[0].Entry[0].Name != "real" {
		t.Fatalf("expected only the in-result block, got %+v", blocks)
	}
}
