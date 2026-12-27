package deviceinterrogation

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// These tests drive the collectors with output captured from the network
// device lab (infrastructure/network-device-lab): real ASAv 9.20, IOS-XE 17.15
// and PAN-OS 11.1. What each device was configured with is known, so the
// assertions are the configuration, not whatever the parser returned.

func labFixture(t *testing.T, elem ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata", "real"}, elem...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const ciscoInvalidInput = "\n                    ^\nERROR: % Invalid input detected at '^' marker.\n"

// labASA answers an ASA's commands from the capture. Every other command is
// answered as an ASA answers one it does not know.
func labASA(t *testing.T, device string) ciscoRunner {
	t.Helper()
	files := map[string]string{
		"show interface":                   "show_interface",
		"show ipv6 interface":              "show_ipv6_interface",
		"show running-config crypto map":   "show_running-config_crypto_map",
		"show running-config crypto ipsec": "show_running-config_crypto_ipsec",
		"show running-config crypto ikev2": "show_running-config_crypto_ikev2",
		"show running-config crypto ikev1": "show_running-config_crypto_ikev1",
		ciscoASAWebVPNCommand:              "show_running-config_webvpn",
		"show crypto ipsec sa":             "show_crypto_ipsec_sa",
		"show crypto ikev2 sa":             "show_crypto_ikev2_sa",
		"show ssl":                         "show_ssl",
	}
	return func(_ context.Context, command string) (string, bool, error) {
		switch command {
		case "show running-config | include ssl cipher":
			if device == "asa_dmz_01" {
				return "ssl cipher tlsv1.2 custom \"ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA\"\n", false, nil
			}
			return "ssl cipher tlsv1 custom \"AES256-SHA:AES128-SHA\"\n", false, nil
		case "show crypto ikev1 sa detail":
			return "\nThere are no IKEv1 SAs\n", false, nil
		}
		if f, ok := files[command]; ok {
			return labFixture(t, "cisco", "lab_asa_9_20", device+"__"+f+".txt"), false, nil
		}
		return ciscoInvalidInput, false, nil
	}
}

func labIface(t *testing.T, n *NetworkObservation, name string) ObservedInterface {
	t.Helper()
	for _, i := range n.Interfaces {
		if strings.EqualFold(i.Name, name) {
			return i
		}
	}
	t.Fatalf("no interface %s in %+v", name, n.Interfaces)
	return ObservedInterface{}
}

func labAddrs(i ObservedInterface) []string {
	var out []string
	for _, a := range i.Addresses {
		out = append(out, strings.TrimSuffix(a.VRF+"|"+a.Address, "|"))
	}
	return out
}

func labTunnel(t *testing.T, n *NetworkObservation, name string) ObservedTunnel {
	t.Helper()
	for _, x := range n.Tunnels {
		if x.Name == name {
			return x
		}
	}
	t.Fatalf("no tunnel %s in %+v", name, n.Tunnels)
	return ObservedTunnel{}
}

func TestLabASA_Interfaces(t *testing.T) {
	result := &InterrogateResult{}
	ciscoCollectOps(context.Background(), result, labASA(t, "asa_dmz_02"), map[string]interface{}{"os_name": "ASA"})
	if result.Network == nil {
		t.Fatal("no network observation")
	}
	outside := labIface(t, result.Network, "TenGigabitEthernet0/0")
	if got := labAddrs(outside); !reflect.DeepEqual(got, []string{"|10.61.2.23/24"}) {
		t.Errorf("outside addresses = %v", got)
	}
	if outside.MAC != "0a:ff:f0:18:d2:31" || outside.MTU == nil || *outside.MTU != 1500 {
		t.Errorf("outside MAC %q MTU %d", outside.MAC, outside.MTU)
	}
	users := labIface(t, result.Network, "TenGigabitEthernet0/1.230")
	if got := labAddrs(users); !reflect.DeepEqual(got, []string{"|10.71.230.1/24", "|2001:db8:61:230::1/64"}) {
		t.Errorf("users addresses = %v", got)
	}
	if users.UntaggedVLAN != 230 || users.Parent != "TenGigabitEthernet0/1" {
		t.Errorf("users VLAN %d parent %q", users.UntaggedVLAN, users.Parent)
	}
}

// A hardware ASA lists its backplane. The description is free text.
func TestLabASA_InterfaceLinesNotRead(t *testing.T) {
	ifaces := ciscoParseASAInterfaces("Interface Internal-Data0/0 \"\", is up, line protocol is up\n\tIP address 169.254.1.1, subnet mask 255.255.255.248\n" +
		"Interface GigabitEthernet0/0 \"outside\", is administratively down, line protocol is down\n\tDescription: VLAN identifier 99\n\tIP address 192.0.2.1, subnet mask 255.255.255.0\n")
	if len(ifaces) != 1 || ifaces[0].nameif != "outside" || ifaces[0].addr != "192.0.2.1/24" || ifaces[0].entry["admin_state"] != "down" {
		t.Errorf("interfaces = %+v", ifaces)
	}
}

func TestLabASA_VPNAndTLS(t *testing.T) {
	collect := func(device string) (*InterrogateResult, []ciscoCryptoConfig, []ciscoSSLConfig) {
		c := &ciscoSSHClient{osName: "ASA", host: "192.0.2.1"}
		result := &InterrogateResult{}
		crypto := c.getCryptoConfigs(context.Background(), result, labASA(t, device))
		return result, crypto, c.getSSLConfigs(context.Background(), result, labASA(t, device))
	}

	// Two crypto map entries: IKEv2 with PFS, and IKEv1.
	result, crypto, tls := collect("asa_dmz_01")
	e := labTunnel(t, result.Network, "OUTSIDE-MAP 10")
	if e.PeerIP != "10.61.2.12" || e.IKEVersion != 2 || e.PFSGroup != 19 || e.LocalIP != "10.61.2.13" || e.LocalInterface != "TenGigabitEthernet0/0" {
		t.Errorf("OUTSIDE-MAP 10 = %+v", e)
	}
	if want := []ObservedIPsecProposal{{Encryption: "AES-256-CBC", Integrity: "SHA256"}}; !reflect.DeepEqual(e.IPsecProposals, want) {
		t.Errorf("OUTSIDE-MAP 10 IPsec = %+v", e.IPsecProposals)
	}
	if want := []ObservedIKEProposal{{Encryption: "aes-256-cbc", Integrity: "hmac-sha256", Group: 19, LifetimeSeconds: 28800}}; !reflect.DeepEqual(e.IKEProposals, want) {
		t.Errorf("OUTSIDE-MAP 10 IKE = %+v", e.IKEProposals)
	}
	e = labTunnel(t, result.Network, "OUTSIDE-MAP 20")
	if want := []ObservedIPsecProposal{{Encryption: "AES-128-CBC", Integrity: "SHA1"}}; e.PeerIP != "10.61.2.11" || e.IKEVersion != 1 || !e.PresharedKeyPresent || !reflect.DeepEqual(e.IPsecProposals, want) {
		t.Errorf("OUTSIDE-MAP 20 = %+v", e)
	}
	if len(crypto) != 2 {
		t.Errorf("%d crypto rows, want the two crypto map entries", len(crypto))
	}
	// This ASA answers as a server with TLS 1.2 only, and connects as a client
	// with the defaults: the client line must not add to the server's.
	if w := webVPNRow(t, tls); w.IPAddress != "10.61.2.13" || w.Port != 443 || !slices.Contains(w.CipherList, "AES128-SHA") {
		t.Errorf("WebVPN listener = %+v", w)
	}

	// A virtual tunnel interface and a live IKEv2 association.
	result, crypto, tls = collect("asa_dmz_02")
	v := labTunnel(t, result.Network, "Tunnel1")
	if v.PeerIP != "10.61.2.22" || v.LocalIP != "10.61.2.23" || v.IKEVersion != 2 || v.LocalInterface != "Tunnel1" {
		t.Errorf("Tunnel1 = %+v", v)
	}
	if want := []ObservedIPsecProposal{{Encryption: "AES-256-CBC", Integrity: "SHA256"}}; !reflect.DeepEqual(v.IPsecProposals, want) {
		t.Errorf("Tunnel1 IPsec = %+v", v.IPsecProposals)
	}
	if len(v.IKEProposals) != 8 {
		t.Errorf("%d IKE proposals, want every combination of 2 ciphers, 2 hashes and 2 groups", len(v.IKEProposals))
	}
	for _, row := range crypto {
		if row.PeerAddress != "10.61.2.22" || row.KeySize != 256 && row.HashAlg != "SHA512" {
			t.Errorf("crypto row = %+v", row)
		}
		// `esp-sha-256-hmac` is ASA's spelling.
		if row.Protocol == "IPSec" && row.HashAlg != "SHA256" {
			t.Errorf("IPsec row %s hash = %q, want SHA256", row.Name, row.HashAlg)
		}
	}
	if w := webVPNRow(t, tls); w.IPAddress != "10.61.2.23" || !reflect.DeepEqual(w.TLSVersions, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}) {
		t.Errorf("WebVPN listener = %+v", w)
	}
	if len(result.Warnings) != 0 {
		t.Errorf("warnings = %+v", result.Warnings)
	}
}

func webVPNRow(t *testing.T, rows []ciscoSSLConfig) ciscoSSLConfig {
	t.Helper()
	for _, r := range rows {
		if r.Name == "WebVPN" {
			return r
		}
	}
	t.Fatalf("no WebVPN listener in %+v", rows)
	return ciscoSSLConfig{}
}

// "Start connections using TLSv1.2 …" is the ASA as a client.
func TestLabASA_ShowSSLReadsTheServerLine(t *testing.T) {
	c := &ciscoSSHClient{}
	rows := c.parseSSLOutput("Accept connections using SSLv3 or greater and negotiate to TLSv1.1 or greater\n" +
		"Start connections using TLSv1.3 and negotiate to TLSv1.3 or greater\n")
	if len(rows) != 1 || !reflect.DeepEqual(rows[0].TLSVersions, []string{"TLS 1.1", "TLS 1.2"}) {
		t.Errorf("rows = %+v", rows)
	}
}

// An ASA too old for a command says so in the result.
func TestLabASA_UnknownCommandIsAWarning(t *testing.T) {
	result := &InterrogateResult{}
	run := func(context.Context, string) (string, bool, error) { return ciscoInvalidInput, false, nil }
	(&ciscoSSHClient{osName: "ASA"}).collectASAVPN(context.Background(), result, run)
	if len(result.Warnings) != 4 {
		t.Errorf("warnings = %+v, want one per VPN command", result.Warnings)
	}
}

// The account must set a new password first: every command answers with the
// prompt, which used to be recorded as a device with nothing on it.
func TestCiscoSSH_PasswordChangeRequired(t *testing.T) {
	for name, prompt := range map[string]string{
		"first login": "\nThis is your first login. Please set a new password before proceeding.\nEnter old password: ",
		"admin reset": "\nYour password was reset by the administrator.\nPlease change your password before proceeding.\nEnter old password: ",
	} {
		t.Run(name, func(t *testing.T) {
			outputs := map[string]string{"show version": prompt}
			f := startFakeCisco(t, fakeCiscoConfig{password: fakeCiscoPW, startLevel: 15, outputs: outputs, userLevelResponses: outputs})
			result, err := interrogateFake(t, f, Credentials{Username: "netops", Password: fakeCiscoPW})
			if err == nil || !strings.Contains(err.Error(), "change its password") {
				t.Fatalf("err = %v, result = %+v; want the password change named", err, result)
			}
		})
	}
	if err := ciscoPasswordChange(labFixture(t, "cisco", "cisco_asa", "show_version.txt")); err != nil {
		t.Errorf("a real `show version` was taken for a password prompt: %v", err)
	}
}

func TestLabIOSXE_InterfaceAddresses(t *testing.T) {
	v4 := ciscoParseIfAddresses(labFixture(t, "cisco", "lab_iosxe_17_15", "csr_wan_01__show_ip_interface.txt"))
	if g := v4["GigabitEthernet3.121"]; g == nil || g.vrf != "GUEST" || !slices.Contains(g.addrs, "10.71.121.1/24") {
		t.Errorf("GigabitEthernet3.121 = %+v, want 10.71.121.1/24 in VRF GUEST", g)
	}
	if g := v4["GigabitEthernet3.120"]; g == nil || g.vrf != "" {
		t.Errorf("GigabitEthernet3.120 = %+v, want the global table", g)
	}
	v6 := ciscoParseIfAddresses(labFixture(t, "cisco", "lab_iosxe_17_15", "csr_wan_02__show_ipv6_interface.txt"))
	if l := v6["Loopback100"]; l == nil || !reflect.DeepEqual(l.addrs, []string{"2001:db8:61:22::1/64"}) {
		t.Errorf("Loopback100 = %+v", l)
	}
}

// An IKEv2 negotiation nobody has answered yet is not an association.
func TestLabIOSXE_HalfOpenIKEv2IsNotAnAssociation(t *testing.T) {
	c := &ciscoSSHClient{osName: "IOS-XE"}
	if rows := c.parseIKEv2SA(labFixture(t, "cisco", "lab_iosxe_17_15", "csr_wan_01__show_crypto_ikev2_sa__negotiating.txt")); len(rows) != 0 {
		t.Errorf("rows = %+v, want none", rows)
	}
}

// Every PAN-OS firewall reports ba:db:ee:fb:ad:xx for its logical interfaces.
// Taken as identities, they made the second firewall a conflict with the
// first, and none of its interfaces were recorded.
func TestLabPAN_FirewallsShareNoMAC(t *testing.T) {
	seen := map[string]string{}
	for _, device := range []string{"pa_edge_01", "pa_edge_02"} {
		network, err := panNetwork(labFixture(t, "paloalto", "lab_panos_11_1", device+"__show_interface_all.xml"), panSystemInfo{}, "")
		if err != nil {
			t.Fatal(err)
		}
		physical := 0
		for _, i := range network.Interfaces {
			if i.MAC == "" {
				continue
			}
			physical++
			if other, dup := seen[i.MAC]; dup {
				t.Errorf("%s %s has the MAC of %s: %s", device, i.Name, other, i.MAC)
			}
			seen[i.MAC] = device + " " + i.Name
		}
		if physical != 2 {
			t.Errorf("%s: %d interfaces with a MAC, want the two physical ones", device, physical)
		}
	}
}

// Group 0 beside an agreed cipher is an association whose group is unknown,
// not one that used "Group 0".
func TestLabIOSXE_IKEv2GroupZeroIsNotAGroup(t *testing.T) {
	c := &ciscoSSHClient{}
	got := c.parseIKEv2SA("1  192.0.2.1/500  192.0.2.2/500  none/none  READY\n" +
		"   Encr: AES-CBC, keysize: 256, PRF: SHA256, Hash: SHA256, DH Grp:0, Auth sign: PSK, Auth verify: PSK\n")
	if len(got) != 1 || got[0].CipherSuite == "" || got[0].DiffieGroup != "" {
		t.Errorf("associations = %+v, want one with a cipher and no group", got)
	}
}

// A route-based VPN is one tunnel, named after its interface. IOS-XE lists it
// twice, under a name of its own ("Tunnel1-head-0" 65536 and 65537).
func TestLabIOSXE_RouteBasedTunnel(t *testing.T) {
	c := &ciscoSSHClient{osName: "IOS-XE"}
	maps := c.parseCryptoMap(labFixture(t, "cisco", "lab_iosxe_17_15", "csr_wan_01__show_crypto_map.txt"))
	sources := ciscoParseTunnelSources(labFixture(t, "cisco", "lab_iosxe_17_15", "csr_wan_01__show_interfaces__tunnel.txt"))
	names := []string{}
	for _, tun := range ciscoTunnels(maps, nil, sources) {
		names = append(names, tun.Name)
		if tun.Name == "Tunnel1" && (tun.LocalInterface != "Tunnel1" ||
			tun.LocalIP != "10.61.2.12" || tun.PeerIP != "10.61.2.11" || tun.IKEVersion != 2 || tun.PFSGroup != 20) {
			t.Errorf("Tunnel1 = %+v", tun)
		}
	}
	if want := []string{"CMAP-WAN 10", "CMAP-WAN 20", "Tunnel1"}; !reflect.DeepEqual(names, want) {
		t.Errorf("tunnels = %q, want %q", names, want)
	}

	// A hub with two spokes behind one interface, and a template nobody has
	// dialled into yet.
	names = nil
	for _, tun := range ciscoTunnels(c.parseCryptoMap("Crypto Map IPv4 \"Tunnel0-head-0\" 65536 ipsec-isakmp\n"+
		"Crypto Map IPv4 \"Tunnel0-head-0\" 65537 ipsec-isakmp\n\tPeer = 192.0.2.1\n"+
		"Crypto Map IPv4 \"Tunnel0-head-0\" 65538 ipsec-isakmp\n\tPeer = 192.0.2.2\n"+
		"Crypto Map IPv4 \"Virtual-Template1-head-0\" 65536 ipsec-isakmp\n"), nil, nil) {
		names = append(names, tun.Name)
	}
	if want := []string{"Tunnel0 192.0.2.1", "Tunnel0 192.0.2.2", "Virtual-Template1"}; !reflect.DeepEqual(names, want) {
		t.Errorf("tunnels = %q, want %q", names, want)
	}
}

// Below level 15 an ASA calls every command invalid. That is the account, not
// the release, and the missing interfaces are said to be missing.
func TestLabASA_LowPrivilegeIsNotAnOldRelease(t *testing.T) {
	refuse := func(context.Context, string) (string, bool, error) { return ciscoInvalidInput, false, nil }
	reasons := func(result *InterrogateResult) map[string]WarningReason {
		c := &ciscoSSHClient{osName: "ASA", host: "192.0.2.1"}
		ciscoCollectASAInterfaces(context.Background(), result, refuse, &ciscoNetworkInputs{})
		c.getCryptoConfigs(context.Background(), result, refuse)
		out := map[string]WarningReason{}
		for _, w := range result.Warnings {
			out[w.Endpoint] = w.Reason
		}
		return out
	}
	low := &InterrogateResult{}
	low.warnAs(WarningPermissionDenied, "show curpriv", "", "")
	for name, tc := range map[string]struct {
		result *InterrogateResult
		want   WarningReason
	}{"level 1": {low, WarningPermissionDenied}, "level 15": {&InterrogateResult{}, WarningNotSupported}} {
		got := reasons(tc.result)
		for _, command := range []string{"show interface", "show running-config crypto map", "show crypto ikev1 sa detail"} {
			if got[command] != tc.want {
				t.Errorf("%s: %s = %q, want %q", name, command, got[command], tc.want)
			}
		}
	}
}
