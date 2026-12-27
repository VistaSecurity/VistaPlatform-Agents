package deviceinterrogation

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestFortinetWireless(t *testing.T) {
	const psk, sae = "PlantedPassphrase1", "PlantedSaePassword2"
	vaps := []map[string]interface{}{
		{"name": "corp", "ssid": "Corp", "security": "wpa2-only-enterprise", "encrypt": "AES", "passphrase": "", "vlanid": 20},
		{"name": "home", "ssid": "Home", "security": "wpa-personal", "encrypt": "TKIP-AES", "passphrase": "ENC " + psk, "vlanid": 0},
		{"name": "new", "ssid": "New", "security": "wpa3-sae", "encrypt": "AES", "sae-password": "ENC " + sae},
		{"name": "guest", "ssid": "Guest", "security": "open", "encrypt": "AES"},
		{"name": "owe", "ssid": "Enhanced", "security": "owe", "encrypt": "AES"},
		{"name": "future", "ssid": "Future", "security": "wpa9-something", "encrypt": "AES"},
		{"name": "nossid", "ssid": "", "security": "open"},
		// The same network on a second VAP is one network, served twice.
		{"name": "guest2", "ssid": "Guest", "security": "open", "encrypt": "AES"},
	}
	n := &vendorNetwork{NameFamily: "fortinet", Interfaces: []netIface{{Name: "corp"}, {Name: "guest"}, {Name: "guest2"}, {Name: "wan"}}}
	n.addFortinetWireless(vaps)
	want := []ObservedWirelessLAN{
		{SSID: "Corp", AuthType: "wpa-enterprise", AuthCipher: "aes", VLAN: 20},
		{SSID: "Home", AuthType: "wpa-personal", AuthCipher: "auto", PSKPresent: true},
		{SSID: "New", AuthType: "wpa-personal", AuthCipher: "aes", PSKPresent: true},
		{SSID: "Guest", AuthType: "open"},
		{SSID: "Enhanced"},
		{SSID: "Future"},
	}
	if !reflect.DeepEqual(n.WirelessLANs, want) {
		t.Errorf("wireless networks\n got %+v\nwant %+v", n.WirelessLANs, want)
	}
	r := &InterrogateResult{}
	r.setNetwork(n, "test")
	serving := map[string]string{}
	for _, ifc := range r.Network.Interfaces {
		serving[ifc.Name] = ifc.RFRole + ":" + strings.Join(ifc.SSIDs, ",")
	}
	if w := map[string]string{"corp": "ap:Corp", "guest": "ap:Guest", "guest2": "ap:Guest", "wan": ":"}; !reflect.DeepEqual(serving, w) {
		t.Errorf("serving = %v, want %v", serving, w)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), psk) || strings.Contains(string(b), sae) || !strings.Contains(string(b), "Home") {
		t.Errorf("a key reached the result, or the result is empty: %s", b)
	}
}
