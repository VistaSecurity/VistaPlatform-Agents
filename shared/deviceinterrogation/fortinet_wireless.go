package deviceinterrogation

import "strings"

// A FortiGate's wireless networks: `cmdb/wireless-controller/vap`, one entry
// per virtual access point, whether a FortiWiFi's own radio or managed FortiAPs
// broadcast it. The entry's name is also the name of the interface its clients
// arrive on (`system/interface`, type vap-switch).
//
// The object holds the network's keys (`passphrase`, `sae-password`, `key`), so
// it is decoded into a struct with no field that can keep one: fortinetKeySet
// decodes to a bool.
const fortinetVAPPath = "/api/v2/cmdb/wireless-controller/vap"

type fortinetVAP struct {
	Name        string         `json:"name"`
	SSID        string         `json:"ssid"`
	Security    string         `json:"security"`
	Encrypt     string         `json:"encrypt"`
	VLANID      fortiInt       `json:"vlanid"`
	VDOM        string         `json:"vdom"`
	Passphrase  fortinetKeySet `json:"passphrase"`
	SAEPassword fortinetKeySet `json:"sae-password"`
}

// fortinetKeySet is whether a secret field holds anything. The value is
// dropped as it is decoded.
type fortinetKeySet bool

func (k *fortinetKeySet) UnmarshalJSON(b []byte) error {
	v := strings.Trim(strings.TrimSpace(string(b)), `"`)
	*k = fortinetKeySet(v != "" && v != "null")
	return nil
}

// fortinetWirelessAuth maps a VAP's `security` onto the inventory's
// authentication types by the words in it, because the list of values grows
// with each FortiOS release (wpa2-only-personal, wpa3-sae-transition,
// wpa-personal+captive-portal). A mode it does not know, and one the inventory
// has no word for (`owe`, which encrypts without authenticating), is "": not
// stated, which is never read as open or as safe.
func fortinetWirelessAuth(security string) string {
	s := strings.ToLower(strings.TrimSpace(security))
	switch {
	case strings.Contains(s, "enterprise"):
		return "wpa-enterprise"
	case strings.Contains(s, "personal"), strings.Contains(s, "sae"):
		return "wpa-personal"
	case strings.HasPrefix(s, "wep"):
		return "wep"
	case s == "open", s == "captive-portal":
		return "open"
	}
	return ""
}

// fortinetWirelessCipher maps `encrypt`, which FortiOS applies to the WPA modes
// only and reports whatever the mode is.
func fortinetWirelessCipher(auth, encrypt string) string {
	if auth != "wpa-personal" && auth != "wpa-enterprise" {
		return ""
	}
	switch strings.ToUpper(strings.TrimSpace(encrypt)) {
	case "AES":
		return "aes"
	case "TKIP":
		return "tkip"
	case "TKIP-AES":
		return "auto"
	}
	return ""
}

// addFortinetWireless records the VAPs and marks the interface that serves
// each. A VAP whose interface was not listed is still a network the device
// configures; it only has no interface to hang on.
func (n *vendorNetwork) addFortinetWireless(vaps []map[string]interface{}) {
	byName := make(map[string]int, len(n.Interfaces))
	for i, ifc := range n.Interfaces {
		byName[strings.ToLower(ifc.Name)] = i
	}
	seen := map[ObservedWirelessLAN]bool{}
	for _, raw := range vaps {
		v, ok := fortinetDecode[fortinetVAP](raw)
		if !ok || strings.TrimSpace(v.SSID) == "" {
			continue
		}
		lan := ObservedWirelessLAN{SSID: v.SSID, AuthType: fortinetWirelessAuth(v.Security)}
		lan.AuthCipher = fortinetWirelessCipher(lan.AuthType, v.Encrypt)
		lan.PSKPresent = lan.AuthType == "wpa-personal" && bool(v.Passphrase || v.SAEPassword)
		if vid := int(v.VLANID); vid >= 1 && vid <= 4094 {
			lan.VLAN = vid
		}
		if !seen[lan] {
			seen[lan] = true
			n.WirelessLANs = append(n.WirelessLANs, lan)
		}
		if i, ok := byName[strings.ToLower(strings.TrimSpace(v.Name))]; ok {
			n.Interfaces[i].SSIDs = append(n.Interfaces[i].SSIDs, v.SSID)
		}
	}
}
