package deviceinterrogation

import (
	"net/netip"
	"regexp"
	"strings"
)

// The rest of a Cisco interface's addresses: its VRF, its secondary IPv4
// addresses and its IPv6 addresses.
//
// `show interfaces` prints one address per interface and says nothing about a
// VRF, so an address in a guest or management VRF was filed in the global
// table (where it is an identity claim), and secondary and IPv6 addresses were
// not reported at all. Two more commands carry them, asked of IOS and IOS-XE
// only, the platforms whose output these parsers were written against:
//
//   - `show ip interface`: `Internet address is`, `Secondary address` and
//     `VPN Routing/Forwarding "<name>"`.
//   - `show ipv6 interface`: the lines under `Global unicast address(es):`
//     and the same VRF line. Link-local addresses are not reported: every
//     interface has one and none names a network.
//
// Every other line is ignored, `Description:` included: it is free text.
const (
	ciscoIPInterfaceCommand   = "show ip interface"
	ciscoIPv6InterfaceCommand = "show ipv6 interface"
)

// ciscoIfAddresses is what the two commands say about one interface.
type ciscoIfAddresses struct {
	vrf   string
	addrs []string // "host/len", the primary first
}

var (
	ciscoSecondaryAddrRE = regexp.MustCompile(`(?i)^Secondary address (\S+)`)
	ciscoIfVRFRE         = regexp.MustCompile(`^VPN Routing/Forwarding "([^"]*)"`)
	ciscoIPv6HeaderRE    = regexp.MustCompile(`(?i)^Global unicast address\(es\):`)
	ciscoIPv6AddrRE      = regexp.MustCompile(`(?i)^([0-9a-f:]+), subnet is [0-9a-f:]+/(\d+)`)
)

// ciscoAddsPerInterfaceAddresses reports whether the platform is asked the two
// commands above.
func ciscoAddsPerInterfaceAddresses(osName string) bool {
	return osName == "IOS" || osName == "IOS-XE"
}

// ciscoParseIfAddresses reads `show ip interface` or `show ipv6 interface`,
// keyed by canonical interface name.
func ciscoParseIfAddresses(output string) map[string]*ciscoIfAddresses {
	out := map[string]*ciscoIfAddresses{}
	var cur *ciscoIfAddresses
	inGlobal := false
	add := func(v string) {
		if a := netAddressFromCIDR(v); a != "" {
			cur.addrs = ciscoAppendUnique(cur.addrs, a)
		}
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if m := ciscoInterfaceHeaderRE.FindStringSubmatch(line); m != nil {
			cur, inGlobal = &ciscoIfAddresses{}, false
			out[ciscoCanonical(m[1])] = cur
			continue
		}
		if cur == nil {
			continue
		}
		t := strings.TrimSpace(line)
		if ciscoIPv6HeaderRE.MatchString(t) {
			inGlobal = true
			continue
		}
		if inGlobal {
			if m := ciscoIPv6AddrRE.FindStringSubmatch(t); m != nil {
				if a, err := netip.ParseAddr(m[1]); err == nil && !a.IsLinkLocalUnicast() {
					add(a.String() + "/" + m[2])
				}
				continue
			}
			inGlobal = false
		}
		if m := ciscoInterfaceAddrRE.FindStringSubmatch(t); m != nil {
			add(m[1])
		} else if m := ciscoSecondaryAddrRE.FindStringSubmatch(t); m != nil {
			add(m[1])
		} else if m := ciscoIfVRFRE.FindStringSubmatch(t); m != nil {
			cur.vrf = strings.TrimSpace(m[1])
		}
	}
	return out
}

// ciscoAddIfAddresses adds the addresses extra names to ifc and puts every
// address of the interface in its VRF: on IOS a VRF is a property of the
// interface, so it covers the address `show interfaces` already gave.
func ciscoAddIfAddresses(ifc *netIface, extras ...*ciscoIfAddresses) {
	have := map[string]bool{}
	for _, a := range ifc.Addresses {
		have[hostOf(a.Address)] = true
	}
	vrf := ""
	for _, e := range extras {
		if e == nil {
			continue
		}
		if vrf == "" {
			vrf = e.vrf
		}
		for _, a := range e.addrs {
			if !have[hostOf(a)] {
				have[hostOf(a)] = true
				ifc.Addresses = append(ifc.Addresses, netAddr{Address: a})
			}
		}
	}
	if vrf == "" {
		return
	}
	for i := range ifc.Addresses {
		ifc.Addresses[i].VRF = vrf
	}
}
