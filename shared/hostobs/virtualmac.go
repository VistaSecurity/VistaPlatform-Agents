package hostobs

import "strings"

// Virtual-router MACs: the addresses a first-hop-redundancy protocol puts on
// the wire for a FLOATING address, which move between routers with it.
//
// A MAC is treated everywhere in this platform as a stable identifier of one
// physical thing (ADR-0002 D3 ranks `mac_address` above every name and address
// kind, and the unique index of DATA_MODEL §2 lets it belong to one asset).
// These ranges break that premise by design: the MAC belongs to the ROLE
// ("active router for VRRP group 7"), not to whichever chassis currently holds
// it, and it moves at failover. Keying a node on one would make the standby
// router "become" the active one at every failover — the same rotating-key
// failure a locally-administered MAC produces, so it is handled the same way:
// not an identifier, kept as an attribute.
//
// The table is by protocol, with the source each prefix is taken from:
//
//   - VRRP, IPv4 — RFC 5798 §7.3: "The virtual router MAC address associated
//     with a virtual router is an IEEE 802 MAC Address in the following format:
//     IPv4 case: 00-00-5E-00-01-{VRID}". Also what keepalived puts on its
//     `use_vmac` interface, and what OpenBSD/FreeBSD CARP uses (carp(4):
//     "00:00:5e:00:01:<vhid>").
//   - VRRP, IPv6 — RFC 5798 §7.3: "IPv6 case: 00-00-5E-00-02-{VRID}".
//   - HSRP version 1 — RFC 2281 §5.1: "the virtual MAC address is
//     00-00-0C-07-AC-{group}", from Cisco's OUI 00-00-0C.
//   - HSRP version 2 — Cisco IOS "Configuring HSRP", HSRP Version 2 Design:
//     the virtual MAC range is 0000.0C9F.F000 through 0000.0C9F.FFFF (the low
//     twelve bits carry the group number).
//   - GLBP — Cisco IOS "Configuring GLBP": virtual forwarder MACs are
//     0007.b400.XXYY, where XX is the group and YY the forwarder number.
//   - FortiGate FGCP — FortiOS Administration Guide, "Cluster virtual MAC
//     addresses": 00-09-0f-09-{group id}-{virtual cluster + interface index}.
//     Every interface of a cluster reports one, and the group id is 0 unless
//     somebody set it, so two clusters left at the default have the SAME
//     addresses and would be one device.
//   - Palo Alto HA — PAN-OS Administrator's Guide, "Floating IP Address and
//     Virtual MAC Address": 00-1B-17-00-{group id}-{interface id}, shared by
//     two pairs with one group id. The PA-3200, PA-5200 and PA-7000 series use
//     B4-0C-25 instead, whose other addresses are ordinary ones, so those are
//     not recognised here.
//   - Software adapters — a VPN client's or a desktop hypervisor's own adapter
//     has one fixed address wherever it is installed, so two laptops with
//     AnyConnect would be one device. The list is the globally administered
//     part of the "MAC addresses excluded by default" of Trust Protection
//     Foundation's agent; the others on it are locally administered, which
//     [MACLocallyAdministered] already covers.
//
// What is deliberately NOT here: MetalLB L2, kube-vip and Windows NLB unicast
// mode announce the floating address from the NODE's real NIC, so nothing about
// the MAC says it is floating — that case is caught downstream, by the
// identification engine's floating-address rule, where the MAC resolving to one
// asset and the address to another IS the signal.
var virtualMACPrefixes = []struct {
	prefix   string // of a NormalizeMAC-rendered address
	protocol string
}{
	{"00:00:5e:00:01:", "vrrp"},  // RFC 5798 §7.3 (IPv4); CARP; keepalived
	{"00:00:5e:00:02:", "vrrp6"}, // RFC 5798 §7.3 (IPv6)
	{"00:00:0c:07:ac:", "hsrp"},  // RFC 2281 §5.1
	{"00:00:0c:9f:f", "hsrp2"},   // Cisco HSRPv2: 0000.0c9f.f000–0000.0c9f.ffff
	{"00:07:b4:", "glbp"},        // Cisco GLBP: 0007.b400.xxyy
	{"00:09:0f:09:", "fgcp"},     // FortiGate HA cluster
	{"00:1b:17:00:", "pan-ha"},   // Palo Alto HA pair
	// The same address on every computer with the software.
	{"00:05:9a:3c:78:00", "vpn-client"}, // Cisco VPN Client
	{"00:05:9a:3c:7a:00", "vpn-client"}, // Cisco AnyConnect
	{"00:50:56:c0:00:0", "vm-host"},     // VMware Workstation VMnet1–VMnet8
	{"00:1c:42:00:00:08", "vm-host"},    // Parallels shared network
	{"00:1c:42:00:00:09", "vm-host"},    // Parallels host-only network
}

// VirtualMACProtocol reports whether a MAC is a first-hop-redundancy virtual
// router address, and which protocol's. The MAC may be in any spelling
// [NormalizeMAC] accepts. An unrecognised or unusable address answers ("",
// false).
//
// Exported because the CONSUMER must apply it, not only the producer: an older
// sensor binary sends observations that predate [HostObservation.MACVirtual],
// and the rule has to hold for those too.
func VirtualMACProtocol(mac string) (string, bool) {
	m := NormalizeMAC(mac)
	if m == "" {
		return "", false
	}
	for _, v := range virtualMACPrefixes {
		if strings.HasPrefix(m, v.prefix) {
			return v.protocol, true
		}
	}
	return "", false
}
