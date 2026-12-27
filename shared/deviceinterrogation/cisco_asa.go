package deviceinterrogation

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The ASA commands.
//
// ASA software shares IOS's look and not its commands. `show interfaces`,
// `show crypto map` and `show webvpn` are not valid on it, and an invalid
// command is left unreported by design (ciscoRun), so an ASA used to be
// collected with no MAC, netmask, VLAN, network or configured VPN, and without
// a warning. These parsers were written against ASAv 9.20.
//
// ASA states its VPN and WebVPN configuration nowhere but in the running
// configuration, so five narrow sections of it are read. None can carry a
// secret: pre-shared keys live in `tunnel-group`, passwords in `username` and
// `aaa-server`, and no section below prints either. The first four hold
// algorithm names, peers and interface names; the last is filtered on the
// device to the lines naming an interface or a port.
const (
	ciscoASAInterfaceCommand = "show interface"
	ciscoASACryptoMapCommand = "show running-config crypto map"
	ciscoASAIPsecCommand     = "show running-config crypto ipsec"
	ciscoASAIKEv2Command     = "show running-config crypto ikev2"
	ciscoASAIKEv1Command     = "show running-config crypto ikev1"
	ciscoASAWebVPNCommand    = "show running-config webvpn | include ^ enable|^ port"
)

// ciscoASARun runs a command chosen for ASA. Unlike ciscoRun it reports a
// command this ASA does not know: the absence is a gap in the result.
func ciscoASARun(ctx context.Context, result *InterrogateResult, run ciscoRunner, command, effect string) (string, bool) {
	out, ok := ciscoRun(ctx, result, run, command, effect)
	if !ok || !ciscoInvalidInputRE.MatchString(out) {
		return out, ok
	}
	// Below level 15 an ASA answers a command it does have in the same words.
	if ciscoASAUnprivileged(result) {
		result.warnAs(WarningPermissionDenied, command, effect, "the account's privilege level does not allow the command")
	} else {
		result.warnAs(WarningNotSupported, command, effect, "this ASA release does not have the command")
	}
	return "", false
}

// ciscoASAUnprivileged reports whether ensurePrivilege left the account below
// level 15.
func ciscoASAUnprivileged(result *InterrogateResult) bool {
	return slices.ContainsFunc(result.Warnings, func(w CollectionWarning) bool {
		return w.Endpoint == "show curpriv" && w.Reason == WarningPermissionDenied
	})
}

// --- show interface -----------------------------------------------------------

// ciscoASAInterface is one interface of ASA's `show interface`.
type ciscoASAInterface struct {
	name   string // canonical
	nameif string // the name every other ASA command calls it by
	addr   string // host/len
	entry  map[string]interface{}
	detail *ciscoIfDetail

	// A virtual tunnel interface.
	tunnelSource string // nameif
	tunnelDest   string
	ipsecProfile string
}

var (
	ciscoASAIfHeaderRE  = regexp.MustCompile(`^Interface (\S+) "([^"]*)", is ([^,]+), line protocol is (\S+)`)
	ciscoASAIfMACRE     = regexp.MustCompile(`(?i)\bMAC address ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})`)
	ciscoASAIfMTURE     = regexp.MustCompile(`\bMTU (\d+)`)
	ciscoASAIfAddrRE    = regexp.MustCompile(`^IP address ([0-9.]+), subnet mask ([0-9.]+)`)
	ciscoASAIfVLANRE    = regexp.MustCompile(`^VLAN identifier (\d+)`)
	ciscoASAIfSpeedRE   = regexp.MustCompile(`Auto-Speed\((\d+) Mbps\)|(?:^|[\s,])(\d+) Mbps\)?$`)
	ciscoASATunSourceRE = regexp.MustCompile(`^Source interface: (\S+)`)
	ciscoASATunDestRE   = regexp.MustCompile(`^Destination IP address: (\S+)`)
	ciscoASATunProfRE   = regexp.MustCompile(`\bIPsec profile: (\S+)`)
)

// ciscoParseASAInterfaces reads ASA's `show interface`. The description line is
// free text and is not read. Internal interfaces (the appliance's own
// backplane) are left out.
func ciscoParseASAInterfaces(output string) []*ciscoASAInterface {
	var out []*ciscoASAInterface
	var cur *ciscoASAInterface
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		if m := ciscoASAIfHeaderRE.FindStringSubmatch(line); m != nil {
			cur = &ciscoASAInterface{name: ciscoCanonical(m[1]), nameif: m[2], detail: &ciscoIfDetail{}}
			cur.entry = map[string]interface{}{
				"name":        m[1],
				"admin_state": ciscoAdminState(m[3]),
				"state":       ciscoLinkState(m[4]),
			}
			if ciscoASAInternal(m[1]) {
				cur = nil
				continue
			}
			out = append(out, cur)
			continue
		}
		if cur == nil {
			continue
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(t), "description:") {
			continue
		}
		if m := ciscoASAIfMACRE.FindStringSubmatch(t); m != nil {
			if mac, err := canonicalMAC(m[1]); err == nil {
				cur.entry["mac"] = mac
			}
		}
		if m := ciscoASAIfMTURE.FindStringSubmatch(t); m != nil && cur.detail.mtu == 0 {
			cur.detail.mtu, _ = strconv.Atoi(m[1])
		}
		if m := ciscoASAIfAddrRE.FindStringSubmatch(t); m != nil {
			if a := ciscoAddrWithMask(m[1], m[2]); a != "" {
				cur.addr, cur.detail.addrCIDR, cur.detail.hasAddress = a, a, true
			}
		}
		if m := ciscoASAIfVLANRE.FindStringSubmatch(t); m != nil {
			cur.detail.dot1qVLAN, _ = strconv.Atoi(m[1])
		}
		if strings.Contains(t, "uplex") {
			if m := ciscoASAIfSpeedRE.FindStringSubmatch(t); m != nil {
				cur.detail.speedMbps, _ = strconv.ParseInt(m[1]+m[2], 10, 64)
			}
		}
		if m := ciscoASATunSourceRE.FindStringSubmatch(t); m != nil {
			cur.tunnelSource = m[1]
		}
		if m := ciscoASATunDestRE.FindStringSubmatch(t); m != nil {
			cur.tunnelDest, _ = ciscoAddrPort(m[1])
		}
		if m := ciscoASATunProfRE.FindStringSubmatch(t); m != nil {
			cur.ipsecProfile = m[1]
		}
	}
	return out
}

// ciscoASAInternal reports whether an interface is the appliance's own
// backplane (Internal-Data0/0, 169.254.1.1), which is not on anybody's network.
func ciscoASAInternal(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "internal-")
}

func ciscoAddrWithMask(addr, mask string) string {
	ip := net.ParseIP(mask).To4()
	if ip == nil {
		return ""
	}
	ones, bits := net.IPMask(ip).Size()
	if bits == 0 {
		return ""
	}
	return netAddressFromCIDR(addr + "/" + strconv.Itoa(ones))
}

// ciscoASANetworkInputs puts ASA's interfaces where the network projection
// reads the other platforms'. ipv6 is `show ipv6 interface`, which ASA keys by
// nameif.
func ciscoASANetworkInputs(in *ciscoNetworkInputs, ifaces []*ciscoASAInterface, ipv6 string) {
	in.asaDetails = map[string]*ciscoIfDetail{}
	byNameif := map[string]string{}
	for _, i := range ifaces {
		in.asaDetails[i.name] = i.detail
		in.merged = append(in.merged, i.entry)
		if i.nameif != "" {
			byNameif[i.nameif] = i.name
		}
	}
	in.asaIPv6 = map[string]*ciscoIfAddresses{}
	for name, addrs := range ciscoParseIfAddresses(ipv6) {
		if hw, ok := byNameif[name]; ok {
			in.asaIPv6[hw] = addrs
		}
	}
}

// ciscoCollectASAInterfaces reads the ASA's interface table.
func ciscoCollectASAInterfaces(ctx context.Context, result *InterrogateResult, run ciscoRunner, in *ciscoNetworkInputs) {
	const effect = "Interface state and speed not collected"
	out, ok := ciscoASARun(ctx, result, run, ciscoASAInterfaceCommand, effect)
	if !ok {
		return
	}
	ifaces := ciscoParseASAInterfaces(out)
	if len(ifaces) == 0 {
		return // the brief command is asked instead
	}
	ipv6, _ := ciscoASARun(ctx, result, run, ciscoIPv6InterfaceCommand, "IPv6 interface addresses not collected")
	ciscoASANetworkInputs(in, ifaces, ipv6)
}

// ciscoASASorted is the interfaces in name order.
func ciscoASASorted(ifaces map[string]*ciscoASAInterface) []*ciscoASAInterface {
	out := make([]*ciscoASAInterface, 0, len(ifaces))
	for _, i := range ifaces {
		out = append(out, i)
	}
	slices.SortFunc(out, func(a, b *ciscoASAInterface) int { return strings.Compare(a.name, b.name) })
	return out
}

// asaInterfaceTable is `show interface` for the VPN and TLS halves, read once.
func (c *ciscoSSHClient) asaInterfaceTable(ctx context.Context, result *InterrogateResult, run ciscoRunner) map[string]*ciscoASAInterface {
	if c.asaIfs == nil {
		c.asaIfs = map[string]*ciscoASAInterface{}
		// Not ciscoASARun: the interface collection has already reported it.
		if out, _, err := run(ctx, ciscoASAInterfaceCommand); err == nil {
			for _, i := range ciscoParseASAInterfaces(out) {
				if i.nameif != "" {
					c.asaIfs[i.nameif] = i
				}
			}
		}
	}
	return c.asaIfs
}

// --- the VPN configuration ------------------------------------------------------

// ciscoASAIKEPolicy is one `crypto ikev1|ikev2 policy`. An IKEv2 policy lists
// several of each algorithm; an IKEv1 policy one.
type ciscoASAIKEPolicy struct {
	encryption []string
	integrity  []string
	groups     []int
	lifetime   int
	auth       string
}

// ciscoASAIPsecSet is a named transform set, IPsec proposal or IPsec profile.
type ciscoASAIPsecSet struct {
	version    string
	transforms []ciscoTransform
}

type ciscoASAIPsecProfile struct {
	version string
	sets    []string
	pfs     string
}

// ciscoParseASAIPsec reads `show running-config crypto ipsec`.
func ciscoParseASAIPsec(output string) (map[string]ciscoASAIPsecSet, map[string]ciscoASAIPsecProfile) {
	sets, profiles := map[string]ciscoASAIPsecSet{}, map[string]ciscoASAIPsecProfile{}
	var encryption, integrity []string
	proposal, profile := "", ""
	flush := func() {
		if proposal != "" {
			s := ciscoASAIPsecSet{version: "IKEv2"}
			if len(integrity) == 0 {
				integrity = []string{""}
			}
			for _, e := range encryption {
				for _, i := range integrity {
					t := ciscoParseTransform("esp-" + e + " " + i)
					if t.Cipher != "" && !containsTransform(s.transforms, t) {
						s.transforms = append(s.transforms, t)
					}
				}
			}
			sets[proposal] = s
		}
		proposal, profile, encryption, integrity = "", "", nil, nil
	}
	for _, raw := range strings.Split(output, "\n") {
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		if f[0] == "crypto" {
			flush()
			switch {
			case len(f) > 5 && f[2] == "ikev1" && f[3] == "transform-set":
				// `… transform-set NAME mode transport` adds to a set already read.
				if t := ciscoParseTransform(strings.Join(f[5:], " ")); t.Cipher != "" || t.Hash != "" {
					sets[f[4]] = ciscoASAIPsecSet{version: "IKEv1", transforms: []ciscoTransform{t}}
				}
			case len(f) > 4 && f[2] == "ikev2" && f[3] == "ipsec-proposal":
				proposal = f[4]
			case len(f) > 3 && f[2] == "profile":
				profile = f[3]
				profiles[profile] = ciscoASAIPsecProfile{}
			}
			continue
		}
		switch {
		case proposal != "" && len(f) > 3 && f[0] == "protocol" && f[1] == "esp" && f[2] == "encryption":
			encryption = f[3:]
		case proposal != "" && len(f) > 3 && f[0] == "protocol" && f[1] == "esp" && f[2] == "integrity":
			integrity = nil
			for _, i := range f[3:] {
				integrity = append(integrity, "esp-"+i+"-hmac")
			}
		case profile != "" && f[0] == "set":
			p := profiles[profile]
			ciscoASASet(f[1:], &p.version, &p.sets, &p.pfs)
			profiles[profile] = p
		}
	}
	flush()
	return sets, profiles
}

func containsTransform(list []ciscoTransform, t ciscoTransform) bool {
	for _, x := range list {
		if x == t {
			return true
		}
	}
	return false
}

// ciscoASASet reads the words after `set` in a crypto map entry or an IPsec
// profile. A bare `set pfs` names no group: the default differs by release.
func ciscoASASet(f []string, version *string, sets *[]string, pfs *string) {
	switch {
	case len(f) > 2 && f[0] == "ikev1" && f[1] == "transform-set":
		*sets = append(*sets, f[2:]...)
		if *version == "" {
			*version = "IKEv1"
		}
	case len(f) > 2 && f[0] == "ikev2" && f[1] == "ipsec-proposal":
		// An entry with both offers both; IKEv2 is tried first.
		*sets = append(append([]string{}, f[2:]...), *sets...)
		*version = "IKEv2"
	case len(f) > 1 && f[0] == "pfs":
		*pfs = f[1]
	}
}

// ciscoParseASAIKEPolicies reads the policies of `show running-config crypto
// ikev1` or `… ikev2`.
func ciscoParseASAIKEPolicies(output string) []ciscoASAIKEPolicy {
	var out []ciscoASAIKEPolicy
	in := false
	for _, raw := range strings.Split(output, "\n") {
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		if f[0] == "crypto" {
			in = len(f) > 3 && f[2] == "policy"
			if in {
				out = append(out, ciscoASAIKEPolicy{})
			}
			continue
		}
		if !in || len(f) < 2 {
			continue
		}
		p := &out[len(out)-1]
		switch f[0] {
		case "encryption":
			for _, e := range f[1:] {
				if n := ciscoASAIKEEncryption(e); n != "" {
					p.encryption = append(p.encryption, n)
				}
			}
		case "integrity", "hash":
			for _, h := range f[1:] {
				if n := ciscoASAIKEIntegrity(h); n != "" {
					p.integrity = append(p.integrity, n)
				}
			}
		case "group":
			for _, g := range f[1:] {
				if n, err := strconv.Atoi(g); err == nil && n > 0 {
					p.groups = append(p.groups, n)
				}
			}
		case "lifetime":
			// "lifetime 86400" (IKEv1), "lifetime seconds 28800" (IKEv2).
			p.lifetime, _ = strconv.Atoi(f[len(f)-1])
		case "authentication":
			switch {
			case f[1] == "pre-share":
				p.auth = "preshared-keys"
			case strings.HasSuffix(f[1], "-sig"):
				p.auth = "rsa-signatures"
			}
		}
	}
	return out
}

// ciscoASAIKEEncryption is an ASA IKE cipher in the NetBox spelling the tunnel
// objects use.
func ciscoASAIKEEncryption(s string) string {
	switch s {
	case "3des":
		return "3des-cbc"
	case "des":
		return "des-cbc"
	case "aes":
		return "aes-128-cbc"
	case "aes-192", "aes-256":
		return s + "-cbc"
	case "aes-gcm":
		return "aes-128-gcm"
	case "aes-gcm-192", "aes-gcm-256":
		return "aes-" + strings.TrimPrefix(s, "aes-gcm-") + "-gcm"
	}
	return ""
}

func ciscoASAIKEIntegrity(s string) string {
	switch s {
	case "md5":
		return "hmac-md5"
	case "sha":
		return "hmac-sha1"
	case "sha256", "sha384", "sha512":
		return "hmac-" + s
	}
	return "" // "null", which an AEAD cipher uses
}

// ciscoASAIKEProposals is every combination the policies accept: a peer may
// pick any of them.
func ciscoASAIKEProposals(policies []ciscoASAIKEPolicy) []ObservedIKEProposal {
	var out []ObservedIKEProposal
	for _, p := range policies {
		integrity, groups := p.integrity, p.groups
		if len(integrity) == 0 {
			integrity = []string{""}
		}
		if len(groups) == 0 {
			groups = []int{0}
		}
		for _, e := range p.encryption {
			for _, i := range integrity {
				for _, g := range groups {
					out = append(out, ObservedIKEProposal{Encryption: e, Integrity: i, Group: g, LifetimeSeconds: p.lifetime})
				}
			}
		}
	}
	return out
}

// ciscoASAMapEntry is one sequence of a crypto map.
type ciscoASAMapEntry struct {
	name, seq, version, pfs, peer string
	sets                          []string
}

// ciscoParseASACryptoMap reads `show running-config crypto map`: the entries in
// order, and the interface (nameif) each map is applied to.
func ciscoParseASACryptoMap(output string) ([]*ciscoASAMapEntry, map[string]string) {
	var entries []*ciscoASAMapEntry
	byKey, applied := map[string]*ciscoASAMapEntry{}, map[string]string{}
	for _, raw := range strings.Split(output, "\n") {
		f := strings.Fields(raw)
		if len(f) < 5 || f[0] != "crypto" || f[1] != "map" {
			continue
		}
		if f[3] == "interface" {
			if applied[f[2]] == "" {
				applied[f[2]] = f[4]
			}
			continue
		}
		if !isASCIIDigitString(f[3]) {
			continue
		}
		key := f[2] + " " + f[3]
		e := byKey[key]
		if e == nil {
			e = &ciscoASAMapEntry{name: f[2], seq: f[3]}
			byKey[key] = e
			entries = append(entries, e)
		}
		if f[4] != "set" {
			continue
		}
		if len(f) > 6 && f[5] == "peer" {
			// The first is the peer in use; the rest are its backups.
			e.peer, _ = ciscoAddrPort(f[6])
			continue
		}
		ciscoASASet(f[5:], &e.version, &e.sets, &e.pfs)
	}
	return entries, applied
}

// collectASAVPN reads the ASA's configured VPNs: the crypto map entries and the
// virtual tunnel interfaces, as crypto configurations and as tunnel objects.
func (c *ciscoSSHClient) collectASAVPN(ctx context.Context, result *InterrogateResult, run ciscoRunner) []ciscoCryptoConfig {
	const effect = "Configured VPN tunnels not collected"
	mapOut, _ := ciscoASARun(ctx, result, run, ciscoASACryptoMapCommand, effect)
	ipsecOut, _ := ciscoASARun(ctx, result, run, ciscoASAIPsecCommand, "IPsec proposals of the configured VPN tunnels not collected")
	ikev2Out, _ := ciscoASARun(ctx, result, run, ciscoASAIKEv2Command, "IKEv2 policies not collected")
	ikev1Out, _ := ciscoASARun(ctx, result, run, ciscoASAIKEv1Command, "IKEv1 policies not collected")
	ifaces := c.asaInterfaceTable(ctx, result, run)

	sets, profiles := ciscoParseASAIPsec(ipsecOut)
	policies := map[string][]ciscoASAIKEPolicy{
		"IKEv1": ciscoParseASAIKEPolicies(ikev1Out),
		"IKEv2": ciscoParseASAIKEPolicies(ikev2Out),
	}
	var configs []ciscoCryptoConfig
	var tunnels []ObservedTunnel
	add := func(name, tunnelName, seq, iface, localIP, peer, version, pfs string, setNames []string) {
		cfg := ciscoCryptoConfig{
			Type: "crypto_map", Protocol: "IPSec", Name: name, Interface: iface,
			LocalAddress: localIP, PeerAddress: peer, IKEVersion: version, PFSGroup: pfs,
			Port: ciscoVPNPort(false, 0), Metadata: map[string]interface{}{},
		}
		if seq != "" {
			cfg.Metadata["sequence"] = seq
		}
		for _, s := range setNames {
			for _, t := range sets[s].transforms {
				if !containsTransform(cfg.Offered, t) {
					cfg.Offered = append(cfg.Offered, t)
				}
			}
		}
		if len(cfg.Offered) == 0 && peer == "" {
			return // a remote-access (dynamic) entry: nothing here describes it
		}
		if len(cfg.Offered) > 0 {
			cfg.CipherSuite, cfg.KeySize, cfg.HashAlg = cfg.Offered[0].Cipher, cfg.Offered[0].Bits, cfg.Offered[0].Hash
		}
		configs = append(configs, cfg)

		t := ObservedTunnel{
			Name: tunnelName, Encapsulation: "ipsec-tunnel", LocalInterface: iface,
			LocalIP: localIP, PeerIP: peer, IKEProposals: ciscoASAIKEProposals(policies[version]),
		}
		switch version {
		case "IKEv1":
			t.IKEVersion = 1
			for _, p := range policies[version] {
				if t.AuthenticationMethod == "" {
					t.AuthenticationMethod = p.auth
				}
			}
			t.PresharedKeyPresent = t.AuthenticationMethod == "preshared-keys"
		case "IKEv2":
			t.IKEVersion = 2
		}
		for _, o := range cfg.Offered {
			t.IPsecProposals = append(t.IPsecProposals, ObservedIPsecProposal{Encryption: o.Cipher, Integrity: o.Hash})
		}
		if ids := ikeGroupIDs(pfs); len(ids) > 0 {
			t.PFSGroup = ids[0]
		}
		tunnels = append(tunnels, t)
	}

	entries, applied := ciscoParseASACryptoMap(mapOut)
	for _, e := range entries {
		iface, localIP := applied[e.name], ""
		if i := ifaces[iface]; i != nil {
			iface, localIP = i.name, hostOf(i.addr)
		}
		add(e.name, e.name+" "+e.seq, e.seq, iface, localIP, e.peer, e.version, e.pfs, e.sets)
	}
	for _, i := range ciscoASASorted(ifaces) {
		if i.ipsecProfile == "" {
			continue
		}
		localIP := ""
		if s := ifaces[i.tunnelSource]; s != nil {
			localIP = hostOf(s.addr)
		}
		p := profiles[i.ipsecProfile]
		add(i.name, i.name, "", i.name, localIP, i.tunnelDest, p.version, p.pfs, p.sets)
	}
	result.addTunnels(tunnels, "cisco", ciscoASACryptoMapCommand)
	return configs
}

// --- WebVPN ----------------------------------------------------------------------

var (
	ciscoASAWebVPNEnableRE = regexp.MustCompile(`^ enable (\S+)`)
	ciscoASAWebVPNPortRE   = regexp.MustCompile(`^ port (\d+)`)
	// ciscoASAAcceptRE is `show ssl`'s statement about the ASA as a server. Its
	// next line, "Start connections using …", is the ASA as a client.
	ciscoASAAcceptRE = regexp.MustCompile(`(?i)^Accept connections using .* and negotiate to (TLSv1(?:\.[0-3])?) or greater`)
)

// ciscoTLSVersionsFrom is the versions "<minimum> or greater" certainly
// includes. TLS 1.3 is listed only when it is the minimum: whether "greater"
// reaches it depends on the release.
func ciscoTLSVersionsFrom(minimum string) []string {
	lo := tlsVersionRank(minimum)
	if lo < 0 {
		return nil
	}
	return tlsVersionsBetween(lo, max(lo, tlsRank12))
}

// asaWebVPNListeners is one TLS listener per interface WebVPN (AnyConnect,
// Secure Client) is enabled on, at that interface's own address, with the
// versions and ciphers the SSL settings give every listener.
func (c *ciscoSSHClient) asaWebVPNListeners(ctx context.Context, result *InterrogateResult, run ciscoRunner, settings, cipherLines []ciscoSSLConfig) []ciscoSSLConfig {
	out, ok := ciscoASARun(ctx, result, run, ciscoASAWebVPNCommand, "WebVPN settings not collected")
	if !ok {
		return nil
	}
	port := 443
	var names []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r ")
		if m := ciscoASAWebVPNEnableRE.FindStringSubmatch(line); m != nil {
			names = append(names, m[1])
		} else if m := ciscoASAWebVPNPortRE.FindStringSubmatch(line); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n < 65536 {
				port = n
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	ifaces := c.asaInterfaceTable(ctx, result, run)
	var configs []ciscoSSLConfig
	for _, name := range names {
		cfg := ciscoSSLConfig{
			Name: "WebVPN", Protocol: "TLS", Port: port,
			Metadata: map[string]interface{}{"service": "WebVPN", "interface": name},
		}
		if i := ifaces[name]; i != nil {
			if a, err := netip.ParseAddr(hostOf(i.addr)); err == nil {
				cfg.IPAddress = a.String()
			}
		}
		for _, s := range settings {
			for _, v := range s.TLSVersions {
				cfg.TLSVersions = ciscoAppendUnique(cfg.TLSVersions, v)
			}
		}
		for _, l := range cipherLines {
			if len(l.TLSVersions) == 1 && slices.Contains(cfg.TLSVersions, l.TLSVersions[0]) {
				for _, s := range l.CipherList {
					cfg.CipherList = ciscoAppendUnique(cfg.CipherList, s)
				}
			}
		}
		configs = append(configs, cfg)
	}
	return configs
}
