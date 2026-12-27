package deviceinterrogation

import (
	"context"
	"fmt"
	"strings"
)

// TLS decryption and TLS service posture.
//
// PAN-OS keeps decryption in its own profiles and its own rulebase, and the
// firewall's own TLS services (GlobalProtect, the management interface, the
// authentication portal) in SSL/TLS service profiles. The collector used to
// read `network/profiles/ssl-decrypt` and an <ssl> element of the SECURITY
// rules, neither of which exists on a real PAN-OS: every firewall reported no
// decryption, and no warning. These reads were written against PAN-OS 11.1.
//
// A profile states only what differs from its defaults. What it does not state
// is left unstated here.
const (
	panDecryptProfileXPath       = "/config/devices/entry/vsys/entry/profiles/decryption"
	panSharedDecryptProfileXPath = "/config/shared/profiles/decryption"
	panDecryptRulesXPath         = "/config/devices/entry/vsys/entry/rulebase/decryption/rules"
	panForwardTrustXPath         = "/config/shared/ssl-decrypt"
	panTLSServiceXPath           = "/config/devices/entry/vsys/entry/ssl-tls-service-profile"
	panSharedTLSServiceXPath     = "/config/shared/ssl-tls-service-profile"
)

// panTLSSettings is the version range and the algorithm switches of either
// kind of profile. A switch absent from the config has its default.
type panTLSSettings struct {
	Min  string `xml:"min-version"`
	Max  string `xml:"max-version"`
	DES3 string `xml:"enc-algo-3des"`
	RC4  string `xml:"enc-algo-rc4"`
	SHA1 string `xml:"auth-algo-sha1"`
	RSA  string `xml:"keyxchg-algo-rsa"`
}

type panDecryptProfile struct {
	Name     string         `xml:"name,attr"`
	Settings panTLSSettings `xml:"ssl-protocol-settings"`
}

type panDecryptProfiles struct {
	Entry []panDecryptProfile `xml:"entry"`
}

type panTLSServiceProfile struct {
	Name     string         `xml:"name,attr"`
	Settings panTLSSettings `xml:"protocol-settings"`
	// Certificate is the certificate's name in the store, never its content.
	Certificate string `xml:"certificate"`
}

type panTLSServiceProfiles struct {
	Entry []panTLSServiceProfile `xml:"entry"`
}

type panDecryptRules struct {
	Entry []panDecryptRule `xml:"entry"`
}

type panDecryptRule struct {
	Name     string    `xml:"name,attr"`
	Action   string    `xml:"action"`
	Profile  string    `xml:"profile"`
	Disabled string    `xml:"disabled"`
	Forward  *struct{} `xml:"type>ssl-forward-proxy"`
	Inbound  *struct{} `xml:"type>ssl-inbound-inspection"`
}

// decrypts reports whether the rule is in force and decrypts TLS.
func (r panDecryptRule) decrypts() bool {
	return r.Disabled != "yes" && strings.HasPrefix(r.Action, "decrypt") && (r.Forward != nil || r.Inbound != nil)
}

type panForwardTrust struct {
	RSA   string `xml:"forward-trust-certificate>rsa"`
	ECDSA string `xml:"forward-trust-certificate>ecdsa"`
}

// tlsVersionRanks orders the versions a "minimum" or "maximum" setting bounds.
var tlsVersionRanks = []struct {
	rank    int
	version string
}{{0, "SSL 3.0"}, {1, "TLS 1.0"}, {2, "TLS 1.1"}, {3, "TLS 1.2"}, {4, "TLS 1.3"}}

const tlsRank12 = 3

// tlsVersionRank reads a vendor's keyword for one version, or -1.
func tlsVersionRank(keyword string) int {
	switch strings.ToLower(strings.TrimSpace(keyword)) {
	case "sslv3":
		return 0
	case "tls1-0", "tlsv1", "tlsv1.0":
		return 1
	case "tls1-1", "tlsv1.1":
		return 2
	case "tls1-2", "tlsv1.2":
		return tlsRank12
	case "tls1-3", "tlsv1.3":
		return 4
	}
	return -1
}

// tlsVersionsBetween is every version from lo to hi.
func tlsVersionsBetween(lo, hi int) []string {
	var out []string
	for _, v := range tlsVersionRanks {
		if v.rank >= lo && v.rank <= hi {
			out = append(out, v.version)
		}
	}
	return out
}

// versions is the range the profile allows, or nil when it does not state its
// minimum: the default differs by release. "max", also the default maximum,
// reaches TLS 1.3 only on releases that have it, so TLS 1.3 is listed only
// when the profile names it.
func (s panTLSSettings) versions() []string {
	lo, hi := tlsVersionRank(s.Min), tlsVersionRank(s.Max)
	if lo < 0 {
		return nil
	}
	if hi < 0 {
		if m := strings.TrimSpace(s.Max); m != "" && m != "max" {
			return nil
		}
		hi = max(lo, tlsRank12)
	}
	return tlsVersionsBetween(lo, hi)
}

// weakSuites is the suites the profile turns on by name. Both ciphers are off
// unless configured; the RSA key exchange and SHA-1 they pair with are on
// unless configured off.
func (s panTLSSettings) weakSuites() []string {
	if s.RSA == "no" || s.SHA1 == "no" {
		return nil
	}
	var out []string
	if s.DES3 == "yes" {
		out = append(out, "DES-CBC3-SHA")
	}
	if s.RC4 == "yes" {
		out = append(out, "RC4-SHA")
	}
	return out
}

func (s panTLSSettings) asset(metadata map[string]interface{}) CryptoAsset {
	// No hostname: a profile's name is a label, and a DNS-valid label is not
	// a host. The row belongs to the interrogated firewall.
	a := CryptoAsset{
		Protocol: "TLS", Port: 443, AssetType: "firewall",
		TLSVersions: s.versions(), SupportedCiphers: s.weakSuites(), Metadata: metadata,
	}
	if len(a.TLSVersions) > 0 {
		a.ProtocolVersion = strPtr(a.TLSVersions[0])
	}
	return a
}

// panConfigElements reads the config at each xpath and returns every element
// called name. A read that fails is a warning.
func panConfigElements[T any](ctx context.Context, c *panClient, result *InterrogateResult, name, what string, xpaths ...string) []T {
	var out []T
	for _, xpath := range xpaths {
		body, err := c.panConfigGet(ctx, xpath, what)
		if err != nil {
			result.warn(xpath, err, what+" not collected")
			continue
		}
		found, err := panFindElements[T](body, name)
		if err != nil {
			result.warnAs(WarningParseError, xpath, what+" not collected", err.Error())
			continue
		}
		out = append(out, found...)
	}
	return out
}

// panRuleLabel is the rules a profile serves, in one bounded label.
func panRuleLabel(names []string) string {
	const shown = 3
	if len(names) > shown {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
	}
	return strings.Join(names, ", ")
}

// collectPanTLS files one TLS configuration per decryption profile, with the
// decryption rules that use it; one per decrypting rule that names no profile;
// and one per SSL/TLS service profile.
func (c *panClient) collectPanTLS(ctx context.Context, result *InterrogateResult) {
	profiles := panConfigElements[panDecryptProfiles](ctx, c, result, "decryption", "Decryption profiles",
		panDecryptProfileXPath, panSharedDecryptProfileXPath)
	rules := panConfigElements[panDecryptRules](ctx, c, result, "rules", "Decryption rules", panDecryptRulesXPath)
	trust := panConfigElements[panForwardTrust](ctx, c, result, "ssl-decrypt", "Forward-trust certificates", panForwardTrustXPath)
	services := panConfigElements[panTLSServiceProfiles](ctx, c, result, "ssl-tls-service-profile", "SSL/TLS service profiles",
		panTLSServiceXPath, panSharedTLSServiceXPath)

	ca := ""
	for _, t := range trust {
		for _, name := range []string{t.RSA, t.ECDSA} {
			if ca == "" {
				ca = strings.TrimSpace(name)
			}
		}
	}

	used, forward := map[string][]string{}, map[string]bool{}
	for _, block := range rules {
		for _, r := range block.Entry {
			if !r.decrypts() {
				continue
			}
			if r.Profile != "" {
				used[r.Profile] = append(used[r.Profile], r.Name)
				forward[r.Profile] = forward[r.Profile] || r.Forward != nil
				continue
			}
			metadata := map[string]interface{}{"rule_name": r.Name}
			if r.Forward != nil && ca != "" {
				metadata["certificate_ca"] = ca
			}
			result.Assets = append(result.Assets, panTLSSettings{}.asset(metadata))
		}
	}
	for _, block := range profiles {
		for _, p := range block.Entry {
			metadata := map[string]interface{}{"profile_name": p.Name, "profile_type": "decryption"}
			if names := used[p.Name]; len(names) > 0 {
				metadata["rule_name"] = panRuleLabel(names)
			}
			if forward[p.Name] && ca != "" {
				metadata["certificate_ca"] = ca
			}
			result.Assets = append(result.Assets, p.Settings.asset(metadata))
		}
	}
	for _, block := range services {
		for _, p := range block.Entry {
			metadata := map[string]interface{}{"profile_name": p.Name, "profile_type": "ssl-tls-service"}
			if cert := strings.TrimSpace(p.Certificate); cert != "" {
				metadata["certificate_name"] = cert
			}
			result.Assets = append(result.Assets, p.Settings.asset(metadata))
		}
	}
}
