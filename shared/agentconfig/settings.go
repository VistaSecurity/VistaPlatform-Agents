package agentconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Runtime is which kind of fleet member a setting applies to.
type Runtime string

const (
	RuntimeSensor Runtime = "sensor"
	RuntimeAgent  Runtime = "agent"
)

// Key names a setting. The string form is the wire and column spelling, and it
// matches what the device already reads from its own config file where one
// exists — `host_inventory_enabled` is the same key an operator types into
// agent-config.yaml today. Keeping them identical means the bootstrap file and
// the control plane cannot describe the same setting by two names.
type Key string

const (
	// Agent.
	KeyHostInventoryEnabled  Key = "host_inventory_enabled"
	KeyHostInventoryInterval Key = "host_inventory_interval_seconds"
	KeyPollInterval          Key = "poll_interval_seconds"
	KeyHeartbeatInterval     Key = "heartbeat_interval_seconds"

	// Host crypto inventory (docs/host-crypto.md), beside the host inventory
	// pair and spelled the same way: the switch, its cadence, the two
	// opt-ins and the paths no collection by the agent enters.
	KeyHostCryptoEnabled                  Key = "host_crypto_enabled"
	KeyHostCryptoInterval                 Key = "host_crypto_interval_seconds"
	KeyHostCryptoHomeDirectories          Key = "host_crypto_home_directories"
	KeyHostCryptoDefaultKeystorePasswords Key = "host_crypto_default_keystore_passwords"
	KeyHostCryptoExcludePaths             Key = "host_crypto_exclude_paths"
	KeyHostCryptoSweepRoots               Key = "host_crypto_sweep_roots"

	// Sensor.
	KeyActiveProbing         Key = "active_probing"
	KeyNetworkDiscovery      Key = "network_discovery"
	KeyHostObservation       Key = "host_observation"
	KeyHostObservationWindow Key = "host_observation_window_seconds"
	KeyHostObservationDNS    Key = "host_observation_dns"
	KeyDedupTTLMinutes       Key = "dedup_ttl_minutes"
	KeyReportingInterval     Key = "reporting_interval_seconds"
	// KeyThirdPartyTLSEnrichment lets the sensor's TLS enricher actively
	// handshake with destinations that are NOT the tenant's own (#2014 W5.13,
	// owner decision Q10). Off by default; see shared/probeconsent for what
	// "the tenant's own" means.
	KeyThirdPartyTLSEnrichment Key = "third_party_tls_enrichment"
	// KeyExtraTLSPorts lists TCP ports, beyond the built-in ones, on which the
	// sensor decodes TLS (#2170 WP5). A port list — see ports.go for why it
	// travels as a canonical string.
	KeyExtraTLSPorts Key = "extra_tls_ports"
	// KeyAnyPortHandshakes has the sensor recognise a TLS, SSH, QUIC or
	// WireGuard handshake by its first bytes on any port, not only the ports
	// its tables list.
	KeyAnyPortHandshakes Key = "any_port_handshakes"
	// KeyHandshakePacketsOnly has the sensor capture only the packets that
	// begin a handshake, on every port, and none of the traffic that follows.
	KeyHandshakePacketsOnly Key = "handshake_packets_only"
	// KeyRecordPerServerName has the sensor report a TLS endpoint once per
	// server name its clients ask for, not once per address and port.
	KeyRecordPerServerName Key = "record_per_server_name"

	// Both.
	KeyLogLevel Key = "log_level"
)

// Kind is a setting's value type. Resist adding a free-text kind, which is how
// unbounded operator input reaches a device: the port list is a string on the
// wire but not free text — ParsePortList refuses anything that is not a
// bounded list of port numbers, on the platform and on the sensor alike.
type Kind string

const (
	KindBool Kind = "bool"
	KindInt  Kind = "int"
	KindEnum Kind = "enum"
	// KindPortList is a list of TCP port numbers, carried as a canonical
	// comma-separated string (ports.go).
	KindPortList Kind = "port_list"
	// KindPathList is a list of absolute file system paths, carried as a
	// canonical newline-separated string (paths.go). Bounded and checked
	// like a port list: not free text.
	KindPathList Kind = "path_list"
)

// Apply says when a change takes effect on the device.
//
// This is display-bearing, not decoration: a setting the device can only adopt
// on restart must not show as "Applied" the moment it check in, or the console
// resumes lying about the thing this feature exists to stop it lying about.
type Apply string

const (
	// ApplyImmediate takes effect on the next check-in.
	ApplyImmediate Apply = "immediate"
	// ApplyOnRestart needs the process to restart. Host observation is the
	// standing example: the BPF capture filter is fixed when the interface
	// handle opens, so switching decoders on without reopening the handle
	// leaves them running and receiving nothing.
	ApplyOnRestart Apply = "restart"
)

// Field describes one setting.
type Field struct {
	Key      Key
	Runtimes []Runtime
	Kind     Kind
	Apply    Apply

	// Default is what the device does when nobody has said otherwise. It is
	// the SAME value the device's own config defaults to; a platform default
	// that disagreed with the binary's would make an unconfigured fleet
	// display a value it is not running.
	Default Value

	// Min, Max bound an int setting, inclusive.
	Min, Max int64
	// Floor raises rather than rejects a too-small int, mirroring the device
	// (the agent raises a sub-hour host-inventory interval and logs that it
	// did). Enforcing it here means the console shows what will actually run
	// instead of what was typed.
	Floor int64
	// Allowed lists an enum's values.
	Allowed []string

	// BuiltInPorts names the ports a port-list setting needs no entry for,
	// because the device already gives them a meaning. Sent to the console so
	// it can say "already monitored as HTTPS" without a second copy of the
	// sensor's port table.
	BuiltInPorts map[int]string

	// OlderDevicesRunDefault says a device built before this setting existed
	// already behaves exactly as Default does. Only then may Reconcile hide
	// that device's "does not support" failure while nobody has asked for
	// anything else — the setting is new, the device is not wrong, and a
	// whole fleet showing Failed on upgrade day for a value no operator
	// chose would bury the failures that matter.
	//
	// Leave it false where an older build behaves DIFFERENTLY from the
	// default: third_party_tls_enrichment defaults off, but a sensor that
	// predates it handshakes with third parties regardless, and that failure
	// is the only sign the tenant's "off" is not being honoured.
	OlderDevicesRunDefault bool

	// Confirm marks a setting an operator must confirm explicitly, with the
	// consequence named. Host-observation DNS carries one: an answers-only
	// decode still records which names a network resolved, which is a
	// materially different collection from "these devices are here" (§1a of
	// the feature spec — the confirmation is the condition on which that
	// setting became remotely manageable at all). Third-party TLS enrichment
	// carries one because turning it on sends traffic to parties who never
	// agreed to receive it.
	Confirm string

	// Label is the operator-facing name, for the rare setting whose key reads
	// badly when derived into words. Empty means "derive it from the key",
	// which is what the console does for every setting that has none.
	Label string

	// Description is operator-facing.
	Description string
}

// Registry is every settable field, keyed by Key.
var Registry = func() map[Key]Field {
	fields := []Field{
		{
			Key: KeyHostInventoryEnabled, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(false),
			Description: "Describe the host this agent runs on: OS, hardware, software, listening sockets and certificate stores.",
		},
		{
			Key: KeyHostInventoryInterval, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindInt, Apply: ApplyImmediate, Default: Int(86400),
			Min: 3600, Max: 2592000, Floor: 3600,
			Description: "How often the agent re-describes its host. Below one hour is raised to one hour.",
		},
		{
			// Off by default for the reason host inventory is: an agent
			// installed to interrogate network devices must not start reading
			// its own host's key files because it was upgraded. A device built
			// before the setting does not collect at all, which is the default.
			Key: KeyHostCryptoEnabled, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(false),
			OlderDevicesRunDefault: true,
			Label:                  "Host crypto inventory",
			Description: "Describe the cryptographic material and configuration on the host this agent runs on: certificates, " +
				"private keys (never their contents), keystores, SSH material, TLS and SSH policy, crypto libraries and disk encryption.",
		},
		{
			Key: KeyHostCryptoInterval, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindInt, Apply: ApplyImmediate, Default: Int(86400),
			Min: 3600, Max: 2592000, Floor: 3600,
			OlderDevicesRunDefault: true,
			Description:            "How often the agent re-describes its host's cryptography. Below one hour is raised to one hour.",
		},
		{
			// A consent: it reads what belongs to the host's people, not to
			// the host. Turning it on is confirmed.
			Key: KeyHostCryptoHomeDirectories, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(false),
			OlderDevicesRunDefault: true,
			Label:                  "Include home directories in host crypto inventory",
			Confirm: "The agent will also describe each user's own keys, keystores and SSH files in their home directories. " +
				"It records what they are and who can read them, never their contents.",
			Description: "Off by default. When on, host crypto inventory also covers per-user SSH keys, GnuPG homes, browser key databases and keychains.",
		},
		{
			// A consent too: trying a password against a file is an action on
			// it, not an observation of it, even when only "it opened" is kept.
			Key: KeyHostCryptoDefaultKeystorePasswords, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(false),
			OlderDevicesRunDefault: true,
			Label:                  "Try default keystore passwords",
			Confirm: "The agent will try well-known default passwords (such as changeit) against Java and PKCS#12 keystores it finds. " +
				"Only whether one worked is recorded; the password and the contents are not.",
			Description: "Off by default. When on, host crypto inventory reports keystores that open with a well-known default password.",
		},
		{
			Key: KeyHostCryptoExcludePaths, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindPathList, Apply: ApplyImmediate, Default: Text(""),
			OlderDevicesRunDefault: true,
			Label:                  "Paths host crypto inventory never enters",
			Description: "Absolute paths, one per line, that no host crypto collection by this agent reads or walks into: " +
				"the scheduled one and every requested one, local or remote (on a remote host they are paths on that host). " +
				"Pseudo-filesystems, network mounts and container layer stores are always skipped.",
		},
		{
			// The only way pass 4 (the sweep) is reached from the product:
			// the scheduled collection sweeps these, and every job adds them
			// to its own sweep_roots, as it adds the excluded paths. A root in
			// a home directory is swept only with the home-directories
			// opt-in; a whole filesystem is refused (ParsePathFor).
			Key: KeyHostCryptoSweepRoots, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindPathList, Apply: ApplyImmediate, Default: Text(""),
			Max:                    MaxSweepRoots,
			OlderDevicesRunDefault: true,
			Label:                  "Directories host crypto inventory sweeps",
			Description: "Absolute paths, one per line (at most 16), whose files every host crypto collection by this agent identifies by " +
				"their content, so a key with an unexpected name is found: an application's directory, say. Not a whole filesystem. " +
				"A directory in a home directory is swept only with home directories included.",
		},
		{
			Key: KeyPollInterval, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindInt, Apply: ApplyImmediate, Default: Int(30),
			Min: 10, Max: 3600,
			Description: "How often the agent asks the platform for work.",
		},
		{
			Key: KeyHeartbeatInterval, Runtimes: []Runtime{RuntimeAgent},
			Kind: KindInt, Apply: ApplyImmediate, Default: Int(60),
			Min: 30, Max: 3600,
			Description: "How often the agent reports that it is alive.",
		},
		{
			Key: KeyActiveProbing, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(true),
			Description: "Let the sensor probe a host it has observed, to fill in what passive capture could not see. " +
				"Only your own addresses are probed unless third-party TLS enrichment is also on.",
		},
		{
			Key: KeyNetworkDiscovery, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(true),
			Description: "Let the sensor run discovery jobs the platform assigns to it.",
		},
		{
			Key: KeyHostObservation, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyOnRestart, Default: Bool(true),
			Description: "Decode ARP, DHCP, mDNS, NetBIOS, LLDP and CDP into host identity.",
		},
		{
			Key: KeyHostObservationWindow, Runtimes: []Runtime{RuntimeSensor},
			// ApplyOnRestart, like its two siblings, and for a related reason:
			// the coalescing window is fixed when the host-observation pipeline
			// is constructed, which happens once, when the capture handle
			// opens. Nothing rebuilds it and the coalescer has no setter, so a
			// change lands in a field nobody reads again.
			//
			// This said ApplyImmediate until review caught it. The sensor
			// duly wrote the value and reported success, and the console showed
			// "Applied" for a merge window that was not in force — the exact
			// dishonesty the restart state exists to prevent, on the sibling of
			// the two settings that already declare it.
			Kind: KindInt, Apply: ApplyOnRestart, Default: Int(60),
			Min: 10, Max: 600,
			Description: "How long observations about one host are merged before being reported.",
		},
		{
			Key: KeyHostObservationDNS, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyOnRestart, Default: Bool(false),
			Confirm: "Turning this on records which names this network resolved. " +
				"Only DNS answers are decoded, never the questions — but an answer names what was asked.",
			Description: "Decode unicast DNS answers on UDP 53 into host identity.",
		},
		{
			Key: KeyDedupTTLMinutes, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindInt, Apply: ApplyImmediate, Default: Int(60),
			Min: 1, Max: 1440,
			Description: "How long the sensor rests before re-reporting the same observation.",
		},
		{
			Key: KeyReportingInterval, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindInt, Apply: ApplyImmediate, Default: Int(300),
			Min: 30, Max: 3600,
			Description: "How often the sensor sends what it has collected.",
		},
		{
			// Off by default, and a consent rather than a tuning knob: with it
			// off the enricher handshakes only with the tenant's own address
			// space — private addresses, declared prefixes and elevated
			// connections — and every other destination is recorded passively
			// and left alone. The confirmation names the consequence because it
			// is one a third party, not the tenant, experiences.
			Key: KeyThirdPartyTLSEnrichment, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyImmediate, Default: Bool(false),
			Label: "Actively enrich third-party TLS connections",
			Confirm: "Sensors will open their own TLS connections to external services your network talks to — " +
				"vendors, SaaS and other third parties — to read their certificates. Those third parties may see these connections.",
			Description: "Off by default. When on, sensors actively connect to external TLS services your network talks to, " +
				"to read their certificates. Third parties may see these connections.",
		},
		{
			// ApplyOnRestart for the reason host observation is: a listed port
			// is a term in the capture filter, which is fixed when the
			// interface handle opens. The sensor records the list at once and
			// adopts it when the capture reopens — a restart, or an interface
			// change, which rebuilds it.
			Key: KeyExtraTLSPorts, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindPortList, Apply: ApplyOnRestart, Default: Text(""),
			Label:        "Additional TLS ports",
			BuiltInPorts: SensorBuiltInTCPPorts,
			// A sensor older than the setting decodes no additional ports —
			// exactly the empty default.
			OlderDevicesRunDefault: true,
			Description: "Ports where your organisation runs TLS on a non-standard port. Sensors will decode TLS handshakes seen on them. " +
				"Built-in ports such as 443 and 8443 are always watched. Each added port slightly increases capture load.",
		},
		{
			// ApplyOnRestart for the reason the additional ports are: the
			// handshake patterns are terms in the capture filter, fixed when
			// the interface handle opens.
			//
			// On by default (owner decision, 2026-12-16), and that is also the
			// sensor's own default. OlderDevicesRunDefault stays false: a
			// sensor older than the setting recognises nothing off its port
			// tables, which is NOT this default, so the console says it needs
			// an upgrade instead of showing the setting as in force.
			Key: KeyAnyPortHandshakes, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyOnRestart, Default: Bool(true),
			Label: "Recognise handshakes on any port",
			Description: "Recognise a TLS, SSH, QUIC or WireGuard handshake by its first bytes on any port, not only the well-known ones: " +
				"a Kubernetes API server on 6443, SSH on 2222. From a port that is not listed the sensor reads only the packet that begins a handshake, " +
				"so the added capture load is small. Off, the sensor decodes its built-in and additional ports only.",
		},
		{
			// ApplyOnRestart: it replaces the capture filter. A sensor older
			// than the setting reads its listed ports whole, which is exactly
			// the off default.
			//
			// No Confirm, although turning it on gives something up: a
			// confirmed setting is never adopted from a device's own report
			// (bootstrap.go), so a sensor an operator tuned for a busy
			// interface in its configuration file would be switched back on
			// its first heartbeat. What is given up is in the description.
			Key: KeyHandshakePacketsOnly, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyOnRestart, Default: Bool(false),
			Label:                  "Capture handshake packets only",
			OlderDevicesRunDefault: true,
			Description: "For a busy interface. The sensor takes only the packets that begin a handshake, on every port, and reads a small fraction of the traffic. " +
				"Handshakes are then recognised on any port whatever the setting above says. " +
				"It still reports the server name, the negotiated version and the cipher suite. What follows the first packets of a handshake is no longer seen passively: " +
				"most TLS 1.2 certificate chains, which active probing then has to fetch, and the end of a handshake message too large for one packet.",
		},
		{
			// ApplyOnRestart: the name budgets are set up when the capture is
			// built. Off by default, and a sensor older than the setting sends
			// one record per endpoint, which is exactly that default.
			//
			// A platform offers this only once it can keep a server name
			// beside an endpoint: several records for one endpoint otherwise
			// overwrite one another there.
			Key: KeyRecordPerServerName, Runtimes: []Runtime{RuntimeSensor},
			Kind: KindBool, Apply: ApplyOnRestart, Default: Bool(false),
			Label:                  "Record each server name on a shared address",
			OlderDevicesRunDefault: true,
			Description: "Report a TLS endpoint once for each server name its clients ask for, not once per address and port, " +
				"so every site behind a reverse proxy, an ingress controller or a CDN edge is recorded with its own certificate. " +
				"At most 64 names are recorded for one endpoint in a deduplication period.",
		},
		{
			Key: KeyLogLevel, Runtimes: []Runtime{RuntimeSensor, RuntimeAgent},
			Kind: KindEnum, Apply: ApplyImmediate, Default: Text("info"),
			Allowed:     []string{"error", "warn", "info", "debug"},
			Description: "How much the device logs locally.",
		},
	}
	m := make(map[Key]Field, len(fields))
	for _, f := range fields {
		m[f.Key] = f
	}
	return m
}()

// FieldsFor returns the fields that apply to a runtime, in key order so the
// output is stable for hashing and for display.
func FieldsFor(rt Runtime) []Field {
	var out []Field
	for _, f := range Registry {
		for _, r := range f.Runtimes {
			if r == rt {
				out = append(out, f)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// AppliesTo reports whether a key is settable on a runtime.
func AppliesTo(k Key, rt Runtime) bool {
	f, ok := Registry[k]
	if !ok {
		return false
	}
	for _, r := range f.Runtimes {
		if r == rt {
			return true
		}
	}
	return false
}

// Value is one setting's value: exactly one of the three is set.
//
// A struct rather than `any` so a caller cannot put an arbitrary type in, and
// so "no value" (every pointer nil) is representable and distinct from false or
// zero — the distinction the whole inheritance model rests on.
type Value struct {
	B *bool
	I *int64
	S *string
}

func Bool(b bool) Value   { return Value{B: &b} }
func Int(i int64) Value   { return Value{I: &i} }
func Text(s string) Value { return Value{S: &s} }

// IsZero reports that no value is set.
func (v Value) IsZero() bool { return v.B == nil && v.I == nil && v.S == nil }

// Equal compares by content. Two Values holding the same scalar are equal even
// though their pointers differ, which is what every comparison in this package
// actually means.
func (v Value) Equal(o Value) bool {
	switch {
	case v.B != nil || o.B != nil:
		return v.B != nil && o.B != nil && *v.B == *o.B
	case v.I != nil || o.I != nil:
		return v.I != nil && o.I != nil && *v.I == *o.I
	case v.S != nil || o.S != nil:
		return v.S != nil && o.S != nil && *v.S == *o.S
	}
	return true
}

func (v Value) String() string {
	switch {
	case v.B != nil:
		return fmt.Sprintf("%t", *v.B)
	case v.I != nil:
		return fmt.Sprintf("%d", *v.I)
	case v.S != nil:
		return *v.S
	}
	return ""
}

// MarshalJSON writes the bare scalar, so a Values map serializes as the obvious
// object — {"host_inventory_enabled": true, "dedup_ttl_minutes": 60} — rather
// than as this struct. The wire form is read by operators in logs and by the
// device itself; it should look like configuration, not like an encoding.
func (v Value) MarshalJSON() ([]byte, error) {
	switch {
	case v.B != nil:
		return json.Marshal(*v.B)
	case v.I != nil:
		return json.Marshal(*v.I)
	case v.S != nil:
		return json.Marshal(*v.S)
	}
	return []byte("null"), nil
}

// ErrUnsupportedValue is returned for a JSON value that is not a bool, a whole
// number or a string.
var ErrUnsupportedValue = errors.New("agentconfig: value must be a boolean, a whole number or a string")

func (v *Value) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" {
		*v = Value{}
		return nil
	}
	var anyv any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&anyv); err != nil {
		return err
	}
	switch t := anyv.(type) {
	case bool:
		*v = Bool(t)
	case json.Number:
		i, err := t.Int64()
		if err != nil {
			// A fractional number is not a rounding problem to paper over:
			// every int setting here is a count of seconds or minutes, and
			// silently truncating 0.5 would store an interval nobody asked
			// for.
			return fmt.Errorf("agentconfig: %q is not a whole number: %w", t.String(), ErrUnsupportedValue)
		}
		*v = Int(i)
	case string:
		*v = Text(t)
	default:
		return ErrUnsupportedValue
	}
	return nil
}

// Values is a set of settings. A key that is absent is not set — it is NOT the
// same as a key set to false or zero, and the two must stay distinguishable all
// the way to the database, or "inherit the fleet default" collapses into
// "explicitly off".
type Values map[Key]Value

// Clone returns a copy, so a caller cannot mutate a stored map through a
// returned reference.
func (v Values) Clone() Values {
	out := make(Values, len(v))
	for k, val := range v {
		out[k] = val
	}
	return out
}

// Keys returns the keys in sorted order.
func (v Values) Keys() []Key {
	out := make([]Key, 0, len(v))
	for k := range v {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ExchangeReport is what a device sends about its own configuration state on
// check-in. Every field is optional: a build older than desired state sends
// none of them, and an empty revision reads as "this device does not report its
// configuration", which is true and is a distinct state from silence.
type ExchangeReport struct {
	ConfigRevision string            `json:"config_revision"`
	ConfigFailures map[string]string `json:"config_failures"`
	PendingRestart []string          `json:"config_pending_restart"`

	// Running is what the device says its managed settings are set to right
	// now — the position it starts from, which for a device that enrolled
	// before the control plane existed is whatever its own file says.
	//
	// ABSENT means "this build does not report what it is running", not "it is
	// running nothing". The distinction decides whether the platform may adopt
	// these values as the device's starting position (see BootstrapValues), so
	// an older device must not be read as reporting an empty configuration —
	// that would bootstrap it to defaults it never chose.
	Running Values `json:"config_running,omitempty"`
}

// ExchangePayload is what the platform sends back: the revision a device should
// be running and the values that make it up.
type ExchangePayload struct {
	Revision string `json:"revision"`
	Values   Values `json:"values"`
	// RestartRequestedAt is when an operator last asked this device to restart,
	// on the PLATFORM's clock, zero when never. It is for display — "requested
	// 5 minutes ago" — and a device must NOT compare it against its own clock.
	//
	// Deliberately outside Values and outside the revision: a restart is not a
	// setting, and hashing it would leave every device that was ever restarted
	// permanently disagreeing with its own desired state.
	RestartRequestedAt time.Time `json:"restart_requested_at,omitempty"`
	// RestartRequestAgeSeconds is how long ago that was, measured entirely on
	// the platform's clock. A device restarts when its own uptime exceeds it.
	//
	// This is the field the DECISION uses, and it exists because the timestamp
	// cannot safely make it: comparing a platform timestamp against a device's
	// start time loops forever on a host whose clock disagrees. Two intervals,
	// each measured on the clock that produced it, cancel the offset out — see
	// ShouldRestart.
	RestartRequestAgeSeconds int64 `json:"restart_request_age_seconds,omitempty"`
}
