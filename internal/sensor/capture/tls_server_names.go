package capture

import (
	"fmt"
	"strings"
	"time"
)

// One address and port can serve many sites: a reverse proxy, a CDN edge, an
// ingress controller. With one record per endpoint, the first site a client
// happened to ask for is the only one reported for the whole dedup period, and
// under TLS 1.2 the only certificate. An expired or self-signed certificate on
// any other name is never seen.
//
// With capture.recordPerServerName the dedup key carries the server name the
// client asked for, so each name is reported once per period. The names are
// chosen by clients, and a scanner can ask one server for a different name on
// every connection, so an endpoint has a budget of names per period; past it,
// the endpoint goes back to a single key and stays quiet like any other
// endpoint already reported.

const (
	// maxServerNamesPerEndpoint is the budget of distinct names one endpoint
	// may be reported under in a dedup period.
	maxServerNamesPerEndpoint = 64
	// maxNamedEndpoints bounds the budget table itself.
	maxNamedEndpoints = 50000
	// tlsDedupKey is the dedup label of a TLS endpoint without a name.
	tlsDedupKey = "TLS"
)

// serverNameBudget is the names one endpoint has been reported under since
// started.
type serverNameBudget struct {
	started time.Time
	names   map[string]struct{}
}

// enableServerNames turns on one record per server name. period is the dedup
// period the budgets are counted over.
func (f *TLSStreamFactory) enableServerNames(period time.Duration) {
	if period <= 0 {
		period = time.Hour
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nameBudgets = make(map[string]*serverNameBudget)
	f.namePeriod = period
}

// dedupKey is the label a session is deduplicated under: "TLS" for the
// endpoint, or "TLS|<name>" for one server name on it. Must be called with
// f.mu held.
func (f *TLSStreamFactory) dedupKey(state *tlsSessionState) string {
	if f.nameBudgets == nil {
		return tlsDedupKey
	}
	name := normaliseServerName(state.sniServerName)
	if name == "" {
		return tlsDedupKey
	}
	if !f.admitServerName(fmt.Sprintf("%s:%d", state.serverIP, state.serverPort), name, time.Now()) {
		return tlsDedupKey
	}
	return tlsDedupKey + "|" + name
}

// admitServerName reports whether the endpoint may be reported under name:
// yes for a name it already has in this period, and for a new one while the
// budget lasts. Must be called with f.mu held.
func (f *TLSStreamFactory) admitServerName(endpoint, name string, now time.Time) bool {
	b := f.nameBudgets[endpoint]
	if b != nil && now.Sub(b.started) >= f.namePeriod {
		b = nil // the period is over: the budget starts again
	}
	if b == nil {
		if len(f.nameBudgets) >= maxNamedEndpoints {
			f.pruneServerNames(now)
			if len(f.nameBudgets) >= maxNamedEndpoints {
				return false
			}
		}
		b = &serverNameBudget{started: now, names: make(map[string]struct{})}
		f.nameBudgets[endpoint] = b
	}
	if _, known := b.names[name]; known {
		return true
	}
	if len(b.names) >= maxServerNamesPerEndpoint {
		return false
	}
	b.names[name] = struct{}{}
	return true
}

// pruneServerNames drops the budgets whose period is over. Must be called
// with f.mu held.
func (f *TLSStreamFactory) pruneServerNames(now time.Time) {
	for endpoint, b := range f.nameBudgets {
		if now.Sub(b.started) >= f.namePeriod {
			delete(f.nameBudgets, endpoint)
		}
	}
}

// ServerNameKey is a server name as the key records are compared under. The
// record carries the name as the client wrote it (raw_metadata.sni); two
// spellings are the same server when their keys are equal. The rule, which
// docs/managed-protocol.md states for a platform to apply:
//
//  1. drop leading and trailing white space;
//  2. drop one trailing dot;
//  3. lower-case it;
//  4. the result is no name ("") when it is empty, longer than 253 bytes, or
//     contains a byte outside printable ASCII or a '|'. Such a record is
//     reported under its endpoint, with no name.
func ServerNameKey(sni string) string { return normaliseServerName(sni) }

// normaliseServerName is ServerNameKey, under the name the dedup uses.
func normaliseServerName(sni string) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
	if name == "" || len(name) > 253 {
		return ""
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c >= 0x7f || c == '|' {
			return ""
		}
	}
	return name
}
