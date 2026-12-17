package capture

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Following an endpoint.
//
// The capture filter admits a connection whole only on the ports it lists.
// Everywhere else (and on the TLS and SSH ports too, with
// capture.handshakePacketsOnly) it admits the packet that BEGINS a handshake
// message and nothing after it. That is enough for a TLS 1.3 hello that fits
// one segment. It is not enough for a TLS 1.2 certificate chain, a ClientHello
// with post-quantum key shares, or a long SSH KEXINIT: each runs on into
// segments that begin with nothing recognisable, and the record is written
// without them.
//
// So a record that comes out incomplete asks for its endpoint to be followed:
// the next connection to the server's address and port is captured from SYN
// to FIN, and the record written from that one is whole. The endpoint is then
// let go again. What is followed is bounded three ways: in number
// (maxFollowedEndpoints), in time (followWindow per request), and by the
// dedup period, since only a record that was actually reported asks.
//
// Nothing here sends a packet, and nothing here touches the capture handle or
// its filter. Each interface has a second handle whose filter is the followed
// endpoints and nothing else (startFollowing, readFollowed in
// packet_capture.go). Changing a filter costs the handle a moment of
// blindness, so the one that changes is not the one the capture depends on.

const (
	// followWindow is how long an endpoint is followed for one incomplete
	// record before it is let go without a whole one.
	followWindow = 3 * time.Minute
	// maxFollowedEndpoints bounds the terms of a follow handle's filter. A
	// filter is a program of at most 4096 instructions; see
	// TestTheFullestFollowFilterFitsTheKernel for what this many endpoints cost.
	maxFollowedEndpoints = 64
	// wholeDedupSuffix is appended to a dedup label for a whole record, so
	// that one is reported in a period even after a partial one was. See
	// reportOnce.
	wholeDedupSuffix = "#whole"
)

// followedEndpoint is a server's address and port.
type followedEndpoint struct {
	addr string
	port int
}

// endpointFollower is the set of endpoints being captured whole, each with
// the records it is waiting for (by dedup label) and when it stops waiting.
type endpointFollower struct {
	mu      sync.Mutex
	waiting map[followedEndpoint]map[string]time.Time
	// gen changes whenever the SET of endpoints does, so a reader knows its
	// handle's filter is out of date without comparing sets. Written under mu;
	// read without it, since every packet read looks at it.
	gen atomic.Uint64
	// wholeTCP are the ports the base filter already admits whole: a record
	// from one of them gains nothing from being followed.
	wholeTCP map[int]bool
	max      int
	window   time.Duration

	followed, settled, expired, refused int
}

func newEndpointFollower(wholeTCP map[int]bool) *endpointFollower {
	return &endpointFollower{
		waiting:  make(map[followedEndpoint]map[string]time.Time),
		wholeTCP: wholeTCP,
		max:      maxFollowedEndpoints,
		window:   followWindow,
	}
}

// want asks for addr:port to be followed until a whole record with this dedup
// label is written, or the window passes. It reports whether the endpoint is
// (now) followed. A nil follower follows nothing.
func (f *endpointFollower) want(addr string, port int, label string, at time.Time) bool {
	if f == nil || f.wholeTCP[port] || port < 1 || port > 65535 {
		return false
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return false // only an address the filter compiler will accept goes into a filter
	}
	key := followedEndpoint{addr: ip.String(), port: port}

	f.mu.Lock()
	defer f.mu.Unlock()
	labels, ok := f.waiting[key]
	if !ok {
		if len(f.waiting) >= f.max {
			f.refused++
			return false
		}
		labels = make(map[string]time.Time)
		f.waiting[key] = labels
		f.gen.Add(1)
		f.followed++
	}
	labels[label] = at.Add(f.window)
	return true
}

// done says a whole record with this label was written for addr:port. The
// endpoint is let go when it waits for nothing else.
func (f *endpointFollower) done(addr string, port int, label string) {
	if f == nil {
		return
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return
	}
	key := followedEndpoint{addr: ip.String(), port: port}
	f.mu.Lock()
	defer f.mu.Unlock()
	labels, ok := f.waiting[key]
	if !ok {
		return
	}
	if _, waiting := labels[label]; !waiting {
		return
	}
	delete(labels, label)
	if len(labels) == 0 {
		delete(f.waiting, key)
		f.gen.Add(1)
		f.settled++
	}
}

// expire lets go of every endpoint whose windows have all passed.
func (f *endpointFollower) expire(at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, labels := range f.waiting {
		for label, deadline := range labels {
			if !at.Before(deadline) {
				delete(labels, label)
			}
		}
		if len(labels) == 0 {
			delete(f.waiting, key)
			f.gen.Add(1)
			f.expired++
		}
	}
}

// terms are the filter terms of the endpoints followed now, in a fixed order,
// with the generation they belong to.
func (f *endpointFollower) terms() (uint64, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := make([]followedEndpoint, 0, len(f.waiting))
	for key := range f.waiting {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].addr != keys[j].addr {
			return keys[i].addr < keys[j].addr
		}
		return keys[i].port < keys[j].port
	})
	out := make([]string, len(keys))
	for i, key := range keys {
		out[i] = followTerm(key)
	}
	return f.gen.Load(), out
}

// generation is the current generation, for a reader deciding whether to
// rebuild its filter at all.
func (f *endpointFollower) generation() uint64 {
	return f.gen.Load()
}

// followTerm admits every packet of the connections TO one server endpoint:
// those it receives and those it sends, and nothing else of that host.
func followTerm(e followedEndpoint) string {
	return fmt.Sprintf("((dst host %[1]s and tcp dst port %[2]d) or (src host %[1]s and tcp src port %[2]d))", e.addr, e.port)
}

// summary is the run's log line.
func (f *endpointFollower) summary() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := []string{
		fmt.Sprintf("%d followed", f.followed),
		fmt.Sprintf("%d let go after a whole record", f.settled),
		fmt.Sprintf("%d let go after %s without one", f.expired, f.window),
	}
	if f.refused > 0 {
		parts = append(parts, fmt.Sprintf("%d not followed (already following %d)", f.refused, f.max))
	}
	return strings.Join(parts, ", ")
}

// dedupCache is the part of the connection cache a record's dedup needs.
type dedupCache interface {
	ShouldReport(destIP string, port int, protocol string) (shouldReport bool, isNew bool)
}

// reportOnce is the dedup decision for a record that is either whole or not.
//
// An endpoint is reported once per dedup period. But the first record of one
// is often the partial one (the handshake ran past what the filter admitted,
// or the connection resumed a session and showed no certificate), and it used to
// silence the whole record that followed for the rest of the period. A whole
// record therefore has a label of its own: it is reported once per period
// whatever came before it, and it also marks the plain label, so a partial
// record after it says nothing.
func reportOnce(c dedupCache, ip string, port int, label string, whole bool) bool {
	if !whole {
		ok, _ := c.ShouldReport(ip, port, label)
		return ok
	}
	ok, _ := c.ShouldReport(ip, port, label+wholeDedupSuffix)
	c.ShouldReport(ip, port, label)
	return ok
}
