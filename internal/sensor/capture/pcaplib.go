//go:build !nocapture

package capture

// The packet capture library (libpcap, or Npcap on Windows), named once so
// that a build without it (pcaplib_none.go, tag nocapture) is a matter of two
// files and not of every file that opens a device.

import (
	"errors"
	"time"

	"github.com/gopacket/gopacket/pcap"
)

// Built reports whether this build can capture packets and read capture
// files. It is false only in a build with the nocapture tag.
const Built = true

type (
	pcapHandle    = pcap.Handle
	pcapInterface = pcap.Interface
)

const pcapBlockForever = pcap.BlockForever

// pcapFollowReadTimeout is how long a read of a follow handle waits for a
// packet before it returns without one (see readFollowed), which is also how
// long a change of its filter can wait and how long a packet can sit in its
// buffer. The main handle blocks, as it always has.
const pcapFollowReadTimeout = 100 * time.Millisecond

// pcapIsTimeout reports whether a read returned because its timeout passed
// with no packet.
func pcapIsTimeout(err error) bool {
	return errors.Is(err, pcap.NextErrorTimeoutExpired)
}

// pcapTimeoutError is the error pcapIsTimeout recognises.
func pcapTimeoutError() error { return pcap.NextErrorTimeoutExpired }

var (
	// pcapOpenLive opens a device with the capture library's own buffer: the
	// short-lived probe of a device, and the fallback when a handle with the
	// buffer asked for cannot be activated (openLiveHandle).
	pcapOpenLive = pcap.OpenLive
	// pcapActivateLive opens a device with an explicit kernel buffer.
	pcapActivateLive = activateLive
	// pcapHandleStats reads a handle's statistics; see readCaptureStats for
	// when that is safe.
	pcapHandleStats = handleStats
	pcapOpenOffline = pcap.OpenOffline
	pcapFindAllDevs = pcap.FindAllDevs
)

// activateLive opens device as pcap.OpenLive does, through the capture
// library's two-step open so the kernel buffer can be set. pcap.OpenLive
// (pcap_open_live) is pcap_create, the snapshot length, promiscuous mode and
// read timeout, then pcap_activate; gopacket's InactiveHandle is the same
// calls, and Activate puts the handle in non-blocking mode only for a
// positive timeout, as OpenLive does, so pcapBlockForever still blocks and
// pcapFollowReadTimeout still returns after its timeout. Two differences:
// packet times are read at nanosecond precision where the system offers it,
// and a warning from pcap_activate (which pcap_open_live accepts) is an error
// here; openLiveHandle then falls back to pcapOpenLive.
func activateLive(device string, o liveOptions) (*pcapHandle, error) {
	in, err := pcap.NewInactiveHandle(device)
	if err != nil {
		return nil, err
	}
	// After a successful Activate the inactive handle no longer owns the
	// capture handle, and CleanUp closes nothing.
	defer in.CleanUp()
	if err := in.SetSnapLen(o.snapLen); err != nil {
		return nil, err
	}
	if err := in.SetPromisc(o.promisc); err != nil {
		return nil, err
	}
	if err := in.SetTimeout(o.timeout); err != nil {
		return nil, err
	}
	if o.bufferSize > 0 {
		if err := in.SetBufferSize(o.bufferSize); err != nil {
			return nil, err
		}
	}
	return in.Activate()
}

// handleStats reads the capture library's counters of an open live handle.
func handleStats(h *pcapHandle) (pcapCounters, error) {
	s, err := h.Stats()
	if err != nil {
		return pcapCounters{}, err
	}
	// The library keeps them as unsigned 32-bit numbers; gopacket widens them
	// to int. Narrowing back keeps the wrap at 2^32 that countUp expects.
	return pcapCounters{
		received:  uint32(s.PacketsReceived),
		dropped:   uint32(s.PacketsDropped),
		ifDropped: uint32(s.PacketsIfDropped),
	}, nil
}

// pcapSetFilter sets a handle's filter to expr, or, for "", to one that admits
// nothing.
//
// Every filter goes through the capture library's own compiler. A program
// written out by hand (gopacket's SetBPFInstructionFilter) must not be used:
// on Windows gopacket allocates it with msvcrt.dll's calloc and Npcap's
// pcap_freecode releases it with the C runtime Npcap itself was built with.
// That is a free on the wrong heap, and Windows ends the process
// (0xC0000374, STATUS_HEAP_CORRUPTION).
func pcapSetFilter(h *pcapHandle, expr string) error {
	if expr == "" {
		expr = admitNothing
	}
	return h.SetBPFFilter(expr)
}

// admitNothing is a filter no captured packet passes: a length of zero. The
// filter language has no way to say "nothing", and the compiler refuses an
// expression it can prove always false, which it cannot of a packet's length.
const admitNothing = "less 0"
