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
	pcapOpenLive    = pcap.OpenLive
	pcapOpenOffline = pcap.OpenOffline
	pcapFindAllDevs = pcap.FindAllDevs
)

// pcapSetFilter sets a handle's filter to expr, or, for "", to one that admits
// nothing. The filter language has no way to say "nothing" (the compiler
// refuses an expression it can prove always false), so that one is given as
// the one-instruction program it would be.
func pcapSetFilter(h *pcapHandle, expr string) error {
	if expr == "" {
		return h.SetBPFInstructionFilter(admitNothing)
	}
	return h.SetBPFFilter(expr)
}

// admitNothing is the filter program "return 0": accept no bytes of any packet.
var admitNothing = []pcap.BPFInstruction{{Code: 0x06, K: 0}}
