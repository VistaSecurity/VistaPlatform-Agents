package capture

// The kernel capture buffer of a live handle, and the packets the kernel and
// the interface dropped before the sensor could read them.
//
// The buffer is what a capture handle holds while the sensor is not reading:
// a garbage collection, a busy CPU, a slow worker. When it fills, the kernel
// drops what arrives until the sensor reads again, and nothing else in the
// sensor can see that a packet was lost. So the sensor asks for a buffer
// sized to ride out such a pause (capture.bufferSize), and reads the kernel's
// count of what it dropped.

import (
	"fmt"
	"log"
	"math"
	"sync/atomic"
	"time"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
)

// liveOptions are what a live capture handle is opened with.
type liveOptions struct {
	snapLen int
	promisc bool
	timeout time.Duration
	// bufferSize is the kernel buffer in bytes; 0 leaves the capture
	// library's default.
	bufferSize int
}

// pcapCounters are a live handle's counters as the capture library keeps
// them: unsigned 32-bit totals since the handle was opened.
type pcapCounters struct {
	// received is what the platform counts as received: on Linux the packets
	// that passed the filter including the dropped ones, with BPF (macOS) and
	// Npcap every packet handed to the filter. It is not used for a rate.
	received uint32
	// dropped is what the kernel dropped because the buffer was full.
	dropped uint32
	// ifDropped is what the interface or its driver dropped. Linux reports
	// it (for a promiscuous handle, from the interface's own counters);
	// macOS and Npcap report 0.
	ifDropped uint32
}

// captureSnapLen is how much of each packet a live handle captures: the
// capture library's largest snapshot length, which is what every handle got
// while capture.bufferSize was (wrongly) passed as the snapshot length, since
// the library lowers anything larger to it.
const captureSnapLen = 262144

// maxCaptureBuffer is the largest kernel buffer capture.bufferSize can ask
// for. The buffer is kernel memory that cannot be paged out, per interface.
const maxCaptureBuffer = 256 << 20

// followCaptureBuffer is the kernel buffer of a follow handle (follow.go). It
// reads only the endpoints being followed, a small part of the traffic, so it
// is fixed and smaller than the main handle's, and not below any capture
// library's default (2 MiB on Linux, about 1 MB with Npcap).
const followCaptureBuffer = 4 << 20

// mainBufferSize is the kernel buffer of an interface's capture handle for a
// configured capture.bufferSize, and a line for the log when the value was
// not taken as it stands:
//
//   - below config.DefaultCaptureBufferSize (including 0, unset, and the
//     1048576 that configuration files written by older sensors contain) it
//     is raised to the default, so no setting gives less than the default;
//   - above maxCaptureBuffer it is lowered to that;
//   - a value no capture library can take (above math.MaxInt32, which would
//     wrap in the library's int) falls back to the default.
func mainBufferSize(configured int) (int, string) {
	def := config.DefaultCaptureBufferSize
	switch {
	case configured > math.MaxInt32:
		return def, fmt.Sprintf("capture.bufferSize %d is not a usable buffer size; using the default, %s", configured, mib(def))
	case configured > maxCaptureBuffer:
		return maxCaptureBuffer, fmt.Sprintf("capture.bufferSize %d is above the largest capture buffer, %s; using %s", configured, mib(maxCaptureBuffer), mib(maxCaptureBuffer))
	case configured < def:
		if configured > 0 {
			return def, fmt.Sprintf("capture.bufferSize %d is below the default capture buffer; using the default, %s", configured, mib(def))
		}
		return def, ""
	}
	return configured, ""
}

// mib writes a byte count for a log line.
func mib(n int) string {
	if n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}

// openLiveHandle opens a live capture handle on device with a kernel buffer of
// bufferSize bytes, and returns the buffer it got: bufferSize, or 0 for the
// capture library's default.
//
// A system can refuse the size: the kernel may not have the memory, macOS
// bounds the BPF buffer by a sysctl and can refuse to attach one it cannot
// allocate, Npcap's driver can refuse the allocation, and pcap_activate can
// answer with a warning that gopacket treats as a failure. None of that may
// stop the sensor capturing, so the handle is then opened as it always was,
// with the library's default buffer, and the log says so. When that fails
// too, its error is returned: it is the error an operator has always seen.
func openLiveHandle(device string, timeout time.Duration, bufferSize int) (*pcapHandle, int, error) {
	h, err := pcapActivateLive(device, liveOptions{
		snapLen:    captureSnapLen,
		promisc:    promiscFor(device),
		timeout:    timeout,
		bufferSize: bufferSize,
	})
	if err == nil {
		return h, bufferSize, nil
	}
	h, fallbackErr := pcapOpenLive(device, captureSnapLen, true, timeout)
	if fallbackErr != nil {
		return nil, 0, fallbackErr
	}
	log.Printf("Warning: a %s capture buffer could not be set up on %s (%v); capturing with the capture library's default buffer, which loses packets sooner when the sensor falls behind",
		mib(bufferSize), device, err)
	return h, 0, nil
}

// promiscFor is whether to ask for promiscuous mode on device. Linux's "any"
// device does not support it, and the capture library turns it off there and
// says so with a warning, which the two-step open would take for a failure.
func promiscFor(device string) bool {
	return device != "any"
}

// countedHandle is a live handle whose counters the sensor reads.
type countedHandle struct {
	h      *pcapHandle
	iface  string
	follow bool
	// buffer is the kernel buffer the handle was opened with; 0 is the
	// capture library's default.
	buffer int
	// last is the previous reading, at first the one taken when the
	// handle's filter was set.
	last pcapCounters
	// failed is set once reading the counters has failed, so the failure
	// is logged once.
	failed bool
}

// lossLog is one interface's drops not yet logged, and when they last were.
type lossLog struct {
	buffer, iface int64 // since the last line
	bufferTotal   int64
	ifaceTotal    int64
	logged        time.Time
	bufferSize    int
}

// captureStatsInterval is how often a running capture reads its handles'
// counters.
var captureStatsInterval = 5 * time.Second

// lossLogInterval is the least time between two log lines about drops on one
// interface. The last drops are logged when the capture stops, whenever that is.
const lossLogInterval = time.Minute

// countHandle starts reading a handle's counters. It is called once the
// handle's filter is set and before anything reads the handle, and takes the
// counters then as the starting point: until the filter was set the handle
// admitted every packet and nothing read it, and what it dropped then was not
// traffic the sensor captures.
func (pc *PacketCapture) countHandle(h *pcapHandle, iface string, follow bool, buffer int) {
	c := &countedHandle{h: h, iface: iface, follow: follow, buffer: buffer}
	if start, err := pcapHandleStats(h); err == nil {
		c.last = start
	}
	pc.handleMu.Lock()
	defer pc.handleMu.Unlock()
	pc.counted = append(pc.counted, c)
}

// watchCaptureStats reads the counters every captureStatsInterval until the
// capture stops. Stop reads them once more itself, before it closes the
// handles.
func (pc *PacketCapture) watchCaptureStats() {
	pc.statsWg.Add(1)
	go func() {
		defer pc.statsWg.Done()
		ticker := time.NewTicker(captureStatsInterval)
		defer ticker.Stop()
		for {
			select {
			case <-pc.ctx.Done():
				return
			case now := <-ticker.C:
				pc.readCaptureStats(now, false)
			}
		}
	}()
}

// readCaptureStats reads every live handle's counters, adds what the kernel
// and the interfaces dropped since the last reading to the totals, and logs
// the drops (at most once per lossLogInterval per interface, and always when
// final).
//
// Is it safe to read a handle's counters while another goroutine is blocked
// reading packets from it? The capture library's documentation says nothing
// either way (pcap_stats(3PCAP) is silent on threads; only pcap_breakloop and
// pcap_compile are documented for them). Its source answers, for the systems
// the sensor runs on. In libpcap 1.10.4, pcap_stats on Linux
// (pcap_stats_linux, pcap-linux.c) is one getsockopt(PACKET_STATISTICS) on the
// socket, plus, for a promiscuous handle, a read of the interface's counters
// in /sys, and it writes only the running totals that it alone keeps
// (handlep->stat, handlep->sysfs_dropped); the reader of the memory-mapped
// ring touches neither. On macOS (pcap_stats_bpf, pcap-bpf.c) it is one
// ioctl(BIOCGSTATS) on the descriptor and writes nothing in the handle. With
// Npcap (pcap_stats_npf, pcap-npf.c; PacketGetStats in Npcap's Packet32.cpp)
// it is one DeviceIoControl on the adapter's handle, which is opened for
// synchronous I/O, so Windows runs it before or after a read in progress,
// never inside one. The kernel serialises the counters it hands out. The one
// thing both sides can write is the handle's error text, and only when a
// call fails. So a reading taken while a read is in progress is safe; what is
// not is a reading on a handle that is being or has been closed (a use of
// freed memory, as for a filter change), hence handleMu and handlesClosed.
//
// The two sides are not otherwise ordered, so a reading may count a packet
// the reader has not returned yet; a drop is counted when the kernel makes it.
func (pc *PacketCapture) readCaptureStats(now time.Time, final bool) {
	pc.handleMu.Lock()
	defer pc.handleMu.Unlock()
	if pc.handlesClosed {
		return
	}
	for _, c := range pc.counted {
		cur, err := pcapHandleStats(c.h)
		if err != nil {
			if !c.failed {
				c.failed = true
				log.Printf("Warning: the capture statistics of %s cannot be read (%v); packets the kernel drops there are not counted", c.iface, err)
			}
			continue
		}
		buffer := countUp(c.last.dropped, cur.dropped)
		var iface int64
		// Both handles of an interface report the same interface counters
		// (Linux reads them from the interface), so only the main one counts.
		if !c.follow {
			iface = countUp(c.last.ifDropped, cur.ifDropped)
		}
		c.last = cur
		if buffer == 0 && iface == 0 {
			continue
		}
		atomic.AddInt64(&pc.bufferDrops, buffer)
		atomic.AddInt64(&pc.ifaceDrops, iface)
		l := pc.lossLogs[c.iface]
		if l == nil {
			l = &lossLog{}
			if pc.lossLogs == nil {
				pc.lossLogs = make(map[string]*lossLog)
			}
			pc.lossLogs[c.iface] = l
		}
		l.buffer += buffer
		l.iface += iface
		l.bufferTotal += buffer
		l.ifaceTotal += iface
		if !c.follow {
			l.bufferSize = c.buffer
		}
	}
	for iface, l := range pc.lossLogs {
		if (l.buffer == 0 && l.iface == 0) || (!final && !l.logged.IsZero() && now.Sub(l.logged) < lossLogInterval) {
			continue
		}
		logLoss(iface, l)
		l.buffer, l.iface, l.logged = 0, 0, now
	}
}

// countUp is how far a 32-bit counter moved from last to cur, across one
// wrap at 2^32.
func countUp(last, cur uint32) int64 {
	return int64(cur - last)
}

// logLoss writes the log line for an interface's drops since its last line.
func logLoss(iface string, l *lossLog) {
	if l.buffer > 0 {
		size := "the capture library's default"
		if l.bufferSize > 0 {
			size = mib(l.bufferSize)
		}
		log.Printf("Warning: the kernel dropped %d packets on %s (%d since the capture started) because the capture buffer was full: the sensor fell behind for longer than the buffer (%s) can hold. Raise capture.bufferSize (environment BUFFER_SIZE) if this recurs",
			l.buffer, iface, l.bufferTotal, size)
	}
	if l.iface > 0 {
		log.Printf("Warning: the network interface %s or its driver dropped %d packets (%d since the capture started); no sensor setting changes that, and the count covers all of the interface's traffic, not only what the sensor captures",
			iface, l.iface, l.ifaceTotal)
	}
}

// CaptureLosses counts the packets a live capture lost before a decoder saw
// them, by where they were lost.
type CaptureLosses struct {
	// BufferFull is what the kernel dropped because a capture handle's
	// buffer was full (capture.bufferSize).
	BufferFull int64
	// Interface is what the network interface or its driver dropped, where
	// the system reports it (Linux). It covers all of the interface's
	// traffic, not only the packets the capture filter admits.
	Interface int64
	// QueueFull is what the sensor read and then dropped because the
	// decoders' queue was full: GetStats' drop count.
	QueueFull int64
}

// Losses returns what the capture has lost so far. The kernel's counters are
// read every captureStatsInterval and once more when the capture stops, so
// after Stop they are complete.
func (pc *PacketCapture) Losses() CaptureLosses {
	return CaptureLosses{
		BufferFull: atomic.LoadInt64(&pc.bufferDrops),
		Interface:  atomic.LoadInt64(&pc.ifaceDrops),
		QueueFull:  atomic.LoadInt64(&pc.dropCount),
	}
}
