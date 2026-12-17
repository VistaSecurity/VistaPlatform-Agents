//go:build !nocapture

package capture

import (
	"bytes"
	"errors"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
)

// capture.bufferSize used to be passed to the capture library as the snapshot
// length, where anything above 262144 is lowered to 262144: the setting did
// nothing, and the kernel buffer was the library's default. It is now the
// kernel buffer, and no value may give less than the default: configuration
// files written by older sensors hold 1048576, which must not shrink it.
// Values no library can take (above MaxInt32, which wraps in the library's
// int) fall back to the default, as they did when this was the snapshot
// length.
func TestMainBufferSize(t *testing.T) {
	def := config.DefaultCaptureBufferSize
	cases := []struct {
		name       string
		configured int
		want       int
		noted      bool
	}{
		{"unset is the default", 0, def, false},
		{"negative is the default", -1, def, false},
		{"the 1 MB older sensors wrote is raised to the default", 1048576, def, true},
		{"one byte under the default is raised", def - 1, def, true},
		{"the default stands", def, def, false},
		{"a larger value is honoured", 4 * def, 4 * def, false},
		{"the cap stands", maxCaptureBuffer, maxCaptureBuffer, false},
		{"above the cap is lowered to it", maxCaptureBuffer + 1, maxCaptureBuffer, true},
		{"MaxInt32 is lowered to the cap", math.MaxInt32, maxCaptureBuffer, true},
		{"MaxInt32+1 cannot be represented: the default", math.MaxInt32 + 1, def, true},
		{"4 GiB would wrap to 0: the default", 1 << 32, def, true},
		{"4 GiB+1 would wrap to 1: the default", (1 << 32) + 1, def, true},
		{"MaxInt64: the default", math.MaxInt64, def, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, note := mainBufferSize(tc.configured)
			if got != tc.want {
				t.Fatalf("mainBufferSize(%d) = %d, want %d", tc.configured, got, tc.want)
			}
			if (note != "") != tc.noted {
				t.Fatalf("mainBufferSize(%d) note = %q, want a note: %v", tc.configured, note, tc.noted)
			}
		})
	}
	if def < 2<<20 {
		t.Fatalf("the default capture buffer (%d) is below the capture library's own default on Linux (2 MiB)", def)
	}
	if followCaptureBuffer < 2<<20 || followCaptureBuffer > def {
		t.Fatalf("the follow handle's buffer (%d) must be at least the library's 2 MiB and at most the main handle's default (%d)", followCaptureBuffer, def)
	}
}

// The invariant stated apart from the table: whatever is configured, the
// buffer asked for is between the default and the cap.
func TestMainBufferSizeAlwaysInRange(t *testing.T) {
	for _, v := range []int{math.MinInt64, math.MinInt32, -1, 0, 1, 1024, 2 << 20, math.MaxInt32, math.MaxInt32 + 1, 1 << 40, math.MaxInt64} {
		if got, _ := mainBufferSize(v); got < config.DefaultCaptureBufferSize || got > maxCaptureBuffer {
			t.Errorf("mainBufferSize(%d) = %d, outside [%d, %d]", v, got, config.DefaultCaptureBufferSize, maxCaptureBuffer)
		}
	}
}

// The configuration default and the generated configuration file agree with
// the floor: one constant.
func TestTheConfigDefaultIsTheBufferDefault(t *testing.T) {
	t.Setenv("BUFFER_SIZE", "")
	if got := config.Load().Capture.BufferSize; got != config.DefaultCaptureBufferSize {
		t.Fatalf("config.Load() bufferSize = %d, want %d", got, config.DefaultCaptureBufferSize)
	}
}

// swapOpen replaces the capture library's two ways of opening a device and
// records what each was asked.
type openCalls struct {
	mu        sync.Mutex
	activated []liveOptions
	devices   []string
	fallbacks []string
}

func swapOpen(t *testing.T, activate func(string, liveOptions) (*pcapHandle, error), fallback func(string) (*pcapHandle, error)) *openCalls {
	t.Helper()
	prevA, prevO := pcapActivateLive, pcapOpenLive
	t.Cleanup(func() { pcapActivateLive, pcapOpenLive = prevA, prevO })
	calls := &openCalls{}
	pcapActivateLive = func(device string, o liveOptions) (*pcapHandle, error) {
		calls.mu.Lock()
		calls.activated = append(calls.activated, o)
		calls.devices = append(calls.devices, device)
		calls.mu.Unlock()
		return activate(device, o)
	}
	pcapOpenLive = func(device string, snaplen int32, promisc bool, timeout time.Duration) (*pcapHandle, error) {
		calls.mu.Lock()
		calls.fallbacks = append(calls.fallbacks, device)
		calls.mu.Unlock()
		if snaplen != captureSnapLen || !promisc {
			t.Errorf("fallback open of %s with snaplen %d, promiscuous %v; want %d, true", device, snaplen, promisc, captureSnapLen)
		}
		return fallback(device)
	}
	return calls
}

func swapStats(t *testing.T, stats func(*pcapHandle) (pcapCounters, error)) {
	t.Helper()
	prev := pcapHandleStats
	t.Cleanup(func() { pcapHandleStats = prev })
	pcapHandleStats = stats
}

// captureLog collects what the package logs during a test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(b)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return b
}

// emptyCapture is a capture file with no packets: a handle the tests can open
// without privileges, that takes a filter, and that ends at once.
func emptyCapture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "empty.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return path
}

// The wiring, end to end through Start: the interface's capture handle is
// opened with the configured buffer, the whole-packet snapshot length, in
// promiscuous mode and blocking, as before; the follow handle with its own
// buffer and its read timeout; and the kernel's drop count, read while the
// capture runs, reaches Losses and the heartbeat's interface statistics.
func TestStartOpensWithTheBufferAndCountsKernelDrops(t *testing.T) {
	fakeHost(t, []Device{{Name: "eth0", Up: true}}, nil, false, nil)
	path := emptyCapture(t)
	calls := swapOpen(t,
		func(string, liveOptions) (*pcapHandle, error) { return pcapOpenOffline(path) },
		func(d string) (*pcapHandle, error) { return nil, errors.New("fallback used for " + d) })
	// The first reading of each handle, taken when its filter is set, says
	// 4: drops from before then, which are not counted. Every later one
	// says 13.
	var mu sync.Mutex
	read := map[*pcapHandle]bool{}
	swapStats(t, func(h *pcapHandle) (pcapCounters, error) {
		mu.Lock()
		defer mu.Unlock()
		if !read[h] {
			read[h] = true
			return pcapCounters{received: 50, dropped: 4}, nil
		}
		return pcapCounters{received: 100, dropped: 13}, nil
	})
	prevInterval := captureStatsInterval
	captureStatsInterval = 5 * time.Millisecond
	t.Cleanup(func() { captureStatsInterval = prevInterval })
	logs := captureLog(t)

	cfg := anyPortConfig(func(c *config.Config) {
		c.Capture.Interfaces = []string{"eth0"}
		c.Capture.BufferSize = 64 << 20
	})
	pc := NewPacketCapture(cfg)
	if err := pc.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Counted while the capture runs, not only at Stop: 9 on each handle,
	// the main handle's and the follow handle's added up.
	deadline := time.Now().Add(5 * time.Second)
	for pc.Losses().BufferFull != 18 {
		if time.Now().After(deadline) {
			pc.Stop()
			t.Fatalf("kernel drops while running = %d, want 18 (9 on each of the two handles)", pc.Losses().BufferFull)
		}
		time.Sleep(5 * time.Millisecond)
	}
	pc.Stop()

	calls.mu.Lock()
	defer calls.mu.Unlock()
	want := []liveOptions{
		{snapLen: captureSnapLen, promisc: true, timeout: pcapBlockForever, bufferSize: 64 << 20},
		{snapLen: captureSnapLen, promisc: true, timeout: pcapFollowReadTimeout, bufferSize: followCaptureBuffer},
	}
	if len(calls.activated) != len(want) {
		t.Fatalf("handles activated with %+v, want %+v", calls.activated, want)
	}
	for i := range want {
		if calls.activated[i] != want[i] || calls.devices[i] != "eth0" {
			t.Errorf("handle %d activated on %s with %+v, want eth0 with %+v", i, calls.devices[i], calls.activated[i], want[i])
		}
	}
	if len(calls.fallbacks) != 0 {
		t.Errorf("fell back to the library's default buffer for %v", calls.fallbacks)
	}
	if got := pc.Losses().BufferFull; got != 18 {
		t.Errorf("kernel drops after Stop = %d, want 18", got)
	}
	st := pc.GetInterfaceStats()
	if len(st) != 1 || st[0].DropCount != 18 {
		t.Fatalf("interface stats %+v, want a drop count of 18", st)
	}
	if !strings.Contains(logs.String(), "the kernel dropped 18 packets on eth0") || !strings.Contains(logs.String(), "capture.bufferSize") {
		t.Errorf("no log line naming the interface, the count and the setting:\n%s", logs.String())
	}
}

// A configured value below the default does not shrink the buffer.
func TestStartRaisesASmallBufferToTheDefault(t *testing.T) {
	fakeHost(t, []Device{{Name: "eth0", Up: true}}, nil, false, nil)
	calls := swapOpen(t,
		func(string, liveOptions) (*pcapHandle, error) { return nil, errors.New("refused") },
		func(string) (*pcapHandle, error) { return nil, errors.New("no such device") })
	captureLog(t)
	cfg := &config.Config{SensorID: "s"}
	cfg.Capture.Interfaces = []string{"eth0"}
	cfg.Capture.BufferSize = 1048576
	pc := NewPacketCapture(cfg)
	defer pc.Stop()
	if err := pc.Start(); err == nil || !strings.Contains(err.Error(), "no such device") {
		t.Fatalf("Start = %v, want the fallback's error", err)
	}
	if len(calls.activated) != 1 || calls.activated[0].bufferSize != config.DefaultCaptureBufferSize {
		t.Fatalf("activated with %+v, want one handle with the default buffer %d", calls.activated, config.DefaultCaptureBufferSize)
	}
	if len(calls.fallbacks) != 1 {
		t.Fatalf("fallback opens %v, want one", calls.fallbacks)
	}
}

// A system that cannot give the buffer must not stop the capture: the handle
// is opened as it always was, with the library's default buffer, and the log
// says so. When that fails too, the error is the one it has always been.
func TestABufferTheSystemRefusesFallsBackToTheLibraryDefault(t *testing.T) {
	dead, err := pcapOpenOffline(emptyCapture(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	logs := captureLog(t)
	calls := swapOpen(t,
		func(string, liveOptions) (*pcapHandle, error) {
			return nil, errors.New("can't create rx ring on packet socket")
		},
		func(string) (*pcapHandle, error) { return dead, nil })
	h, got, err := openLiveHandle("eth0", pcapBlockForever, 64<<20)
	if err != nil || h != dead || got != 0 {
		t.Fatalf("openLiveHandle = %v, %d, %v; want the fallback handle, buffer 0, no error", h, got, err)
	}
	if len(calls.fallbacks) != 1 || calls.fallbacks[0] != "eth0" {
		t.Fatalf("fallback opens %v, want one on eth0", calls.fallbacks)
	}
	if l := logs.String(); !strings.Contains(l, "64 MiB capture buffer could not be set up on eth0") || !strings.Contains(l, "can't create rx ring") || !strings.Contains(l, "default buffer") {
		t.Fatalf("no log line saying the buffer was refused and why:\n%s", l)
	}

	swapOpen(t,
		func(string, liveOptions) (*pcapHandle, error) { return nil, errors.New("refused") },
		func(string) (*pcapHandle, error) {
			return nil, errors.New("eth0: You don't have permission to perform this capture on that device")
		})
	if _, _, err := openLiveHandle("eth0", pcapBlockForever, 64<<20); err == nil || !strings.Contains(err.Error(), "permission") {
		t.Fatalf("openLiveHandle = %v, want the open error itself", err)
	}
}

// Linux's "any" device has no promiscuous mode; asking for it is a warning
// from pcap_activate, which the two-step open takes for a failure.
func TestTheAnyDeviceIsNotAskedForPromiscuousMode(t *testing.T) {
	calls := swapOpen(t,
		func(string, liveOptions) (*pcapHandle, error) { return nil, errors.New("refused") },
		func(string) (*pcapHandle, error) { return nil, errors.New("refused") })
	captureLog(t)
	_, _, _ = openLiveHandle("any", pcapBlockForever, 1<<20)
	_, _, _ = openLiveHandle("eth0", pcapBlockForever, 1<<20)
	if calls.activated[0].promisc || !calls.activated[1].promisc {
		t.Fatalf("promiscuous: any %v, eth0 %v; want false, true", calls.activated[0].promisc, calls.activated[1].promisc)
	}
}

// The counting itself: drops since the last reading are added, the 32-bit
// counters may wrap, only the main handle's interface drops count (both
// handles report the same interface counters), and the log is rate-limited
// per interface but always has the last word.
func TestKernelDropsAreCountedAndLogged(t *testing.T) {
	main, follow := new(pcapHandle), new(pcapHandle)
	// What the handles had dropped when their filters were set is not
	// counted.
	next := map[*pcapHandle]pcapCounters{
		main:   {dropped: 5, ifDropped: 1},
		follow: {dropped: 1, ifDropped: 1},
	}
	swapStats(t, func(h *pcapHandle) (pcapCounters, error) { return next[h], nil })
	logs := captureLog(t)

	pc := NewPacketCapture(&config.Config{SensorID: "s"})
	defer pc.cancel()
	pc.countHandle(main, "eth0", false, 16<<20)
	pc.countHandle(follow, "eth0", true, followCaptureBuffer)
	t0 := time.Unix(1000, 0)
	next[main] = pcapCounters{dropped: 15, ifDropped: 4}
	next[follow] = pcapCounters{dropped: 3, ifDropped: 4}

	pc.readCaptureStats(t0, false)
	if l := pc.Losses(); l.BufferFull != 12 || l.Interface != 3 {
		t.Fatalf("losses %+v, want 12 buffer and 3 interface", l)
	}
	if n := strings.Count(logs.String(), "the kernel dropped 12 packets on eth0"); n != 1 || !strings.Contains(logs.String(), "16 MiB") {
		t.Fatalf("want one line for the first drops, naming the buffer:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "interface eth0 or its driver dropped 3 packets") {
		t.Fatalf("no line for the interface's drops:\n%s", logs.String())
	}

	next[main] = pcapCounters{dropped: 30, ifDropped: 4}
	pc.readCaptureStats(t0.Add(5*time.Second), false)
	if got := pc.Losses().BufferFull; got != 27 {
		t.Fatalf("buffer drops %d, want 27", got)
	}
	if strings.Contains(logs.String(), "dropped 15 packets") {
		t.Fatalf("logged again within %s:\n%s", lossLogInterval, logs.String())
	}
	pc.readCaptureStats(t0.Add(10*time.Second), true)
	if !strings.Contains(logs.String(), "the kernel dropped 15 packets on eth0 (27 since the capture started)") {
		t.Fatalf("the final reading did not log the drops held back:\n%s", logs.String())
	}

	// The heartbeat: queue drops and kernel drops together, over the
	// packets the filter admitted.
	pc.packetCount, pc.dropCount = 100, 1
	st := pc.GetInterfaceStats()[0]
	if st.PacketCount != 100 || st.DropCount != 28 {
		t.Fatalf("interface stats %+v, want 100 packets and 28 drops", st)
	}
	if want := 28.0 / 127.0 * 100; math.Abs(st.DropRatePct-want) > 1e-9 {
		t.Fatalf("drop rate %v, want %v", st.DropRatePct, want)
	}

	// A counter that wrapped at 2^32 still counts up.
	if got := countUp(math.MaxUint32-5, 10); got != 16 {
		t.Fatalf("countUp across the wrap = %d, want 16", got)
	}
}

// A handle's counters are never read once Stop has closed it (a use of freed
// memory in the capture library), and Stop reads them once more before it
// does, so the drops since the last periodic reading are not lost.
func TestStopReadsTheKernelCountsBeforeClosingTheHandles(t *testing.T) {
	dead, err := pcapOpenOffline(emptyCapture(t))
	if err != nil {
		t.Fatal(err)
	}
	pc := NewPacketCapture(&config.Config{SensorID: "s"})
	drops := uint32(0)
	swapStats(t, func(*pcapHandle) (pcapCounters, error) {
		// The caller holds handleMu.
		if pc.handlesClosed {
			t.Error("counters read from a closed handle")
		}
		return pcapCounters{dropped: drops}, nil
	})
	captureLog(t)
	pc.handles = append(pc.handles, dead)
	pc.countHandle(dead, "eth0", false, 16<<20)
	drops = 7
	pc.Stop()
	if got := pc.Losses().BufferFull; got != 7 {
		t.Fatalf("buffer drops after Stop = %d, want 7 (Stop did not read the counters before closing)", got)
	}
	pc.readCaptureStats(time.Now(), true)
	if got := pc.Losses().BufferFull; got != 7 {
		t.Fatalf("buffer drops %d after a reading on closed handles, want 7", got)
	}
}
