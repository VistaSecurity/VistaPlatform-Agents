package capture

import (
	"context"
	"crypto/md5"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/tcpassembly"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/cache"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/config"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/crypto"
	sensordisc "github.com/vistasecurity/vistaplatform-agents/internal/sensor/discovery"
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/models"
	"github.com/vistasecurity/vistaplatform-agents/shared/hostobs"
	"github.com/vistasecurity/vistaplatform-agents/shared/otsecurity"
)

// capturedPacket pairs a raw packet with the interface it arrived on
type capturedPacket struct {
	pkt   gopacket.Packet
	iface string
}

// PacketCapture handles network packet capture
type PacketCapture struct {
	config     *config.Config
	interfaces []string
	handles    []*pcapHandle
	// followHandles are the second handle of each interface: the ones that
	// read the endpoints being followed. See startFollowing.
	followHandles []*pcapHandle
	// handleMu serialises closing the handles with changing their filters;
	// handlesClosed is set once Stop has closed them.
	handleMu      sync.Mutex
	handlesClosed bool
	// counted are the live handles whose counters are read, and lossLogs
	// the drops on each interface not yet logged; both under handleMu. See
	// capture_buffer.go.
	counted  []*countedHandle
	lossLogs map[string]*lossLog
	// mainBuffer is the kernel buffer asked for each interface's capture
	// handle (capture.bufferSize, see mainBufferSize).
	mainBuffer int
	// plan is the capture filter in parts; follower is the set of endpoints
	// added to it while a record of theirs is incomplete (follow.go). follower
	// is nil when no handshake is recognised by content, and when a capture
	// file is read (a file is not filtered).
	plan          capturePlan
	follower      *endpointFollower
	filterChanges int64
	// readRetries counts the reads of a follow handle that failed with an
	// error worth trying again. A read that only timed out is not one.
	readRetries int64
	// followedPackets counts the packets read through the follow handles.
	followedPackets int64
	// followInterval is the least time between two changes of one handle's
	// filter, so a burst of endpoints learned together costs one change.
	followInterval    time.Duration
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup // captureInterface goroutines
	workerWg          sync.WaitGroup // runWorker goroutines
	flushWg           sync.WaitGroup // the periodic stale-flush goroutine
	statsWg           sync.WaitGroup // the goroutine that reads the handles' counters
	stopOnce          sync.Once
	discoveries       chan *models.CryptoDiscovery
	errors            chan error
	cache             *cache.ConnectionCache // Connection deduplication cache
	lanes             []chan capturedPacket  // one bounded queue per worker; see laneFor
	assembler         *tcpassembly.Assembler
	streamFactory     *TLSStreamFactory
	sshStreamFactory  *SSHStreamFactory
	sshAssembler      *tcpassembly.Assembler
	starttlsFactory   *STARTTLSStreamFactory
	starttlsAssembler *tcpassembly.Assembler
	smbFactory        *SMBStreamFactory
	smbAssembler      *tcpassembly.Assembler
	// anyPort recognises handshakes on ports no table names; nil when
	// capture.anyPortHandshakes is off. See anyport.go.
	anyPort            *anyPortFlows
	kerberosTCPFactory *KerberosTCPStreamFactory
	krbTCPAssembler    *tcpassembly.Assembler
	modbusFactory      *ModbusStreamFactory
	modbusAssembler    *tcpassembly.Assembler
	mmsFactory         *MMSStreamFactory
	mmsAssembler       *tcpassembly.Assembler
	dnp3Factory        *DNP3StreamFactory
	dnp3Assembler      *tcpassembly.Assembler
	opcuaFactory       *OPCUAStreamFactory
	opcuaAssembler     *tcpassembly.Assembler
	enipFactory        *ENIPStreamFactory
	enipAssembler      *tcpassembly.Assembler
	hartipFactory      *HARTIPStreamFactory
	hartipAssembler    *tcpassembly.Assembler
	// otTLS tells TLS from plaintext on the industrial ports; otTLSAssembler
	// reassembles what no plaintext decoder takes there: the servers' half of
	// each connection, and both halves where the decoder is off. See ot_tls.go.
	otTLS          *otConnections
	otTLSAssembler *tcpassembly.Assembler
	starttlsPorts  []int         // resolved list (defaults applied) for routing + factory parity
	extraTLSPorts  extraTLSPorts // capture.extraPortsToMonitor, classified as TLS (never overrides a built-in port)
	// hostObs decodes ARP/DHCP/mDNS/NetBIOS/DNS/LLDP/CDP into host
	// observations on its own goroutine. nil when the feature is off, which
	// is the only condition the capture path checks — see Offer.
	hostObs *hostObsPipeline
	// stopHostObs ends the host-observation pipeline. It has its own context
	// so Stop can end it after the workers, which still Offer it frames.
	stopHostObs  context.CancelFunc
	assemblerMu  sync.Mutex // protects assemblers (not concurrent-safe)
	failedMu     sync.Mutex
	failedIfaces []string // interfaces that failed to open, failed their BPF filter, or lost their packet source
	packetCount  int64    // atomic counter: packets read from the capture handles
	dropCount    int64    // atomic counter: packets read and then dropped because the decoders' queue was full
	// bufferDrops and ifaceDrops (atomic) are what the kernel dropped with a
	// capture buffer full, and what the interfaces dropped, as their
	// counters last said (readCaptureStats).
	bufferDrops int64
	ifaceDrops  int64
}

// liveDiscoveryBuffer is the discoveries channel's depth for live capture.
const liveDiscoveryBuffer = 1000

// fileDiscoveryBuffer is its depth when reading a capture file. Every decoder
// hands a discovery off without blocking and drops it when the channel is
// full, which is right for live traffic and wrong for a file: a file must
// decode the same every run. RunFile keeps the channel at most half full
// while it reads, but the final flush emits one discovery per open flow (and
// one per coalesced host) at once, so the channel must hold that burst.
const fileDiscoveryBuffer = 1 << 16

// NewPacketCapture creates a new packet capture instance
func NewPacketCapture(cfg *config.Config) *PacketCapture {
	return newPacketCapture(cfg, liveDiscoveryBuffer)
}

// NewFileCapture is NewPacketCapture for reading a capture file with RunFile:
// the same decoders, with a discoveries channel deep enough for the flush at
// the end of the file.
func NewFileCapture(cfg *config.Config) *PacketCapture {
	return newPacketCapture(cfg, fileDiscoveryBuffer)
}

func newPacketCapture(cfg *config.Config, discoveryBuffer int) *PacketCapture {
	ctx, cancel := context.WithCancel(context.Background())
	workerCount := runtime.NumCPU()

	dedupTTL := time.Duration(cfg.Capture.DedupTTLMinutes) * time.Minute

	discoveries := make(chan *models.CryptoDiscovery, discoveryBuffer)
	connCache := cache.NewConnectionCache(dedupTTL, 100000)

	// STARTTLS ports (defaults when unset) — used for BPF, routing, STARTTLS factory, and TLS factory
	starttlsPorts := cfg.Capture.STARTTLSPorts
	if len(starttlsPorts) == 0 {
		starttlsPorts = []int{25, 143, 110, 5432, 3306, 21, 5222, 389}
	}

	extraPorts := newExtraTLSPorts(cfg.Capture.ExtraPortsToMonitor)

	streamFactory := NewTLSStreamFactory(discoveries, cfg.SensorID, connCache, cfg.Capture.EnableSTARTTLS, starttlsPorts, extraPorts)
	if cfg.Capture.RecordPerServerName {
		streamFactory.enableServerNames(dedupTTL)
	}
	var anyPort *anyPortFlows
	if anyPortEnabled(cfg) {
		anyPort = newAnyPortFlows()
		streamFactory.anyPort = anyPort
	}
	pool := tcpassembly.NewStreamPool(streamFactory)
	assembler := tcpassembly.NewAssembler(pool)
	assembler.MaxBufferedPagesPerConnection = 16
	assembler.MaxBufferedPagesTotal = 1000

	sshStreamFactory := NewSSHStreamFactory(discoveries, cfg.SensorID, connCache)
	sshStreamFactory.isServerPort = func(port int) bool {
		return getProtocolFromPort(port, cfg.Capture.EnableSTARTTLS, starttlsPorts) == protoSSH
	}
	sshStreamFactory.anyPort = anyPort
	sshPool := tcpassembly.NewStreamPool(sshStreamFactory)
	sshAssembler := tcpassembly.NewAssembler(sshPool)
	sshAssembler.MaxBufferedPagesPerConnection = 8
	sshAssembler.MaxBufferedPagesTotal = 500
	var starttlsFactory *STARTTLSStreamFactory
	var starttlsAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableSTARTTLS {
		starttlsFactory = NewSTARTTLSStreamFactory(streamFactory, starttlsPorts)
		starttlsPool := tcpassembly.NewStreamPool(starttlsFactory)
		starttlsAssembler = tcpassembly.NewAssembler(starttlsPool)
		starttlsAssembler.MaxBufferedPagesPerConnection = 8
		starttlsAssembler.MaxBufferedPagesTotal = 500
	}
	var smbFactory *SMBStreamFactory
	var smbAssemblerInst *tcpassembly.Assembler
	if cfg.Capture.EnableSMB {
		smbFactory = NewSMBStreamFactory(discoveries, cfg.SensorID, connCache)
		smbPool := tcpassembly.NewStreamPool(smbFactory)
		smbAssemblerInst = tcpassembly.NewAssembler(smbPool)
		smbAssemblerInst.MaxBufferedPagesPerConnection = 8
		smbAssemblerInst.MaxBufferedPagesTotal = 500
	}
	var krbTCPFactory *KerberosTCPStreamFactory
	var krbTCPAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableKerberos {
		krbTCPFactory = NewKerberosTCPStreamFactory(discoveries, cfg.SensorID)
		krbPool := tcpassembly.NewStreamPool(krbTCPFactory)
		krbTCPAssembler = tcpassembly.NewAssembler(krbPool)
		krbTCPAssembler.MaxBufferedPagesPerConnection = 8
		krbTCPAssembler.MaxBufferedPagesTotal = 500
	}
	// Industrial ports: each decoder below is fed through otTLS, which tells
	// TLS from plaintext per connection. See ot_tls.go.
	otTLS := newOTConnections(streamFactory)
	otTLSAssembler := tcpassembly.NewAssembler(tcpassembly.NewStreamPool(otTLS.decoder(nil)))
	otTLSAssembler.MaxBufferedPagesPerConnection = 16
	otTLSAssembler.MaxBufferedPagesTotal = 1000
	var modbusFactory *ModbusStreamFactory
	var modbusAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableModbus {
		modbusFactory = NewModbusStreamFactory(discoveries, cfg.SensorID, connCache)
		modbusPool := tcpassembly.NewStreamPool(otTLS.decoder(modbusFactory))
		modbusAssembler = tcpassembly.NewAssembler(modbusPool)
		modbusAssembler.MaxBufferedPagesPerConnection = 4
		modbusAssembler.MaxBufferedPagesTotal = 200
	}
	var mmsFactory *MMSStreamFactory
	var mmsAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableMMS {
		mmsFactory = NewMMSStreamFactory(discoveries, cfg.SensorID, connCache)
		mmsPool := tcpassembly.NewStreamPool(otTLS.decoder(mmsFactory))
		mmsAssembler = tcpassembly.NewAssembler(mmsPool)
		mmsAssembler.MaxBufferedPagesPerConnection = 8
		mmsAssembler.MaxBufferedPagesTotal = 500
	}
	var dnp3Factory *DNP3StreamFactory
	var dnp3Assembler *tcpassembly.Assembler
	if cfg.Capture.EnableDNP3 {
		dnp3Factory = NewDNP3StreamFactory(discoveries, cfg.SensorID, connCache)
		dnp3Pool := tcpassembly.NewStreamPool(otTLS.decoder(dnp3Factory))
		dnp3Assembler = tcpassembly.NewAssembler(dnp3Pool)
		dnp3Assembler.MaxBufferedPagesPerConnection = 8
		dnp3Assembler.MaxBufferedPagesTotal = 500
	}
	var opcuaFactory *OPCUAStreamFactory
	var opcuaAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableOPCUA {
		opcuaFactory = NewOPCUAStreamFactory(discoveries, cfg.SensorID, connCache)
		opcuaPool := tcpassembly.NewStreamPool(otTLS.decoder(opcuaFactory))
		opcuaAssembler = tcpassembly.NewAssembler(opcuaPool)
		opcuaAssembler.MaxBufferedPagesPerConnection = 8
		opcuaAssembler.MaxBufferedPagesTotal = 500
	}
	var enipFactory *ENIPStreamFactory
	var enipAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableENIP {
		enipFactory = NewENIPStreamFactory(discoveries, cfg.SensorID, connCache)
		enipPool := tcpassembly.NewStreamPool(otTLS.decoder(enipFactory))
		enipAssembler = tcpassembly.NewAssembler(enipPool)
		enipAssembler.MaxBufferedPagesPerConnection = 8
		enipAssembler.MaxBufferedPagesTotal = 500
	}
	var hartipFactory *HARTIPStreamFactory
	var hartipAssembler *tcpassembly.Assembler
	if cfg.Capture.EnableHARTIP {
		hartipFactory = NewHARTIPStreamFactory(discoveries, cfg.SensorID, connCache)
		hartipPool := tcpassembly.NewStreamPool(otTLS.decoder(hartipFactory))
		hartipAssembler = tcpassembly.NewAssembler(hartipPool)
		hartipAssembler.MaxBufferedPagesPerConnection = 8
		hartipAssembler.MaxBufferedPagesTotal = 500
	}

	var hostObs *hostObsPipeline
	if cfg.Capture.HostObservation {
		hostObs = newHostObsPipeline(
			cfg.SensorID,
			discoveries,
			time.Duration(cfg.Capture.HostObservationWindowSeconds)*time.Second,
			hostObsConfig(cfg),
		)
	}

	return &PacketCapture{
		config:             cfg,
		interfaces:         cfg.Capture.Interfaces,
		ctx:                ctx,
		cancel:             cancel,
		discoveries:        discoveries,
		errors:             make(chan error, 100),
		cache:              connCache,
		lanes:              newLanes(workerCount),
		assembler:          assembler,
		streamFactory:      streamFactory,
		sshStreamFactory:   sshStreamFactory,
		sshAssembler:       sshAssembler,
		starttlsFactory:    starttlsFactory,
		starttlsAssembler:  starttlsAssembler,
		smbFactory:         smbFactory,
		smbAssembler:       smbAssemblerInst,
		anyPort:            anyPort,
		plan:               planCapture(cfg),
		followInterval:     time.Second,
		kerberosTCPFactory: krbTCPFactory,
		krbTCPAssembler:    krbTCPAssembler,
		modbusFactory:      modbusFactory,
		modbusAssembler:    modbusAssembler,
		mmsFactory:         mmsFactory,
		mmsAssembler:       mmsAssembler,
		dnp3Factory:        dnp3Factory,
		dnp3Assembler:      dnp3Assembler,
		opcuaFactory:       opcuaFactory,
		opcuaAssembler:     opcuaAssembler,
		enipFactory:        enipFactory,
		enipAssembler:      enipAssembler,
		otTLS:              otTLS,
		otTLSAssembler:     otTLSAssembler,
		hartipFactory:      hartipFactory,
		hartipAssembler:    hartipAssembler,
		starttlsPorts:      starttlsPorts,
		extraTLSPorts:      extraPorts,
		hostObs:            hostObs,
	}
}

// SetCache sets a custom connection cache (for testing or custom TTL)
func (pc *PacketCapture) SetCache(c *cache.ConnectionCache) {
	pc.cache = c
}

// GetCache returns the connection cache
func (pc *PacketCapture) GetCache() *cache.ConnectionCache {
	return pc.cache
}

// Start begins packet capture on all configured interfaces, or on the ones
// resolveTargets picks when none is configured.
func (pc *PacketCapture) Start() error {
	log.Printf("Starting packet capture on interfaces: %v", pc.interfaces)

	targets, unresolved, err := pc.resolveTargets()
	for _, f := range unresolved {
		log.Printf("Failed to start capture on interface %s: %v", f.Configured, f.Err)
		pc.noteFailedInterface(f.Configured)
	}
	if err != nil {
		return err
	}
	// Endpoints are followed only on a live capture: a capture file is read
	// unfiltered, so there is nothing to add to. Set before any handle is
	// open, so no packet is decoded without it.
	pc.enableFollowing()
	var note string
	pc.mainBuffer, note = mainBufferSize(pc.config.Capture.BufferSize)
	if note != "" {
		log.Print(note)
	}
	var openErrs []string
	for _, t := range targets {
		if err := pc.startInterfaceCapture(t.Device); err != nil {
			log.Printf("Failed to start capture on interface %s: %v", t.Configured, err)
			openErrs = append(openErrs, err.Error())
			pc.noteFailedInterface(t.Configured)
			continue
		}
		if t.Configured != t.Device {
			log.Printf("Capturing on %s (capture device %s)", t.Configured, t.Device)
		}
	}
	pc.settleFollowing()
	if failed := pc.FailedInterfaces(); len(failed) > 0 && len(pc.handles) > 0 {
		log.Printf("WARNING: capture is DEGRADED: %d of %d configured interfaces failed to start and are not being monitored: %v",
			len(failed), len(pc.interfaces), failed)
	}

	if len(pc.handles) == 0 {
		return fmt.Errorf("no interfaces available for capture: no capture device could be opened: %s%s",
			strings.Join(openErrs, "; "), openPermissionHint())
	}

	pc.startDecoders()

	workerCount := runtime.NumCPU()
	pc.startWorkers()
	pc.watchCaptureStats()

	// Periodically flush stale assembler streams
	pc.flushWg.Add(1)
	go func() {
		defer pc.flushWg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pc.ctx.Done():
				return
			case <-ticker.C:
				pc.flushStale(assemblerMaxIdle)
			}
		}
	}()

	log.Printf("Packet capture started on %d interfaces with %d workers", len(pc.handles), workerCount)
	return nil
}

// enableFollowing turns on following an endpoint whose record came out
// incomplete (follow.go), when handshakes are recognised by content at all.
func (pc *PacketCapture) enableFollowing() {
	if !anyPortEnabled(pc.config) {
		return
	}
	pc.follower = newEndpointFollower(pc.plan.wholeTCP)
	pc.streamFactory.setFollower(pc.follower)
	pc.sshStreamFactory.setFollower(pc.follower)
}

// settleFollowing turns following off again when no interface got its second
// handle: an endpoint would be counted as followed and never be read.
func (pc *PacketCapture) settleFollowing() {
	if pc.follower == nil || len(pc.followHandles) > 0 {
		return
	}
	log.Printf("Warning: no second capture handle could be opened; endpoints with an incomplete record are not captured whole")
	pc.follower = nil
	pc.streamFactory.setFollower(nil)
	pc.sshStreamFactory.setFollower(nil)
}

// startDecoders starts what decodes packets besides the assemblers, which
// need no goroutine: the host-observation pipeline. Shared by Start and
// RunFile so a file is decoded by exactly what decodes live traffic.
func (pc *PacketCapture) startDecoders() {
	if pc.hostObs != nil {
		ctx, cancel := context.WithCancel(context.Background())
		pc.stopHostObs = cancel
		pc.hostObs.Start(ctx)
		log.Printf("Passive host observation enabled (coalescing window %s, DNS decoder %s)",
			pc.hostObs.window, enabledWord(pc.hostObs.decoders.DNS))
	}
}

// assemblerMaxIdle is how long a TCP flow may sit idle before its assembler
// state and its factory session are evicted.
const assemblerMaxIdle = 30 * time.Second

// flushStale evicts idle state everywhere it accumulates. Each factory's
// FlushOldSessions only trims its own session map; a flow that never sees a
// FIN or RST stays in the tcpassembly.Assembler's connection table until
// FlushOlderThan closes it, so both have to run. The assemblers are not safe
// for concurrent use, hence assemblerMu.
func (pc *PacketCapture) flushStale(maxAge time.Duration) {
	pc.flushAssemblersOlderThan(time.Now().Add(-maxAge))

	pc.streamFactory.FlushOldSessions(maxAge)
	pc.sshStreamFactory.FlushOldSessions(maxAge)
	if pc.starttlsFactory != nil {
		pc.starttlsFactory.FlushOldSessions(maxAge)
	}
	if pc.smbFactory != nil {
		pc.smbFactory.FlushOldSessions(maxAge)
	}
	if pc.kerberosTCPFactory != nil {
		pc.kerberosTCPFactory.FlushOldSessions(maxAge)
	}
	if pc.modbusFactory != nil {
		pc.modbusFactory.FlushOldSessions(maxAge)
	}
	if pc.mmsFactory != nil {
		pc.mmsFactory.FlushOldSessions(maxAge)
	}
	if pc.dnp3Factory != nil {
		pc.dnp3Factory.FlushOldSessions(maxAge)
	}
	if pc.opcuaFactory != nil {
		pc.opcuaFactory.FlushOldSessions(maxAge)
	}
	if pc.enipFactory != nil {
		pc.enipFactory.FlushOldSessions(maxAge)
	}
	if pc.hartipFactory != nil {
		pc.hartipFactory.FlushOldSessions(maxAge)
	}
}

// flushAssemblersOlderThan closes every TCP flow whose last packet is older
// than cutoff, in packet time: the assemblers keep each connection's last
// timestamp from the packets themselves.
func (pc *PacketCapture) flushAssemblersOlderThan(cutoff time.Time) {
	pc.assemblerMu.Lock()
	defer pc.assemblerMu.Unlock()
	for _, a := range []*tcpassembly.Assembler{
		// First: a server's half that is TLS keeps the client's half, flushed
		// after it, from being read as plaintext.
		pc.otTLSAssembler,
		pc.assembler, pc.sshAssembler, pc.starttlsAssembler, pc.smbAssembler,
		pc.krbTCPAssembler, pc.modbusAssembler, pc.mmsAssembler, pc.dnp3Assembler,
		pc.opcuaAssembler, pc.enipAssembler, pc.hartipAssembler,
	} {
		if a != nil {
			a.FlushOlderThan(cutoff)
		}
	}
	pc.otTLS.evictOlderThan(cutoff)
	if pc.anyPort != nil {
		pc.anyPort.evictOlderThan(cutoff)
	}
}

// newLanes makes the workers' queues: one each, so that a worker reads the
// packets given to it in the order they were captured.
func newLanes(workers int) []chan capturedPacket {
	if workers < 1 {
		workers = 1
	}
	depth := workers * 64
	if depth < 256 {
		depth = 256
	}
	lanes := make([]chan capturedPacket, workers)
	for i := range lanes {
		lanes[i] = make(chan capturedPacket, depth)
	}
	return lanes
}

// laneFor picks the worker for a packet: every packet of one connection, in
// both directions, goes to the same one.
//
// The workers used to share a single queue, so two packets captured a
// millisecond apart could be decoded in either order. A decoder that reads
// both halves of a handshake cannot live with that: the client's FIN was
// decoded before the server's hello it followed, and the record was written
// without the server's answer; a server's key exchange was decoded before the
// identification string that preceded it, and a stream that began there had no
// place for the earlier bytes. One worker per connection keeps capture order
// where it matters and still spreads different connections across the pool.
//
// gopacket's FastHash is the same for A->B and B->A, and so is the XOR of two
// of them. A frame with no network layer (ARP, LLDP) is spread by its link
// addresses.
func laneFor(packet gopacket.Packet, lanes int) int {
	if lanes <= 1 || packet == nil {
		return 0
	}
	var h uint64
	if nl := packet.NetworkLayer(); nl != nil {
		h = nl.NetworkFlow().FastHash()
		if tl := packet.TransportLayer(); tl != nil {
			h ^= tl.TransportFlow().FastHash()
		}
	} else if ll := packet.LinkLayer(); ll != nil {
		h = ll.LinkFlow().FastHash()
	}
	return int(h % uint64(lanes))
}

// enqueue hands a packet to its connection's worker. It never blocks the
// capture loop: when that worker's queue is full the packet is dropped and
// counted, and false is returned.
func (pc *PacketCapture) enqueue(packet gopacket.Packet, iface string) bool {
	select {
	case pc.lanes[laneFor(packet, len(pc.lanes))] <- capturedPacket{pkt: packet, iface: iface}:
		return true
	default:
		atomic.AddInt64(&pc.dropCount, 1)
		return false
	}
}

// startWorkers starts one worker per lane. The workers exit when Stop closes
// the lanes, and Stop waits for them.
func (pc *PacketCapture) startWorkers() {
	for _, lane := range pc.lanes {
		pc.workerWg.Add(1)
		go func(lane <-chan capturedPacket) {
			defer pc.workerWg.Done()
			pc.runWorker(lane)
		}(lane)
	}
}

// Stop stops packet capture. The order matters, because everything below
// writes to pc.discoveries and closing it under a writer panics the sensor
// (send on a closed channel):
//
//  1. cancel and close the handles, then wait for the capture goroutines, so
//     nothing new enters the worker queue;
//  2. close the queue and wait for the workers to finish the packets already
//     in it (they feed the assemblers and emit UDP discoveries);
//  3. wait for the periodic flush, which also emits;
//  4. flush every assembler, now that no worker can add to one, so the
//     packets that were still queued are included;
//  5. let the host-observation pipeline drain its last window;
//  6. only then close the channels.
//
// Stop is safe to call more than once.
func (pc *PacketCapture) Stop() {
	pc.stopOnce.Do(pc.stop)
}

func (pc *PacketCapture) stop() {
	log.Println("Stopping packet capture...")
	pc.cancel()

	// The kernel's last counts, while the handles are still open: what was
	// dropped since the last periodic reading would otherwise go unreported.
	pc.readCaptureStats(time.Now(), true)
	// Close all handles — unblocks captureInterface goroutines blocked on Packets()
	pc.closeHandles()
	pc.wg.Wait()
	pc.statsWg.Wait()

	for _, lane := range pc.lanes {
		close(lane)
	}
	pc.workerWg.Wait()
	pc.flushWg.Wait()

	pc.assemblerMu.Lock()
	pc.otTLSAssembler.FlushAll() // before the OT decoders: see flushAssemblersOlderThan
	pc.assembler.FlushAll()
	pc.sshAssembler.FlushAll()
	if pc.starttlsAssembler != nil {
		pc.starttlsAssembler.FlushAll()
	}
	if pc.smbAssembler != nil {
		pc.smbAssembler.FlushAll()
	}
	if pc.krbTCPAssembler != nil {
		pc.krbTCPAssembler.FlushAll()
	}
	if pc.modbusAssembler != nil {
		pc.modbusAssembler.FlushAll()
	}
	if pc.mmsAssembler != nil {
		pc.mmsAssembler.FlushAll()
	}
	if pc.dnp3Assembler != nil {
		pc.dnp3Assembler.FlushAll()
	}
	if pc.opcuaAssembler != nil {
		pc.opcuaAssembler.FlushAll()
	}
	if pc.enipAssembler != nil {
		pc.enipAssembler.FlushAll()
	}
	if pc.hartipAssembler != nil {
		pc.hartipAssembler.FlushAll()
	}
	pc.assemblerMu.Unlock()

	// The host-observation pipeline writes to pc.discoveries, so it has to
	// finish its shutdown drain before that channel is closed — otherwise the
	// final window's observations are a send on a closed channel.
	if pc.stopHostObs != nil {
		pc.stopHostObs()
		pc.hostObs.Stop()
	}
	close(pc.discoveries)
	close(pc.errors)
	if pc.anyPort != nil {
		log.Printf("Connections recognised by their handshake on ports no table lists: %s", pc.anyPort.summary())
	}
	if pc.follower != nil {
		log.Printf("Endpoints captured whole after an incomplete record: %s; %d packets read from them; their filter was changed %d times",
			pc.follower.summary(), atomic.LoadInt64(&pc.followedPackets), atomic.LoadInt64(&pc.filterChanges))
	}
	if n := atomic.LoadInt64(&pc.readRetries); n > 0 {
		log.Printf("Reads of a second capture handle that failed and were tried again: %d", n)
	}
	log.Println("Packet capture stopped")
}

// GetDiscoveries returns the discoveries channel (read-only).
func (pc *PacketCapture) GetDiscoveries() <-chan *models.CryptoDiscovery {
	return pc.discoveries
}

// GetDiscoveriesWritable returns the discoveries channel for writing.
// Used by the TLS enricher to inject enrichment discoveries into the same
// pipeline as passive discoveries.
func (pc *PacketCapture) GetDiscoveriesWritable() chan<- *models.CryptoDiscovery {
	return pc.discoveries
}

// noteFailedInterface records an interface that is not being captured.
func (pc *PacketCapture) noteFailedInterface(iface string) {
	pc.failedMu.Lock()
	defer pc.failedMu.Unlock()
	for _, f := range pc.failedIfaces {
		if f == iface {
			return
		}
	}
	pc.failedIfaces = append(pc.failedIfaces, iface)
}

// FailedInterfaces lists the configured interfaces that are not being
// captured: they failed to open, rejected the BPF filter, or their packet
// source closed at run time.
func (pc *PacketCapture) FailedInterfaces() []string {
	pc.failedMu.Lock()
	defer pc.failedMu.Unlock()
	return append([]string(nil), pc.failedIfaces...)
}

// GetErrors returns the errors channel
func (pc *PacketCapture) GetErrors() <-chan error {
	return pc.errors
}

// GetStats returns the packets read from the capture handles, and those of
// them dropped because the decoders' queue was full. What the kernel dropped
// before the sensor could read it is in Losses.
func (pc *PacketCapture) GetStats() (packetCount, dropCount int64) {
	return atomic.LoadInt64(&pc.packetCount), atomic.LoadInt64(&pc.dropCount)
}

// HostObservationMetrics returns the passive host-observation counters for the
// heartbeat, or nil when the feature is off.
//
// The drop counters are the point. A decoder that is running but shedding every
// frame looks exactly like one that is running and finding nothing, and only
// these numbers tell the operator which they have.
func (pc *PacketCapture) HostObservationMetrics() map[string]interface{} {
	if pc.hostObs == nil {
		return nil
	}
	return pc.hostObs.Metrics()
}

// GetInterfaceStats returns packet statistics as a list of per-interface entries.
// Currently returns a single aggregate entry covering all interfaces.
//
// PacketCount is the packets read from the capture handles. DropCount is the
// packets the capture filter admitted that no decoder saw: those the kernel
// dropped because a capture buffer was full, and those read and then dropped
// because the decoders' queue was full. DropRatePct is DropCount over the
// packets admitted, PacketCount plus the kernel's drops (a queue drop was
// read, so PacketCount already holds it). What the interface itself dropped
// is not in either: it covers traffic the filter would not have admitted.
func (pc *PacketCapture) GetInterfaceStats() []models.InterfaceStatEntry {
	pkt := atomic.LoadInt64(&pc.packetCount)
	kernel := atomic.LoadInt64(&pc.bufferDrops)
	drop := atomic.LoadInt64(&pc.dropCount) + kernel
	total := pkt + kernel
	dropRate := 0.0
	if total > 0 {
		dropRate = float64(drop) / float64(total) * 100.0
	}
	return []models.InterfaceStatEntry{
		{
			InterfaceName: "aggregate",
			PacketCount:   pkt,
			DropCount:     drop,
			DropRatePct:   dropRate,
		},
	}
}

// buildBPFFilter assembles the capture filter from the enabled features.
//
// Extracted from startInterfaceCapture so it can be tested without opening a
// live handle. A filter term missing for an enabled decoder is invisible at
// runtime: the decoder runs, reports success and never receives a frame.
func buildBPFFilter(cfg *config.Config) string {
	return planCapture(cfg).filter()
}

// capturePlan is the capture filter with what a running capture needs to
// know about it: which TCP ports it already admits whole.
type capturePlan struct {
	// base are the port and protocol terms.
	base []string
	// anyPort are the terms that match the start of a handshake on any port.
	// They read the payload, and a filter that reads past the end of a packet
	// rejects it whatever terms follow, so everything else goes before them.
	anyPort []string
	// wholeTCP are the TCP ports base admits whole.
	wholeTCP map[int]bool
}

// filter is the filter expression of the capture handle. It never changes
// while the capture runs; endpoints being followed are read through a handle
// of their own (follow.go).
func (p capturePlan) filter() string {
	parts := make([]string, 0, len(p.base)+len(p.anyPort))
	parts = append(parts, p.base...)
	parts = append(parts, p.anyPort...)
	return strings.Join(parts, " or ")
}

// planCapture assembles the capture filter from the enabled features.
func planCapture(cfg *config.Config) capturePlan {
	// Build BPF filter for crypto-related traffic.
	// Base set covers the most common TLS/SSH ports; operators can extend via config.
	basePorts := []string{"443", "22", "993", "995", "465", "587", "636", "5671", "8443", "853"}
	// UDP ports for QUIC, IKE/IPsec, and WireGuard
	udpParts := []string{"udp port 443", "udp port 500", "udp port 4500"}
	if cfg.Capture.EnableWireGuard {
		udpParts = append(udpParts, "udp port 51820")
	}
	if cfg.Capture.EnableOpenVPN {
		udpParts = append(udpParts, "udp port 1194")
	}
	if cfg.Capture.EnableKerberos {
		udpParts = append(udpParts, "udp port 88")
	}
	// With capture.handshakePacketsOnly the TLS and SSH ports are not admitted
	// whole: hsPorts collects them for handshakeOnlyPortTerm instead.
	handshakeOnly := cfg.Capture.HandshakePacketsOnly
	var hsPorts []string
	// TCP 3389 for RDP (which uses TLS over TCP), TCP 445 for SMB, TCP 88 for Kerberos
	tcpExtra := []string{"tcp port 3389"}
	if handshakeOnly {
		hsPorts = append(append(hsPorts, basePorts...), "3389")
		tcpExtra = nil
	}
	if cfg.Capture.EnableSMB {
		tcpExtra = append(tcpExtra, "tcp port 445")
	}
	if cfg.Capture.EnableKerberos {
		tcpExtra = append(tcpExtra, "tcp port 88")
	}
	// Modbus/TCP on 502 routes to the Modbus assembler; Modbus/TLS on 802
	// routes to the existing TLS assembler (handled automatically by the
	// "TLS" protocol classification once 802 is in getProtocolFromPort).
	if cfg.Capture.EnableModbus {
		tcpExtra = append(tcpExtra, "tcp port 502")
		if handshakeOnly {
			hsPorts = append(hsPorts, "802")
		} else {
			tcpExtra = append(tcpExtra, "tcp port 802")
		}
	}
	// MMS / ICCP on 102, plaintext or inside TLS (IEC 62351-3). This port and
	// the industrial ones below are always admitted whole: which of the two a
	// connection is gets decided from its first bytes (ot_tls.go).
	if cfg.Capture.EnableMMS {
		tcpExtra = append(tcpExtra, "tcp port 102")
	}
	// DNP3 on TCP port 20000 — passive only (no safe well-known active probe).
	// Also capture UDP 20000 for the (less common) UDP DNP3 path.
	if cfg.Capture.EnableDNP3 {
		tcpExtra = append(tcpExtra, "tcp port 20000")
		udpParts = append(udpParts, "udp port 20000")
	}
	// OPC UA Binary on TCP 4840 — passive HEL/ACK detection plus OPN
	// SecurityPolicy URI extraction.
	if cfg.Capture.EnableOPCUA {
		tcpExtra = append(tcpExtra, "tcp port 4840")
	}
	// EtherNet/IP CIP on TCP 44818 — passive encapsulation-header detection.
	// CIP Security (TLS-wrapped EtherNet/IP) goes through the TLS assembler.
	if cfg.Capture.EnableENIP {
		tcpExtra = append(tcpExtra, "tcp port 44818")
	}
	// HART-IP (HCF Spec 85) on TCP+UDP 5094 — passive header-recognition.
	if cfg.Capture.EnableHARTIP {
		tcpExtra = append(tcpExtra, "tcp port 5094")
		udpParts = append(udpParts, "udp port 5094")
	}
	filterParts := make([]string, 0, len(basePorts)+len(udpParts)+len(tcpExtra)+len(cfg.Capture.ExtraPortsToMonitor)+len(cfg.Capture.STARTTLSPorts))
	if !handshakeOnly {
		for _, p := range basePorts {
			filterParts = append(filterParts, "tcp port "+p)
		}
	}
	filterParts = append(filterParts, udpParts...)
	filterParts = append(filterParts, tcpExtra...)
	for _, p := range cfg.Capture.ExtraPortsToMonitor {
		if !validCapturePort(p) {
			continue // reported by newExtraTLSPorts; a bad term would fail the whole filter compile
		}
		if handshakeOnly {
			hsPorts = append(hsPorts, strconv.Itoa(p))
			continue
		}
		filterParts = append(filterParts, fmt.Sprintf("tcp port %d", p))
	}
	if handshakeOnly {
		filterParts = append(filterParts, handshakeOnlyPortTerm(hsPorts))
	}
	// STARTTLS ports for plaintext protocols that may upgrade to TLS
	if cfg.Capture.EnableSTARTTLS {
		for _, p := range cfg.Capture.STARTTLSPorts {
			filterParts = append(filterParts, fmt.Sprintf("tcp port %d", p))
		}
	}
	// Host observation needs frames the crypto filter would never admit: ARP
	// and LLDP/CDP are not IP at all, and DHCP/mDNS/NetBIOS/DNS are on ports
	// no crypto path watches. Added only when the feature is on, so a sensor
	// with it disabled keeps exactly the capture load it has today.
	if cfg.Capture.HostObservation {
		filterParts = append(filterParts, hostobs.BPFTerms(hostObsConfig(cfg))...)
	}
	plan := capturePlan{base: filterParts, wholeTCP: make(map[int]bool)}
	for _, part := range filterParts {
		if rest, ok := strings.CutPrefix(part, "tcp port "); ok {
			if port, err := strconv.Atoi(rest); err == nil {
				plan.wholeTCP[port] = true
			}
		}
	}
	// The start of a handshake on any port. Last, so the terms above read as
	// they always have.
	if anyPortEnabled(cfg) {
		plan.anyPort = anyPortBPFTerms(cfg)
	}
	return plan
}

// anyPortEnabled reports whether handshakes are recognised by content on
// ports no table names. Admitting only handshake packets on the well-known
// ports depends on it, so that setting turns it on.
func anyPortEnabled(cfg *config.Config) bool {
	return cfg.Capture.AnyPortHandshakes || cfg.Capture.HandshakePacketsOnly
}

// startInterfaceCapture opens one capture device, already resolved by
// resolveTargets, and starts capturing on it.
func (pc *PacketCapture) startInterfaceCapture(iface string) error {
	// Open interface for capture
	handle, buffer, err := openLiveHandle(iface, pcapBlockForever, pc.mainBuffer)
	if err != nil {
		return fmt.Errorf("failed to open interface %s: %v", iface, err)
	}

	filter := buildBPFFilter(pc.config)
	if err := handle.SetBPFFilter(filter); err != nil {
		// Capturing unfiltered would flood the workers with traffic no decoder
		// wants and silently change what the sensor monitors; fail the interface.
		handle.Close()
		return fmt.Errorf("failed to set BPF filter on %s: %v", iface, err)
	}

	pc.handles = append(pc.handles, handle)
	pc.countHandle(handle, iface, false, buffer)
	if buffer > 0 {
		log.Printf("Capturing on %s with a %s kernel capture buffer", iface, mib(buffer))
	}

	// Start capture goroutine for this interface
	pc.wg.Add(1)
	go pc.captureInterface(handle, iface)

	if pc.follower != nil {
		pc.startFollowing(iface)
	}
	return nil
}

// captureInterface captures packets from a specific interface and feeds the worker pool
func (pc *PacketCapture) captureInterface(handle *pcapHandle, iface string) {
	defer pc.wg.Done()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	pc.pumpPackets(packetSource.Packets(), iface)
}

// pumpPackets feeds the worker pool from a packet channel until the context is
// cancelled. gopacket closes the channel when the handle fails (read error, NIC
// down); receiving from a closed channel returns nil forever, so the previous
// "nil -> continue" spun at 100% CPU and reported nothing. A closed channel
// is now reported on pc.errors and ends this interface's capture.
func (pc *PacketCapture) pumpPackets(packets <-chan gopacket.Packet, iface string) {
	for {
		select {
		case <-pc.ctx.Done():
			return
		case packet, ok := <-packets:
			if !ok {
				if pc.ctx.Err() != nil {
					return // shutting down: Stop closed the handle
				}
				pc.noteFailedInterface(iface)
				select {
				case pc.errors <- fmt.Errorf("packet source for interface %s closed unexpectedly (read error or interface down); capture on it has stopped", iface):
				case <-pc.ctx.Done():
				}
				return
			}
			if packet == nil {
				continue
			}
			atomic.AddInt64(&pc.packetCount, 1)
			if !pc.enqueue(packet, iface) {
				log.Printf("Warning: Worker pool saturated, dropping packet on %s", iface)
			}
		}
	}
}

// startFollowing opens the interface's second handle: the one that reads the
// endpoints being followed (follow.go), and the only one whose filter ever
// changes. It starts with a filter that admits nothing.
//
// It is a handle of its own because changing a filter is not free. The capture
// library swaps a filter by first installing one that rejects everything, and
// on some systems throws away what the handle had buffered; done on the main
// handle, every change would cost the whole capture a moment of blindness.
// Here a change can cost only packets of endpoints that are being followed.
//
// What it reads, the main handle may read too (the packets that begin a
// handshake): the decoders see those twice and skip the repeat, as they do a
// retransmission.
//
// A failure here leaves the capture as it is without following, and says so.
func (pc *PacketCapture) startFollowing(iface string) {
	handle, buffer, err := openLiveHandle(iface, pcapFollowReadTimeout, followCaptureBuffer)
	if err != nil {
		log.Printf("Warning: endpoints with an incomplete record will not be captured whole on %s: a second capture handle could not be opened: %v", iface, err)
		return
	}
	if err := pcapSetFilter(handle, ""); err != nil {
		handle.Close()
		log.Printf("Warning: endpoints with an incomplete record will not be captured whole on %s: the second capture handle took no filter: %v", iface, err)
		return
	}
	pc.followHandles = append(pc.followHandles, handle)
	pc.countHandle(handle, iface, true, buffer)
	pc.wg.Add(1)
	go func() {
		defer pc.wg.Done()
		source := gopacket.NewPacketSource(handle, handle.LinkType())
		pc.readFollowed(source, pc.whileOpen(func(expr string) error { return pcapSetFilter(handle, expr) }), iface)
	}()
}

// whileOpen wraps a handle's filter setter so it does nothing once Stop has
// closed the handles. Stop closes them from another goroutine, and a filter
// set on a handle that is being, or has been, closed is a use of freed memory
// in the capture library.
func (pc *PacketCapture) whileOpen(set func(string) error) func(string) error {
	return func(expr string) error {
		pc.handleMu.Lock()
		defer pc.handleMu.Unlock()
		if pc.handlesClosed {
			return errHandleClosed
		}
		return set(expr)
	}
}

// closeHandles closes every capture handle, once no filter is being set.
func (pc *PacketCapture) closeHandles() {
	pc.handleMu.Lock()
	defer pc.handleMu.Unlock()
	pc.handlesClosed = true
	for _, handle := range pc.handles {
		handle.Close()
	}
	for _, handle := range pc.followHandles {
		handle.Close()
	}
}

// errHandleClosed is setFilter's answer once Stop has closed the handles.
var errHandleClosed = errors.New("capture handle closed")

// packetReader is what readFollowed reads: a capture handle behind a
// gopacket.PacketSource.
type packetReader interface {
	NextPacket() (gopacket.Packet, error)
}

// followFilter is the filter of a follow handle: the endpoints followed now,
// or "" for a filter that admits nothing.
func followFilter(terms []string) string {
	return strings.Join(terms, " or ")
}

// readFollowed feeds the worker pool from an interface's follow handle until
// the context is cancelled or the handle fails, and keeps the handle's filter
// in step with the endpoints being followed.
//
// It is the only goroutine that touches the handle while it is open, which is
// what lets it change the filter: between two reads, never during one (the
// capture library does not allow a filter to be set while another thread
// reads the handle). A read returns after pcapFollowReadTimeout when nothing
// arrived, so a change waits at most that long.
//
// A follow handle that fails ends following on its interface and nothing
// else: the capture itself is the main handle's.
func (pc *PacketCapture) readFollowed(source packetReader, setFilter func(string) error, iface string) {
	var (
		applied     uint64 // the follower generation the handle's filter has
		lastChanged time.Time
	)
	for {
		if pc.ctx.Err() != nil {
			return
		}
		if now := time.Now(); now.Sub(lastChanged) >= pc.followInterval {
			pc.follower.expire(now)
			if pc.follower.generation() != applied {
				applied = pc.applyFollowed(setFilter, iface)
				lastChanged = now
			}
		}
		packet, err := source.NextPacket()
		switch {
		case err == nil:
			if packet == nil {
				continue
			}
			atomic.AddInt64(&pc.followedPackets, 1)
			if !pc.enqueue(packet, iface) {
				log.Printf("Warning: Worker pool saturated, dropping packet on %s", iface)
			}
		case pcapIsTimeout(err):
			// nothing arrived in pcapFollowReadTimeout: look at the filter again
		case readHasEnded(err):
			if pc.ctx.Err() == nil {
				log.Printf("Warning: the second capture handle on %s failed (%v); endpoints with an incomplete record are no longer captured whole there", iface, err)
			}
			return
		default:
			// An error gopacket's own reader waits out and retries.
			atomic.AddInt64(&pc.readRetries, 1)
			select {
			case <-pc.ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
}

// readHasEnded reports whether a read error means the handle will give no
// more packets: the set gopacket's PacketSource stops on.
func readHasEnded(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrNoProgress) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.ErrShortBuffer) || errors.Is(err, syscall.EBADF) {
		return true
	}
	return strings.Contains(err.Error(), "use of closed file")
}

// applyFollowed sets a follow handle's filter to the endpoints followed now,
// and returns the generation it applied. A filter the kernel or the compiler
// refuses leaves the old one in place, and the generation still counts as
// applied so the same filter is not tried on every read.
func (pc *PacketCapture) applyFollowed(setFilter func(string) error, iface string) uint64 {
	gen, terms := pc.follower.terms()
	if err := setFilter(followFilter(terms)); err != nil {
		if !errors.Is(err, errHandleClosed) {
			log.Printf("Warning: could not change the filter of the second capture handle on %s to follow %d endpoints (the filter in place is kept): %v", iface, len(terms), err)
		}
		return gen
	}
	atomic.AddInt64(&pc.filterChanges, 1)
	return gen
}

// runWorker is a fixed worker goroutine that processes the packets of its lane, in order.
// Workers exit when Stop closes the lanes, after every captureInterface
// goroutine has finished; Stop waits for them before closing pc.discoveries.
func (pc *PacketCapture) runWorker(lane <-chan capturedPacket) {
	for cp := range lane {
		pc.analyzePacket(cp.pkt, cp.iface)
	}
}

// dedupVPNDiscovery keeps one discovery per VPN endpoint per dedup TTL. The
// WireGuard decoder fires on every transport-data datagram, and the sensor
// buffers at most retryCapLimit discoveries before evicting the oldest, so an
// undeduplicated busy tunnel would push real findings out. The check runs
// after a successful decode so unrelated bytes on the port use up nothing.
func (pc *PacketCapture) dedupVPNDiscovery(d *models.CryptoDiscovery, protocol string) *models.CryptoDiscovery {
	return pc.dedupUDPDiscovery(d, protocol)
}

// dedupUDPDiscovery keeps one discovery per (destination, port, key) per dedup
// TTL, through the same ConnectionCache the TLS and VPN paths use, so a
// long-lived flow is re-reported at the same cadence on every path. The key is
// the protocol label plus whatever distinguishes one observation of that
// protocol from another. Nil passes through, so callers can wrap a decoder's
// result directly and a failed decode uses up nothing in the cache.
func (pc *PacketCapture) dedupUDPDiscovery(d *models.CryptoDiscovery, key string) *models.CryptoDiscovery {
	if d == nil {
		return nil
	}
	if shouldReport, _ := pc.cache.ShouldReport(d.DestIP, d.Port, key); !shouldReport {
		return nil
	}
	return d
}

// quicDedupKey identifies one QUIC observation for dedup. A client opens a
// connection with a burst of Initial packets (retransmits, a ClientHello split
// across datagrams, coalesced probes), and every one of them decodes to the
// same discovery, so the key is what makes two discoveries genuinely differ:
// the client host, the QUIC version (and the TLS version when the ClientHello
// was decrypted), and the SNI and ALPN, because one CDN address serves many
// names. The client's ephemeral source port is deliberately left out; it
// changes per connection and would defeat the dedup. An Initial whose
// ClientHello could not be decrypted carries no SNI and so keys separately
// from one that could, which allows at most one extra report per TTL for such
// a flow rather than one per packet.
func quicDedupKey(d *models.CryptoDiscovery) string {
	var sni string
	var alpn []string
	if d.RawMetadata != nil {
		sni, _ = d.RawMetadata["sni_server_name"].(string)
		alpn, _ = d.RawMetadata["alpn_protocols"].([]string)
	}
	return "QUIC|" + d.SourceIP + "|" + d.Version + "|" + strings.ToLower(sni) + "|" + strings.Join(alpn, ",")
}

// analyzePacket analyzes a captured packet for crypto information
func (pc *PacketCapture) analyzePacket(packet gopacket.Packet, iface string) {
	// Host observation runs FIRST and unconditionally, because ARP, LLDP and
	// CDP have no network layer at all and the guard below would return before
	// they were ever looked at. Offer classifies, copies a bounded payload and
	// hands off without blocking; the crypto paths below are unaffected.
	if pc.hostObs != nil {
		pc.hostObs.Offer(packet, iface)
	}

	// Extract network layer information
	networkLayer := packet.NetworkLayer()
	if networkLayer == nil {
		return
	}

	// Extract transport layer information
	transportLayer := packet.TransportLayer()
	if transportLayer == nil {
		return
	}

	// Get source and destination information
	srcIP := networkLayer.NetworkFlow().Src().String()
	dstIP := networkLayer.NetworkFlow().Dst().String()
	srcPort := transportLayer.TransportFlow().Src().String()
	dstPort := transportLayer.TransportFlow().Dst().String()

	// Analyze based on port
	port := getPortNumber(dstPort)
	protocol := getProtocolFromPort(port, pc.config.Capture.EnableSTARTTLS, pc.starttlsPorts)
	if protocol == "" && packet.Layer(layers.LayerTypeTCP) != nil {
		// Operator-declared non-standard TLS ports (TCP only; the UDP
		// paths have their own tables).
		protocol = pc.tcpProtocolForPort(port)
	}
	// On an industrial port whose decoder is off there is nothing for the port
	// table to name. With any-port recognition on, the port is then like any
	// that no table lists: the capture filter admits only the handshake there.
	if packet.Layer(layers.LayerTypeTCP) != nil && pc.otPortUnlisted(protocol) {
		protocol = ""
	}
	// otTLSOnly is set for a segment on an industrial port that can only be of
	// interest as TLS: a reply, or either direction where the decoder is off.
	otTLSOnly := isOTTCPProtocol(protocol) && !pc.otDecoderOn(protocol)
	if protocol == "" && packet.Layer(layers.LayerTypeTCP) != nil {
		// A server -> client TLS segment: its destination is the client's
		// ephemeral port, so only its SOURCE port names the service. Those
		// segments carry the ServerHello — the negotiated version and cipher
		// suite, and the TLS <= 1.2 certificate chain — which no client ->
		// server packet ever does; dropping them here left every passively
		// captured TLS connection with a ClientHello and nothing else. The TLS
		// stream factory orients the flow itself and joins both directions.
		//
		// The same holds for the other protocols whose answer is the half that
		// matters: the server's SSH identification string and KEXINIT, the SMB
		// negotiate RESPONSE (the only message that decoder reads), the
		// ServerHello after a STARTTLS upgrade, and the Kerberos reply that
		// names the encryption type the KDC chose. Each of those factories
		// orients a flow itself. A reply from an industrial port is read only
		// to see whether the connection is TLS, and then by the TLS decoder;
		// the plaintext OT decoders are not given it, as nothing in their
		// records comes from a reply.
		switch p := pc.tcpProtocolForPort(getPortNumber(srcPort)); p {
		case "TLS", "SSH", "STARTTLS", "SMB", "Kerberos":
			protocol = p
		default:
			if isOTTCPProtocol(p) && !pc.otPortUnlisted(p) {
				protocol, otTLSOnly = p, true
			}
		}
	}

	// A TCP segment on ports no table names: ask what its bytes are. A flow
	// recognised earlier is followed; otherwise the segment has to begin a
	// handshake. One exception to "the port tables win": SSH on a TLS port
	// (443 is the usual one) begins with an identification string no TLS
	// stream does, so it goes to the SSH decoder.
	var anyPortTCP anyPortVerdict
	if pc.anyPort != nil {
		if tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
			if tcp.SYN && tcp.ACK {
				pc.anyPort.noteListener(networkLayer.NetworkFlow().Src(), tcp.SrcPort, packet.Metadata().Timestamp)
			}
			// "No table names" means neither end: a reply from a port some
			// other decoder owns (STARTTLS, SMB, ...) is that decoder's
			// business and stays out of here.
			srcProto := pc.tcpProtocolForPort(getPortNumber(srcPort))
			unclaimed := protocol == "" && (srcProto == "" || pc.otPortUnlisted(srcProto))
			if unclaimed || (protocol == protoTLS && (isSSHBanner(tcp.Payload) || isSSHKexInit(tcp.Payload))) {
				v := pc.anyPort.classify(networkLayer.NetworkFlow(), tcp, packet.Metadata().Timestamp)
				if v.protocol != "" {
					protocol, anyPortTCP = v.protocol, v
				}
			}
		}
	}

	// A datagram is classified by the UDP table too: 51820 (WireGuard) and
	// 1194 (OpenVPN) have no entry in the TCP-oriented getProtocolFromPort, so
	// returning on its empty result here dropped them before the UDP branch
	// below ever ran. Destination port only, as with TCP: decoders report the
	// destination as the service, so a reply (service port as source) would be
	// recorded against the client's ephemeral port.
	var udpDstProto, udpContentProto string
	udpKDCReply := false
	if udp, ok := packet.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
		udpDstProto = getUDPProtocolFromPort(int(udp.DstPort))
		// The one reply that is let through: a KDC's answer names the
		// encryption type it CHOSE, which no request does. The Kerberos case
		// below records it against the KDC, not against its destination.
		udpKDCReply = udpDstProto == "" && getUDPProtocolFromPort(int(udp.SrcPort)) == "Kerberos"
		// Neither port is in the UDP table: the datagram may still begin a
		// handshake. A reply FROM a table port is left alone, as it always
		// was.
		if pc.anyPort != nil && udpDstProto == "" && getUDPProtocolFromPort(int(udp.SrcPort)) == "" {
			udpContentProto = udpContentProtocol(udp.Payload, pc.config)
		}
	}
	if protocol == "" && udpDstProto == "" && udpContentProto == "" && !udpKDCReply {
		return
	}

	// Handle UDP packets (QUIC, IKE/IPsec, VPN)
	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		if udp, ok := udpLayer.(*layers.UDP); ok {
			udpSrcPort := int(udp.SrcPort)
			udpDstPort := int(udp.DstPort)
			udpProto := getUDPProtocolFromPort(udpDstPort)
			if udpProto == "" {
				udpProto = getUDPProtocolFromPort(udpSrcPort)
			}
			byContent := false
			if udpProto == "" && udpContentProto != "" {
				udpProto, byContent = udpContentProto, true
			}
			if udpProto != "" {
				appLayer := packet.ApplicationLayer()
				if appLayer != nil {
					payload := appLayer.Payload()
					var discovery *models.CryptoDiscovery
					switch udpProto {
					case "QUIC":
						// Dedup after a successful decode, as the VPN decoders do:
						// one discovery per flow per TTL, not one per Initial.
						if d := parseQUICInitial(payload, srcIP, dstIP, getPortNumber(srcPort), getPortNumber(dstPort), pc.config.SensorID, iface, pc.config.Capture.EnableQUICDecrypt); d != nil {
							// Off the well-known port nothing says which end is
							// the server, and a server's Initial looks like a
							// client's. Only the client's decrypts (its keys come
							// from the connection ID it carries), so a decoded
							// ClientHello is the proof the destination is the
							// service; anything less is not reported.
							if byContent && d.RawMetadata["ja3_hash"] == nil {
								d = nil
							}
							if d != nil {
								discovery = pc.dedupUDPDiscovery(d, quicDedupKey(d))
							}
						}
					case "IKE":
						// IKE may be on NAT-T (port 4500) with 4-byte non-ESP marker
						ikePkt := payload
						if udpDstPort == 4500 && len(payload) >= 4 {
							// Skip 4-byte Non-ESP Marker (0x00000000) if present
							marker := binary.BigEndian.Uint32(payload[:4])
							if marker == 0 {
								ikePkt = payload[4:]
							}
						}
						discovery = parseIKEHeader(ikePkt, srcIP, dstIP, getPortNumber(srcPort), getPortNumber(dstPort), pc.config.SensorID, iface)
					case "WireGuard":
						if pc.config.Capture.EnableWireGuard {
							discovery = pc.dedupVPNDiscovery(parseWireGuardPacket(payload, srcIP, dstIP, getPortNumber(srcPort), getPortNumber(dstPort), pc.config.SensorID, iface), udpProto)
						}
					case "OpenVPN":
						if pc.config.Capture.EnableOpenVPN {
							discovery = pc.dedupVPNDiscovery(parseOpenVPNPacket(payload, srcIP, dstIP, getPortNumber(srcPort), getPortNumber(dstPort), pc.config.SensorID, iface), udpProto)
						}
					case "Kerberos":
						// The KDC is the side on the Kerberos port. A reply
						// travels FROM it, and recording its destination as
						// the service would name the client's ephemeral port.
						cIP, kdcIP, cPort, kdcPort := srcIP, dstIP, udpSrcPort, udpDstPort
						if getUDPProtocolFromPort(udpDstPort) == "" {
							cIP, kdcIP, cPort, kdcPort = dstIP, srcIP, udpDstPort, udpSrcPort
						}
						discovery = parseKerberosPacket(payload, cIP, kdcIP, cPort, kdcPort, pc.config.SensorID, iface)
					case "DNP3":
						if pc.config.Capture.EnableDNP3 {
							discovery = parseDNP3Packet(payload, srcIP, dstIP, getPortNumber(srcPort), getPortNumber(dstPort), pc.config.SensorID, iface, pc.cache)
						}
					case "HART_IP":
						if pc.config.Capture.EnableHARTIP {
							discovery = parseHARTIPPacket(payload, srcIP, dstIP, getPortNumber(srcPort), getPortNumber(dstPort), pc.config.SensorID, iface, pc.cache)
						}
					}
					if discovery != nil && byContent && discovery.RawMetadata != nil {
						discovery.RawMetadata[identifiedByKey] = identifiedByHandshake
					}
					if discovery != nil {
						select {
						case pc.discoveries <- discovery:
						default:
							log.Printf("Warning: Discovery channel full, dropping UDP discovery")
						}
					}
				}
			}
			return
		}
	}

	// For TCP packets with a known TLS/SSH protocol, feed to the appropriate stream
	// assembler which handles multi-packet reassembly and emits discoveries when sessions complete.
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		if tcp, ok := tcpLayer.(*layers.TCP); ok {
			flowKey := tlsFlowKey{net: networkLayer.NetworkFlow(), transport: tcp.TransportFlow()}
			if protocol == "SMB" && pc.smbFactory != nil {
				pc.smbFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "Kerberos" && pc.kerberosTCPFactory != nil {
				pc.kerberosTCPFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "Modbus" && pc.modbusFactory != nil && !otTLSOnly {
				pc.modbusFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "MMS" && pc.mmsFactory != nil && !otTLSOnly {
				pc.mmsFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "DNP3" && pc.dnp3Factory != nil && !otTLSOnly {
				pc.dnp3Factory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "OPC_UA" && pc.opcuaFactory != nil && !otTLSOnly {
				pc.opcuaFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "EtherNet_IP" && pc.enipFactory != nil && !otTLSOnly {
				pc.enipFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			if protocol == "HART_IP" && pc.hartipFactory != nil && !otTLSOnly {
				pc.hartipFactory.RegisterIfaceForFlow(flowKey, iface)
			}
			pc.assemblerMu.Lock()
			if anyPortTCP.prime {
				a := pc.assembler
				if protocol == protoSSH {
					a = pc.sshAssembler
				}
				primeAssembler(a, networkLayer.NetworkFlow(), tcp, packet.Metadata().Timestamp)
				if anyPortTCP.primeReverse {
					primeAssemblerReverse(a, networkLayer.NetworkFlow(), tcp, packet.Metadata().Timestamp)
				}
			}
			if otTLSOnly || isOTTCPProtocol(protocol) {
				pc.primeOT(protocol, otTLSOnly, networkLayer.NetworkFlow(), tcp, packet.Metadata().Timestamp)
			}
			if otTLSOnly {
				pc.otTLSAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "SSH" {
				pc.sshAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "STARTTLS" && pc.starttlsAssembler != nil {
				pc.starttlsAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "Kerberos" && pc.krbTCPAssembler != nil {
				pc.krbTCPAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "SMB" && pc.smbAssembler != nil {
				pc.smbAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "Modbus" && pc.modbusAssembler != nil {
				pc.modbusAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "MMS" && pc.mmsAssembler != nil {
				pc.mmsAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "DNP3" && pc.dnp3Assembler != nil {
				pc.dnp3Assembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "OPC_UA" && pc.opcuaAssembler != nil {
				pc.opcuaAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "EtherNet_IP" && pc.enipAssembler != nil {
				pc.enipAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else if protocol == "HART_IP" && pc.hartipAssembler != nil {
				pc.hartipAssembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			} else {
				pc.assembler.AssembleWithTimestamp(
					networkLayer.NetworkFlow(),
					tcp,
					packet.Metadata().Timestamp,
				)
			}
			pc.assemblerMu.Unlock()
			return // Assembler handles discovery emission
		}
	}

	// Fallback: non-TCP path (should not normally be reached given BPF filter)
	// Check cache - skip if recently reported
	shouldReport, isNew := pc.cache.ShouldReport(dstIP, port, protocol)
	if !shouldReport {
		// Connection already reported recently, skip
		return
	}

	// Create discovery record
	discovery := &models.CryptoDiscovery{
		ID:              generateDiscoveryID(),
		SensorID:        pc.config.SensorID,
		Timestamp:       time.Now(),
		SourceIP:        srcIP,
		DestIP:          dstIP,
		Port:            port,
		Protocol:        protocol,
		DiscoveryMethod: "passive",
		Confidence:      0.8, // Default confidence for passive detection
		RawMetadata: map[string]interface{}{
			"interface":   iface,
			"src_port":    srcPort,
			"packet_size": len(packet.Data()),
			"is_new":      isNew, // Track if this is a new connection
		},
		CreatedAt: time.Now(),
	}

	// Analyze packet content for crypto details
	pc.analyzeCryptoDetails(packet, discovery)

	// Send discovery to channel
	select {
	case pc.discoveries <- discovery:
	default:
		// Channel is full, log warning
		log.Printf("Warning: Discovery channel full, dropping discovery")
	}
}

// analyzeCryptoDetails analyzes packet content for cryptographic details
func (pc *PacketCapture) analyzeCryptoDetails(packet gopacket.Packet, discovery *models.CryptoDiscovery) {
	// Get application layer
	applicationLayer := packet.ApplicationLayer()
	if applicationLayer == nil {
		return
	}

	payload := applicationLayer.Payload()

	// Analyze based on protocol
	switch discovery.Protocol {
	case "TLS":
		pc.analyzeTLS(payload, discovery)
	case "SSH":
		pc.analyzeSSH(payload, discovery)
	}
}

// analyzeTLS analyzes a TLS record payload for handshake content.
// The record layer version (bytes 1-2) is unreliable for TLS 1.3 — it is always
// 0x0303 for backward compat.  Real version is determined from the
// supported_versions extension inside ClientHello/ServerHello.
func (pc *PacketCapture) analyzeTLS(payload []byte, discovery *models.CryptoDiscovery) {
	// TLS record header: ContentType(1) + LegacyVersion(2) + Length(2) = 5 bytes
	// Handshake record has ContentType 0x16.
	if len(payload) < 6 || payload[0] != 0x16 {
		return
	}

	handshakeType := payload[5]
	switch handshakeType {
	case 0x01: // ClientHello
		pc.analyzeClientHello(payload, discovery)
	case 0x02: // ServerHello
		pc.analyzeServerHello(payload, discovery)
	case 0x0B: // Certificate
		pc.analyzeCertificate(payload, discovery)
	}
}

// analyzeSSH analyzes SSH protocol data
func (pc *PacketCapture) analyzeSSH(payload []byte, discovery *models.CryptoDiscovery) {
	if len(payload) < 4 {
		return
	}

	// Check for SSH protocol identifier
	if string(payload[:4]) == "SSH-" {
		end := len(payload)
		for i, b := range payload {
			if b == '\n' || b == '\r' {
				end = i
				break
			}
		}
		banner := string(payload[:end])
		if end > 4 {
			discovery.Version = string(payload[4:end])
		}
		if discovery.RawMetadata == nil {
			discovery.RawMetadata = make(map[string]interface{})
		}
		discovery.RawMetadata["ssh_banner"] = banner
	}
}

// analyzeClientHello parses a TLS ClientHello handshake message.
//
// Wire format (RFC 5246 / 8446):
//
//	TLS record header : 5 bytes (ContentType, LegacyVersion[2], Length[2])
//	Handshake header  : 4 bytes (HandshakeType, Length[3])
//	client_version    : 2 bytes
//	random            : 32 bytes
//	session_id_length : 1 byte
//	session_id        : variable
//	cipher_suites_len : 2 bytes
//	cipher_suites     : variable (2 bytes each)
//	compress_methods  : 1+variable bytes
//	extensions_len    : 2 bytes
//	extensions        : variable
func (pc *PacketCapture) analyzeClientHello(payload []byte, discovery *models.CryptoDiscovery) {
	if discovery.RawMetadata == nil {
		discovery.RawMetadata = make(map[string]interface{})
	}
	discovery.RawMetadata["handshake_type"] = "ClientHello"
	discovery.Confidence = 0.9

	// Minimum required: record(5) + handshake(4) + version(2) + random(32) + sid_len(1) = 44
	if len(payload) < 44 {
		return
	}

	// Skip: record header(5) + handshake header(4) + client_version(2) + random(32) = offset 43
	offset := 43

	// session_id_length
	sidLen := int(payload[offset])
	offset++
	offset += sidLen // skip session_id

	if offset+2 > len(payload) {
		return
	}

	// cipher_suites_length (number of bytes, each suite is 2 bytes)
	csLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2

	if offset+csLen > len(payload) {
		return
	}

	var ciphers []string
	for i := 0; i+1 < csLen; i += 2 {
		suite := binary.BigEndian.Uint16(payload[offset+i : offset+i+2])
		if name := tlsCipherName(suite); name != "" {
			ciphers = append(ciphers, name)
		}
	}
	if len(ciphers) > 0 {
		discovery.RawMetadata["supported_ciphers"] = ciphers
	}
	offset += csLen

	// Skip compression methods
	if offset >= len(payload) {
		return
	}
	compLen := int(payload[offset])
	offset++
	offset += compLen

	// Parse extensions looking for supported_versions (0x002b)
	if offset+2 > len(payload) {
		return
	}
	extTotalLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2
	extEnd := offset + extTotalLen

	version := parseSupportedVersionsExt(payload, offset, extEnd)
	if version != "" {
		discovery.Version = version
	} else {
		// Fall back to the ClientHello client_version field (bytes 9-10)
		recVer := binary.BigEndian.Uint16(payload[9:11])
		discovery.Version = tlsVersionName(recVer)
	}
}

// analyzeServerHello parses a TLS ServerHello handshake message.
//
// Wire format:
//
//	TLS record header : 5 bytes
//	Handshake header  : 4 bytes
//	server_version    : 2 bytes
//	random            : 32 bytes
//	session_id_length : 1 byte
//	session_id        : variable
//	cipher_suite      : 2 bytes (selected cipher)
//	compression_method: 1 byte
//	extensions_len    : 2 bytes
//	extensions        : variable
func (pc *PacketCapture) analyzeServerHello(payload []byte, discovery *models.CryptoDiscovery) {
	if discovery.RawMetadata == nil {
		discovery.RawMetadata = make(map[string]interface{})
	}
	discovery.RawMetadata["handshake_type"] = "ServerHello"
	discovery.Confidence = 0.9

	// Minimum: record(5) + handshake(4) + version(2) + random(32) + sid_len(1) + cipher(2) + comp(1) = 47
	if len(payload) < 47 {
		return
	}

	// Skip: record(5) + handshake(4) + version(2) + random(32) = offset 43
	offset := 43

	// session_id_length
	sidLen := int(payload[offset])
	offset++
	offset += sidLen

	if offset+2 > len(payload) {
		return
	}

	// Selected cipher suite
	suite := binary.BigEndian.Uint16(payload[offset : offset+2])
	offset += 2
	if name := tlsCipherName(suite); name != "" {
		discovery.CipherSuite = name
		discovery.RawMetadata["selected_cipher"] = name
		if kex := crypto.ParseKeyExchangeAlgorithm(name); kex != "" {
			discovery.RawMetadata["key_exchange_algorithm"] = kex
		}
	}
	discovery.RawMetadata[otsecurity.Key] = otsecurity.TLSWithDirection(time.Now(), discovery.CipherSuite, otsecurity.DirectionServerToClient)

	// Skip compression method
	offset++

	// Parse extensions for supported_versions (actual TLS version in TLS 1.3)
	if offset+2 > len(payload) {
		return
	}
	extTotalLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2
	extEnd := offset + extTotalLen
	if extEnd > len(payload) {
		extEnd = len(payload)
	}

	version := parseSupportedVersionsExt(payload, offset, extEnd)
	if version != "" {
		discovery.Version = version
	} else {
		recVer := binary.BigEndian.Uint16(payload[9:11])
		discovery.Version = tlsVersionName(recVer)
	}

	// JA3S-style fingerprint: version (wire), cipher suite, extension type IDs (comma-separated), then MD5
	serverVersionWire := binary.BigEndian.Uint16(payload[9:11])
	var extIDs []string
	for o := offset; o+4 <= extEnd && o+4 <= len(payload); {
		extType := binary.BigEndian.Uint16(payload[o : o+2])
		extLen := int(binary.BigEndian.Uint16(payload[o+2 : o+4]))
		extIDs = append(extIDs, strconv.Itoa(int(extType)))
		o += 4 + extLen
	}
	ja3sParts := []string{strconv.Itoa(int(serverVersionWire)), strconv.Itoa(int(suite)), strings.Join(extIDs, "-")}
	ja3sStr := strings.Join(ja3sParts, ",")
	sum := md5.Sum([]byte(ja3sStr))
	discovery.RawMetadata["ja3s_fingerprint"] = hex.EncodeToString(sum[:])
}

// analyzeCertificate parses a TLS Certificate handshake message and extracts
// the leaf certificate's fingerprint and key metadata.
//
// Wire format (RFC 5246):
//
//	TLS record header     : 5 bytes
//	Handshake header      : 4 bytes
//	certificate_list_length: 3 bytes
//	For each cert: cert_length(3) + DER bytes
func (pc *PacketCapture) analyzeCertificate(payload []byte, discovery *models.CryptoDiscovery) {
	if discovery.RawMetadata == nil {
		discovery.RawMetadata = make(map[string]interface{})
	}
	discovery.RawMetadata["handshake_type"] = "Certificate"
	discovery.Confidence = 0.95

	// Skip record(5) + handshake header(4) = 9 bytes; cert_list_length is 3 bytes
	if len(payload) < 12 {
		return
	}
	offset := 9
	certListLen := int(payload[offset])<<16 | int(payload[offset+1])<<8 | int(payload[offset+2])
	offset += 3

	if certListLen <= 0 || offset+certListLen > len(payload) {
		return
	}

	// Parse the first (leaf) certificate
	if offset+3 > len(payload) {
		return
	}
	certLen := int(payload[offset])<<16 | int(payload[offset+1])<<8 | int(payload[offset+2])
	offset += 3

	if certLen <= 0 || offset+certLen > len(payload) {
		return
	}

	der := payload[offset : offset+certLen]
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return
	}

	// Emit the leaf in the canonical `certificates` array — the single shape
	// every discovery path produces (project rules, *Single certificate format*),
	// built by the same shared extractor the reassembling parser next door
	// uses, so the two passive paths cannot describe a certificate differently.
	//
	// This used to flatten the leaf into loose cert_* keys. Nothing read them:
	// discovery-processor's extractCryptoDetails and inventory-service's
	// extractCertificatesFromFinding both look for "certificates", so a
	// certificate captured on this path reached sensor_discoveries and then no
	// certificate inventory at all. Sensors already in the field keep sending
	// the flat form; upgradeLegacyFlatCertificate in discovery-processor reads
	// it for them.
	certs := sensordisc.ExtractCertificatesFromX509([]*x509.Certificate{cert})
	if len(certs) == 0 {
		return
	}
	discovery.RawMetadata["certificates"] = sensordisc.CertificateInfoMaps(certs)
}

// parseSupportedVersionsExt scans TLS extensions in payload[start:end] for the
// supported_versions extension (type 0x002b) and returns the highest TLS version
// name found, or "" if the extension is not present.
func parseSupportedVersionsExt(payload []byte, start, end int) string {
	offset := start
	for offset+4 <= end && offset+4 <= len(payload) {
		extType := binary.BigEndian.Uint16(payload[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
		offset += 4

		if offset+extLen > end || offset+extLen > len(payload) {
			break
		}

		if extType == 0x002b && extLen >= 2 {
			// ServerHello: extension_data is a single selected version (2 bytes).
			if extLen == 2 {
				ver := binary.BigEndian.Uint16(payload[offset : offset+2])
				if name := tlsVersionName(ver); name != "" {
					return name
				}
			} else {
				// ClientHello: extension_data is:
				//   supported_versions_length (1 byte) + versions (2 bytes each).
				listLen := int(payload[offset])
				if listLen > 0 && listLen%2 == 0 && listLen+1 <= extLen {
					listStart := offset + 1
					listEnd := listStart + listLen
					var best uint16
					for i := listStart; i+1 < listEnd; i += 2 {
						ver := binary.BigEndian.Uint16(payload[i : i+2])
						if tlsVersionName(ver) != "" && ver > best {
							best = ver
						}
					}
					if best != 0 {
						return tlsVersionName(best)
					}
				}
			}
		}
		offset += extLen
	}
	return ""
}

// tlsVersionName maps a TLS numeric version to its human-readable name.
// This is intentionally separate from the active prober's getTLSVersion so the
// passive path never relies on the record-layer version field for 1.3 detection.
func tlsVersionName(ver uint16) string {
	switch ver {
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return ""
	}
}

// tlsCipherName maps a TLS cipher suite ID to its IANA name.
// Covers suites commonly seen in practice; unlisted suites return "Unknown-0x...."
// (except EMPTY_RENEGOTIATION_INFO_SCSV 0x00FF which returns "").
func tlsCipherName(suite uint16) string {
	switch suite {
	case 0x0000:
		return "TLS_NULL_WITH_NULL_NULL"
	case 0x000A:
		return "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
	case 0x0016:
		return "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"
	case 0x002F:
		return "TLS_RSA_WITH_AES_128_CBC_SHA"
	case 0x0032:
		return "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"
	case 0x0033:
		return "TLS_DHE_RSA_WITH_AES_128_CBC_SHA" // e.g. dh480.badssl.com (weak DH params are not visible in suite id alone)
	case 0x0035:
		return "TLS_RSA_WITH_AES_256_CBC_SHA"
	case 0x0038:
		return "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"
	case 0x0039:
		return "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"
	case 0x0067:
		return "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"
	case 0x006B:
		return "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"
	case 0x003C:
		return "TLS_RSA_WITH_AES_128_CBC_SHA256"
	case 0x003D:
		return "TLS_RSA_WITH_AES_256_CBC_SHA256"
	case 0x009C:
		return "TLS_RSA_WITH_AES_128_GCM_SHA256"
	case 0x009D:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384"
	case 0xC013:
		return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
	case 0xC014:
		return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
	case 0xC027:
		return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
	case 0xC02B:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case 0xC02C:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case 0xC02F:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xC030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case 0xCCA8:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0xCCA9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	default:
		if suite != 0x00FF { // skip EMPTY_RENEGOTIATION_INFO_SCSV
			return fmt.Sprintf("Unknown-0x%04X", suite)
		}
		return ""
	}
}

// Helper functions
// tcpProtocolForPort is the TCP port -> protocol decision: the built-in table,
// then operator-declared extra TLS ports. Same order as
// TLSStreamFactory.classifyPort, so dispatch and the stream agree.
func (pc *PacketCapture) tcpProtocolForPort(port int) string {
	if p := getProtocolFromPort(port, pc.config.Capture.EnableSTARTTLS, pc.starttlsPorts); p != "" {
		return p
	}
	return pc.extraTLSPorts.protocol(port, pc.starttlsPorts)
}

// otDecoderOn reports whether the plaintext decoder of an industrial protocol
// is running.
func (pc *PacketCapture) otDecoderOn(protocol string) bool {
	return pc.otDecoderAssembler(protocol) != nil
}

// otDecoderAssembler is the assembler that feeds an industrial protocol's
// plaintext decoder, or nil when it is off.
func (pc *PacketCapture) otDecoderAssembler(protocol string) *tcpassembly.Assembler {
	switch protocol {
	case "Modbus":
		return pc.modbusAssembler
	case "MMS":
		return pc.mmsAssembler
	case "DNP3":
		return pc.dnp3Assembler
	case "OPC_UA":
		return pc.opcuaAssembler
	case "EtherNet_IP":
		return pc.enipAssembler
	case "HART_IP":
		return pc.hartipAssembler
	}
	return nil
}

// primeOT opens both directions of a connection on an industrial port whose
// hello was captured and whose SYN was not, as the any-port path does for a
// connection it recognises (see primeAssembler): the hello is then read at
// once, and its answer joins it. A direction already being read is left alone.
// Must be called with assemblerMu held.
func (pc *PacketCapture) primeOT(protocol string, tlsOnly bool, netFlow gopacket.Flow, tcp *layers.TCP, at time.Time) {
	if tlsHelloKind(tcp.Payload) == 0 {
		return
	}
	flow := tlsFlowKey{net: netFlow, transport: tcp.TransportFlow()}
	if !pc.otTLS.begun(flow) {
		a := pc.otDecoderAssembler(protocol)
		if tlsOnly {
			a = pc.otTLSAssembler
		}
		primeAssembler(a, netFlow, tcp, at)
	}
	if !tcp.ACK || pc.otTLS.begun(flow.reverse()) {
		return
	}
	// The other direction's packets are dispatched by their own destination,
	// which is this packet's source.
	back := pc.tcpProtocolForPort(int(tcp.SrcPort))
	a := pc.otDecoderAssembler(back)
	if a == nil {
		if back != "" && !isOTTCPProtocol(back) {
			return
		}
		a = pc.otTLSAssembler
	}
	primeAssemblerReverse(a, netFlow, tcp, at)
}

// otPortUnlisted reports whether protocol names an industrial port that is
// treated as one no table lists: its decoder is off, and handshakes are
// recognised on any port.
func (pc *PacketCapture) otPortUnlisted(protocol string) bool {
	return pc.anyPort != nil && isOTTCPProtocol(protocol) && !pc.otDecoderOn(protocol)
}

func getPortNumber(portStr string) int {
	n, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return n
}

func getProtocolFromPort(port int, enableSTARTTLS bool, starttlsPorts []int) string {
	switch port {
	case 443, 993, 995, 465, 587, 636, 5671, 8443, 853:
		// 443  HTTPS, 993 IMAPS, 995 POP3S, 465 SMTPS, 587 SMTP+STARTTLS
		// 636  LDAPS, 5671 AMQPS, 8443 alt-HTTPS, 853 DNS-over-TLS
		return "TLS"
	case 22:
		return "SSH"
	case 3389:
		return "TLS" // RDP uses TLS over TCP
	case 445:
		return "SMB"
	case 88:
		return "Kerberos"
	case 502:
		return "Modbus"
	case 802:
		return "TLS" // Modbus/TLS (RFC 8184) — TLS assembler handles cert + IEC 62351 classification
	case 102:
		// MMS / ICCP (IEC 61850 / TASE.2). Like the other industrial ports it
		// names the plaintext protocol; TLS there is told by content (ot_tls.go).
		return "MMS"
	case 20000:
		return "DNP3"
	case 4840:
		return "OPC_UA"
	case 44818:
		return "EtherNet_IP"
	case 5094:
		return "HART_IP"
	case 500, 4500:
		// IKE (500), IKE NAT-T (4500) - UDP-only; must match ike_detector "IKE" for assessment
		return "IKE"
	case 25, 143, 110, 5432, 3306, 21, 5222, 389:
		// STARTTLS ports — plaintext protocols that may upgrade to TLS
		if enableSTARTTLS {
			return "STARTTLS"
		}
		return ""
	default:
		if enableSTARTTLS {
			for _, p := range starttlsPorts {
				if p == port {
					return "STARTTLS"
				}
			}
		}
		return ""
	}
}

// getUDPProtocolFromPort maps well-known UDP ports to protocol names.
func getUDPProtocolFromPort(port int) string {
	switch port {
	case 443:
		return "QUIC"
	case 500, 4500:
		return "IKE"
	case 51820:
		return "WireGuard"
	case 1194:
		return "OpenVPN"
	case 88:
		return "Kerberos"
	case 20000:
		return "DNP3"
	case 5094:
		return "HART_IP"
	}
	return ""
}

func generateDiscoveryID() string {
	return uuid.New().String()
}
