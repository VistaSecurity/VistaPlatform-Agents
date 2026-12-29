package capture

import (
	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/cache"
	"github.com/vistasecurity/vistaplatform-agents/shared/otsecurity"
)

// otFlowDirection names the direction of a flow whose server listens on
// serverPort, or unknown when the ports do not settle it.
func otFlowDirection(srcPort, dstPort, serverPort int) string {
	switch {
	case dstPort == serverPort && srcPort != serverPort:
		return otsecurity.DirectionClientToServer
	case srcPort == serverPort && dstPort != serverPort:
		return otsecurity.DirectionServerToClient
	}
	return otsecurity.DirectionUnknown
}

// shouldReportOT is the per-endpoint dedup of an OT record. A record whose
// message was decoded in the clear and one that only recognised the protocol
// are counted apart, so the weaker one, seen first, does not keep the stronger
// one from being reported for a whole TTL; and nothing weaker follows a
// decoded record inside that TTL.
func shouldReportOT(connCache *cache.ConnectionCache, serverIP string, port int, protocol string, decodedClear bool) bool {
	if connCache == nil || serverIP == "" {
		return true
	}
	if !decodedClear {
		if connCache.RecentlyReported(serverIP, port, protocol) {
			return false
		}
		protocol += "-undecoded"
	}
	report, _ := connCache.ShouldReport(serverIP, port, protocol)
	return report
}
