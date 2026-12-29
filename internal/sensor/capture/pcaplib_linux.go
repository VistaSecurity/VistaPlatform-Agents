//go:build !nocapture

package capture

import (
	"github.com/gopacket/gopacket/pcap"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/capture/pcapload"
)

// LibraryStatus names the packet capture library this sensor uses on this
// host, or says why it has none. Without one the sensor starts and scans, and
// cannot capture or read a capture file.
func LibraryStatus() (string, error) {
	soname, err := pcapload.Soname()
	if err != nil {
		return "", err
	}
	return pcap.Version() + " (" + soname + ")", nil
}
