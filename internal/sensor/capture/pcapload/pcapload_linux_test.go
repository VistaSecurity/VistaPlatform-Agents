//go:build linux && !nocapture

package pcapload_test

import (
	"debug/elf"
	"os"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/pcap"

	"github.com/vistasecurity/vistaplatform-agents/internal/sensor/capture/pcapload"
)

// The binary must not name a libpcap: the name differs between distributions,
// and a binary that names one does not start on the others. This test binary
// links gopacket the way the sensor does. A libpcap function gopacket calls
// and pcapload_linux.c does not define brings the name back.
func TestNoLinkedLibpcap(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	libs, err := f.ImportedLibraries()
	if err != nil {
		t.Fatal(err)
	}
	if len(libs) == 0 {
		t.Fatal("no imported library at all: this is not the dynamically linked build the test is about")
	}
	for _, lib := range libs {
		if strings.Contains(lib, "pcap") {
			t.Errorf("the binary names %s as a library it cannot start without", lib)
		}
	}
	// An exported pcap_* function would be called by libpcap itself in place
	// of its own.
	syms, err := f.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range syms {
		if strings.HasPrefix(s.Name, "pcap_") {
			t.Errorf("the binary's dynamic symbol table has %s", s.Name)
		}
	}
}

// gopacket's calls reach the host's libpcap.
func TestForwardsToTheHostsLibpcap(t *testing.T) {
	soname, err := pcapload.Soname()
	if err != nil {
		t.Skipf("no libpcap on this host: %v", err)
	}
	if soname != "libpcap.so.1" && soname != "libpcap.so.0.8" {
		t.Errorf("Soname() = %q", soname)
	}
	if v := pcap.Version(); !strings.HasPrefix(v, "libpcap version ") {
		t.Errorf("pcap.Version() = %q", v)
	}
}
