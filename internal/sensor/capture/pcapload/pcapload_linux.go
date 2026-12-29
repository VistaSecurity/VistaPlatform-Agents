//go:build linux && !nocapture

// Package pcapload opens the host's libpcap when the sensor first needs it,
// instead of the binary naming it as a library it cannot start without.
//
// Debian and Ubuntu call the library libpcap.so.0.8; Fedora, RHEL, SUSE and
// Arch call the same library libpcap.so.1. A binary linked in the usual way
// carries the name of the system it was built on and does not start on the
// others, whatever is installed there. This package defines the libpcap
// functions gopacket calls (pcapload_linux.c) and forwards them to whichever of
// the two is present, so one binary runs on both. It also lets the sensor
// start, and scan, on a host without libpcap, as it does on Windows without
// Npcap; only capture needs the library, and says so.
//
// libpcap stays the distribution's: it is neither bundled nor linked in.
//
// Importing the package is enough. gopacket still passes -lpcap to the linker;
// with every function defined here, --as-needed drops it.
package pcapload

/*
#cgo CFLAGS: -Wall -Werror
#cgo LDFLAGS: -Wl,--as-needed -ldl -lpthread
#include "pcapload_linux.h"
*/
import "C"

import "errors"

// Soname returns the name libpcap was loaded under, loading it if nothing has
// yet, or an error that says why there is none.
func Soname() (string, error) {
	if s := C.vista_pcap_soname(); s != nil {
		return C.GoString(s), nil
	}
	return "", errors.New(C.GoString(C.vista_pcap_load_error()))
}
