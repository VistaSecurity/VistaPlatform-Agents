package deviceinterrogation

import "testing"

// FortiOS 7.x answers `monitor/system/interface` with the mask as a NUMBER
// (`"mask": 24`, and `0` with `"ip": "0.0.0.0"` on a port with no address), and
// older fixtures here spelled it as a dotted string. The monitor struct bound
// the mask to a string, so on a real device EVERY entry failed to decode and
// was skipped without a word: no link state, no speed and no port MAC from the
// monitor endpoint (boblab FortiWiFi 40F, 2026-12-12 — the WAN port's MAC, the
// one a sensor had already seen, never reached the inventory, so nothing could
// tell the platform that its WAN address and its LAN serial were one box).
//
// The shape below is that device's response with invented values: a locally
// administered MAC and an RFC 5737 address.
const fortinetMonitorNumericMaskResponse = `{
  "http_method": "GET",
  "status": "success",
  "results": {
    "wan":  {"id": "wan",  "name": "wan",  "alias": "", "mac": "02:00:5e:40:00:01", "ip": "192.0.2.131", "mask": 24, "link": true, "speed": 1000.0, "duplex": 1},
    "lan1": {"id": "lan1", "name": "lan1", "alias": "", "mac": "02:00:5e:40:00:02", "ip": "0.0.0.0", "mask": 0, "link": false, "speed": 0.0},
    "dotted": {"id": "dotted", "name": "dotted", "mac": "02:00:5e:40:00:03", "ip": "198.51.100.1", "mask": "255.255.255.0", "link": true, "speed": 100.0}
  }
}`

// Mutation check: bind `Mask` back to a plain string → the wan port has no MAC,
// no link state and no address, and this fails.
func TestFortinetNetwork_MonitorEntryWithNumericMaskIsNotDropped(t *testing.T) {
	running := fortinetMonitorResultsFromJSON(t, fortinetMonitorNumericMaskResponse)
	n := fortinetNetwork(nil, running, nil)

	byName := map[string]netIface{}
	for _, ifc := range n.Interfaces {
		byName[ifc.Name] = ifc
	}
	wan, ok := byName["wan"]
	if !ok {
		t.Fatalf("the wan port was dropped: interfaces %v", n.Interfaces)
	}
	if wan.MAC != "02:00:5e:40:00:01" {
		t.Errorf("wan MAC %q, want the monitor's", wan.MAC)
	}
	if wan.OperStatus != "up" {
		t.Errorf("wan oper status %q, want up", wan.OperStatus)
	}
	if len(wan.Addresses) != 1 || wan.Addresses[0].Address != "192.0.2.131/24" {
		t.Errorf("wan addresses %v, want 192.0.2.131/24 from address and a /24 numeric mask", wan.Addresses)
	}
	if lan1 := byName["lan1"]; lan1.MAC != "02:00:5e:40:00:02" || len(lan1.Addresses) != 0 {
		t.Errorf("lan1 %+v: want its MAC and no address (0.0.0.0/0 is no address)", lan1)
	}
	if d := byName["dotted"]; len(d.Addresses) != 1 || d.Addresses[0].Address != "198.51.100.1/24" {
		t.Errorf("dotted-mask port %+v: the older string form must keep working", d)
	}
}
