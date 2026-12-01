package hostcrypto

import (
	"context"
	"strings"
	"testing"
)

// A host key read from a file carries that file's path; one key read from
// two files keeps the path that sorts first, whichever was visited first.
func TestHostPublicKeyPathMerge(t *testing.T) {
	k := SSHPublicKey{Algorithm: "ssh-ed25519", Fingerprint: "SHA256:x"}
	for _, order := range [][]string{{"/etc/ssh/b.pub", "/etc/ssh/a.pub"}, {"/etc/ssh/a.pub", "/etc/ssh/b.pub"}, {"", "/etc/ssh/a.pub"}} {
		r := newRegistry(100)
		for _, p := range order {
			kk := k
			kk.Path = p
			r.addHostPublicKey(kk)
		}
		rep := &Report{}
		r.finish(rep)
		if len(rep.SSH.HostPublicKeys) != 1 || rep.SSH.HostPublicKeys[0].Path != "/etc/ssh/a.pub" {
			t.Fatalf("%v: %+v", order, rep.SSH.HostPublicKeys)
		}
	}
}

// A host key's path is the path of the visit that read it, so it follows
// the rules every visit does: without the home-directories opt-in no pass
// enters a home directory (a sweep root there is refused earlier, by the
// agent: devices.HostCryptoSweepScope), and nothing from one is named; with
// it, a key read there carries its own path.
func TestHostPublicKeyPathHomeRule(t *testing.T) {
	m := locTestMaterial(t)
	saved := passes
	passes = []pass{passKnownLocations, passFollowConfiguration, passSweep}
	defer func() { passes = saved }()
	for _, local := range []bool{true, false} {
		// Off: the system key is named, the home directory is not entered.
		ft := newTgtFakeTarget(local).
			file("/etc/ssh/ssh_host_ed25519_key.pub", m.edPub).
			file("/home/alice/.ssh/authorized_keys", m.authorized).
			file("/home/alice/backup/ssh_host_rsa_key.pub", m.edPub)
		rep, err := Collect(context.Background(), ft, Options{Platform: "linux", Now: tgtNow})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.SSH.HostPublicKeys) != 1 || rep.SSH.HostPublicKeys[0].Path != "/etc/ssh/ssh_host_ed25519_key.pub" {
			t.Fatalf("local=%v off: %+v", local, rep.SSH.HostPublicKeys)
		}
		for _, call := range ft.recorded() {
			if strings.Contains(call, "/home/") {
				t.Fatalf("local=%v: a home directory was entered without the opt-in: %s", local, call)
			}
		}

		// On, with a root there: the key read there names its own file.
		ft = newTgtFakeTarget(local).file("/home/alice/backup/ssh_host_ed25519_key.pub", m.edPub)
		rep, err = Collect(context.Background(), ft, Options{Platform: "linux", Now: tgtNow,
			HomeDirectories: true, SweepRoots: []string{"/home/alice/backup"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.SSH.HostPublicKeys) != 1 || rep.SSH.HostPublicKeys[0].Path != "/home/alice/backup/ssh_host_ed25519_key.pub" {
			t.Fatalf("local=%v on: %+v %+v", local, rep.SSH.HostPublicKeys, rep.Errors)
		}
	}
}
