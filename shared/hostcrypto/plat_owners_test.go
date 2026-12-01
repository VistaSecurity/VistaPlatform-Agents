package hostcrypto

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vistasecurity/vistaplatform-agents/shared/hostinventory"
)

const (
	owGnutlsReal = "/usr/lib/x86_64-linux-gnu/libgnutls.so.30.37.1"
	owGcryptUsr  = "/usr/lib/x86_64-linux-gnu/libgcrypt.so.20.4.3"
	owSSL3       = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
	owSSL11      = "/usr/lib/x86_64-linux-gnu/libssl.so.1.1"
	owVendorSSL  = "/opt/vendor/lib/libssl.so.3"
	owShared     = "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"
)

// A dpkg answer shaped as a merged-/usr Debian host gives it: gnutls owned
// under its own path, libgcrypt recorded under /lib (the alias the host said
// is the same file), two OpenSSL generations side by side, a vendor copy no
// package owns, a path two packages claim and a diversion line.
func TestPlatParseOwnersDpkg(t *testing.T) {
	asked := []string{owGnutlsReal, owGcryptUsr, owSSL3, owSSL11, owVendorSSL, owShared, "/usr/bin/openssl"}
	out := strings.Join([]string{
		"c\t" + owGnutlsReal + "\t" + owGnutlsReal,
		"c\t" + owGnutlsReal + "\t/lib/x86_64-linux-gnu/libgnutls.so.30.37.1",
		"c\t" + owGcryptUsr + "\t" + owGcryptUsr,
		"c\t" + owGcryptUsr + "\t/lib/x86_64-linux-gnu/libgcrypt.so.20.4.3",
		"c\t" + owSSL3 + "\t" + owSSL3,
		"c\t" + owSSL11 + "\t" + owSSL11,
		"c\t" + owVendorSSL + "\t" + owVendorSSL,
		"c\t" + owShared + "\t" + owShared,
		"c\t/usr/bin/openssl\t/usr/bin/openssl",
		"c\t/usr/bin/openssl\t/usr/lib/ssl/bin/openssl3",
		"c\t/not/asked\t/usr/lib/x86_64-linux-gnu/libnss3.so",
		"d\tlibgnutls30t64:amd64: " + owGnutlsReal,
		"d\tlibgcrypt20:amd64: /lib/x86_64-linux-gnu/libgcrypt.so.20.4.3",
		"d\tlibssl3t64:amd64: " + owSSL3,
		"d\tlibssl1.1:amd64: " + owSSL11,
		"d\tlibssl3t64:amd64, vendor-ssl: " + owShared,
		"d\tdiversion by vendor-ssl from: /usr/bin/openssl",
		"d\topenssl: /usr/lib/ssl/bin/openssl3",
		"d\tlibnss3:amd64: /usr/lib/x86_64-linux-gnu/libnss3.so",
		"v\tlibgnutls30t64:amd64\t3.8.3-1.1ubuntu3",
		"v\tlibgcrypt20:amd64\t1.10.3-2",
		"v\tlibssl3t64:amd64\t3.0.13-0ubuntu3",
		"v\tlibssl1.1:amd64\t1.1.1w-0+deb11u1",
		"v\topenssl\t3.0.13-0ubuntu3",
		"garbage line",
	}, "\n")
	got := platParseOwners([]byte(out), asked)
	want := map[string]platOwner{
		owGnutlsReal:       {"libgnutls30t64", "3.8.3-1.1ubuntu3"},
		owGcryptUsr:        {"libgcrypt20", "1.10.3-2"},
		owSSL3:             {"libssl3t64", "3.0.13-0ubuntu3"},
		owSSL11:            {"libssl1.1", "1.1.1w-0+deb11u1"},
		"/usr/bin/openssl": {"openssl", "3.0.13-0ubuntu3"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for p, o := range want {
		if got[p] != o {
			t.Errorf("%s: %+v, want %+v", p, got[p], o)
		}
	}
	for _, p := range []string{owVendorSSL, owShared, "/not/asked"} {
		if _, ok := got[p]; ok {
			t.Errorf("%s: an owner was given: %+v", p, got[p])
		}
	}
}

// Candidates of one path that the database gives different owners leave it
// without one; so does a path rpm says two packages own.
func TestPlatParseOwnersDisagreement(t *testing.T) {
	out := "c\t/usr/lib/libx.so.1\t/usr/lib/libx.so.1\n" +
		"c\t/usr/lib/libx.so.1\t/lib/libx.so.1\n" +
		"d\tpkg-a: /usr/lib/libx.so.1\n" +
		"d\tpkg-b: /lib/libx.so.1\n"
	if got := platParseOwners([]byte(out), []string{"/usr/lib/libx.so.1"}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	out = "c\t/usr/lib64/libssl.so.3\t/usr/lib64/libssl.so.3\n" +
		"r\t/usr/lib64/libssl.so.3\topenssl-libs\t3.2.2-6.el10\n" +
		"r\t/usr/lib64/libssl.so.3\tcompat-openssl\t3.0.7-1.el10\n"
	if got := platParseOwners([]byte(out), []string{"/usr/lib64/libssl.so.3"}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestPlatParseOwnersRPMAndAPK(t *testing.T) {
	out := "c\t/usr/lib64/libssl.so.3.2.2\t/usr/lib64/libssl.so.3.2.2\n" +
		"r\t/usr/lib64/libssl.so.3.2.2\topenssl-libs\t3.2.2-6.el10\n" +
		"r\t/usr/lib64/libssl.so.3.2.2\topenssl-libs\t3.2.2-6.el10\n" + // multilib: the same package twice
		"c\t/usr/lib64/libgnutls.so.30\t/usr/lib64/libgnutls.so.30\n" +
		"r\t/usr/lib64/libgnutls.so.30\tfile /usr/lib64/libgnutls.so.30 is not owned by any package\n" +
		"c\t/usr/lib/libcrypto.so.3\t/usr/lib/libcrypto.so.3\n" +
		"a\t/usr/lib/libcrypto.so.3\tlibcrypto3-3.3.2-r1\n" +
		"c\t/usr/lib/libwolfssl.so.42\t/usr/lib/libwolfssl.so.42\n" +
		"a\t/usr/lib/libwolfssl.so.42\tnot a package\n"
	got := platParseOwners([]byte(out), []string{"/usr/lib64/libssl.so.3.2.2", "/usr/lib64/libgnutls.so.30", "/usr/lib/libcrypto.so.3", "/usr/lib/libwolfssl.so.42"})
	if got["/usr/lib64/libssl.so.3.2.2"] != (platOwner{"openssl-libs", "3.2.2-6.el10"}) ||
		got["/usr/lib/libcrypto.so.3"] != (platOwner{"libcrypto3", "3.3.2-r1"}) || len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestPlatOwnerArgs(t *testing.T) {
	libs := []CryptoLibrary{
		{Name: "openssl", Path: owSSL3, Source: "file"},
		{Name: "openssl", Path: owSSL3, Source: "file"},
		{Name: "openssl", Version: "3.0.13", Source: "package", Package: "libssl3"},
		{Name: "openssl", Path: "/opt/x/lib[1]/libssl.so.3", Source: "file"},
		{Name: "openssl", Path: "relative/libssl.so.3", Source: "file"},
		{Name: "openssl", Path: "/proc/1/root/libssl.so.3", Source: "process"},
	}
	if got := platOwnerArgs(libs); len(got) != 1 || got[0] != owSSL3 {
		t.Fatalf("%v", got)
	}
	var many []CryptoLibrary
	for i := 0; i < platOwnerMax+10; i++ {
		many = append(many, CryptoLibrary{Name: "openssl", Path: "/usr/lib/" + strings.Repeat("x", i%7) + "/libssl.so." + string(rune('a'+i%26)) + strings.Repeat("1", i/26), Source: "file"})
	}
	if got := platOwnerArgs(many); len(got) != platOwnerMax {
		t.Fatalf("%d paths asked", len(got))
	}
}

// platOwnersFake is a Linux host whose package database answers the owner
// lookup for /usr/lib/libssl.so.3 and the openssl on PATH.
func platOwnersFake(local bool, owners tgtResult) *tgtFakeTarget {
	ft := newTgtFakeTarget(local)
	ft.script(platSh(platPkgScript), tgtResult{stdout: "dpkg\tlibssl3\t3.0.13-1\n"})
	ft.script(platSh(platOpenSSLScript), tgtResult{stdout: "path /usr/bin/openssl\nOpenSSL 3.0.13 30 Jan 2024\n"})
	ft.script(platSh(platLinuxLibFilesScript), tgtResult{stdout: "/usr/lib/libssl.so.3\n/opt/vendor/lib/libssl.so.3\n"})
	ft.script(platSh(platOwnerScript, "/usr/bin/openssl", "/usr/lib/libssl.so.3", "/opt/vendor/lib/libssl.so.3"), owners)
	return ft
}

func TestPlatOwnersThroughTargets(t *testing.T) {
	answer := "c\t/usr/bin/openssl\t/usr/bin/openssl\n" +
		"c\t/usr/lib/libssl.so.3\t/usr/lib/libssl.so.3\n" +
		"c\t/opt/vendor/lib/libssl.so.3\t/opt/vendor/lib/libssl.so.3\n" +
		"d\topenssl: /usr/bin/openssl\n" +
		"d\tlibssl3:amd64: /usr/lib/libssl.so.3\n" +
		"v\topenssl\t3.0.13-1\n" +
		"v\tlibssl3:amd64\t3.0.13-1\n"
	byPath := func(rep *Report) map[string]CryptoLibrary {
		m := map[string]CryptoLibrary{}
		for _, l := range rep.Libraries {
			if l.Source == "file" {
				m[l.Path] = l
			}
		}
		return m
	}
	for _, local := range []bool{true, false} {
		c := tgtCollection(platOwnersFake(local, tgtResult{stdout: answer}), Options{Platform: hostinventory.PlatformLinux})
		platLinuxLibraries(t.Context(), c)
		c.registry.finish(c.report)
		got := byPath(c.report)
		// The file states its version (openssl's own report): kept.
		if l := got["/usr/bin/openssl"]; l.Package != "openssl" || l.Version != "3.0.13" {
			t.Errorf("local=%v openssl binary: %+v", local, l)
		}
		// The file states none: the package's.
		if l := got["/usr/lib/libssl.so.3"]; l.Package != "libssl3" || l.Version != "3.0.13-1" {
			t.Errorf("local=%v libssl: %+v", local, l)
		}
		// Same name, no owner: left alone, not matched by name.
		if l := got["/opt/vendor/lib/libssl.so.3"]; l.Package != "" || l.Version != "" || l.Name != "openssl" {
			t.Errorf("local=%v vendor copy: %+v", local, l)
		}
		if c.report.Sections[SectionLibraries] != SectionOK || len(c.report.Errors) != 0 {
			t.Errorf("local=%v: %v %+v", local, c.report.Sections, c.report.Errors)
		}

		// The lookup unavailable (no tool, a failure, a non-zero exit):
		// every library still reported, none with an owner, the section
		// still ok, nothing said.
		for _, r := range []tgtResult{{stdout: "", exit: 127}, {stderr: "boom", exit: 2}, {stdout: answer, exit: 1}} {
			c := tgtCollection(platOwnersFake(local, r), Options{Platform: hostinventory.PlatformLinux})
			platLinuxLibraries(t.Context(), c)
			c.registry.finish(c.report)
			got := byPath(c.report)
			if len(got) != 3 || c.report.Sections[SectionLibraries] != SectionOK || len(c.report.Errors) != 0 {
				t.Fatalf("local=%v %+v: %+v %v %+v", local, r, got, c.report.Sections, c.report.Errors)
			}
			for p, l := range got {
				if l.Package != "" {
					t.Errorf("local=%v %+v: %s has an owner: %+v", local, r, p, l)
				}
			}
		}

		// No package database: the lookup is not even asked.
		ft := newTgtFakeTarget(local)
		ft.script(platSh(platLinuxLibFilesScript), tgtResult{stdout: "/usr/lib/libssl.so.3\n"})
		c = tgtCollection(ft, Options{Platform: hostinventory.PlatformLinux})
		platLinuxLibraries(t.Context(), c)
		for _, call := range ft.recorded() {
			if strings.Contains(call, "readlink -f") {
				t.Fatalf("local=%v: the owner lookup ran without a package database", local)
			}
		}
	}
}

// The script itself, on this machine, against a temporary tree and a
// stand-in dpkg-query that answers from a list the way dpkg's own file lists
// do (every path a package ships, its soname links included): the real file
// the listing names is owned under its own path, the openssl on PATH is a
// link resolved to the file the database records, a similarly named library
// of another package keeps its own owner, and an unowned copy stays unowned.
// (The /usr alias is tried only at the real root, so the merged-/usr case is
// the parser test's.)
func TestPlatOwnerScriptOnThisHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("runs the POSIX sh lookup")
	}
	for _, tool := range []string{"sh", "readlink", "awk", "sort", "head"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	root := t.TempDir()
	lib := filepath.Join(root, "usr", "lib")
	vendor := filepath.Join(root, "opt", "vendor", "lib")
	bin := filepath.Join(root, "bin")
	for _, d := range []string{lib, vendor, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string) {
		if err := os.WriteFile(p, []byte("\x7fELF"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	real := filepath.Join(lib, "libgnutls.so.30.37.1")
	write(real)
	if err := os.Symlink("libgnutls.so.30.37.1", filepath.Join(lib, "libgnutls.so.30")); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(lib, "libgnutls-dane.so.0.4.1")
	write(other)
	unowned := filepath.Join(vendor, "libgnutls.so.30.37.1")
	write(unowned)
	opensslReal := filepath.Join(lib, "ssl", "openssl3")
	if err := os.MkdirAll(filepath.Dir(opensslReal), 0o755); err != nil {
		t.Fatal(err)
	}
	write(opensslReal)
	opensslLink := filepath.Join(bin, "openssl")
	if err := os.Symlink(opensslReal, opensslLink); err != nil {
		t.Fatal(err)
	}

	listFile := filepath.Join(root, "owners")
	list := "libgnutls30\t" + filepath.Join(lib, "libgnutls.so.30") + "\n" +
		"libgnutls30\t" + real + "\n" +
		"libgnutls-dane0\t" + other + "\n" +
		"openssl\t" + opensslReal + "\n"
	if err := os.WriteFile(listFile, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := `#!/bin/sh
db=` + listFile + `
if [ "$1" = -S ]; then
  shift; rc=0
  for p do
    o=$(awk -F'\t' -v p="$p" '$2 == p { print $1 }' "$db" | paste -sd, - | sed 's/,/, /g')
    if [ -n "$o" ]; then printf '%s: %s\n' "$o" "$p"; else echo "dpkg-query: no path found matching pattern $p" >&2; rc=1; fi
  done
  exit $rc
fi
if [ "$1" = -W ]; then
  shift 2
  for p do printf 'v\t%s\t%s\n' "$p" 3.8.3-1; done
  exit 0
fi
exit 2
`
	if err := os.WriteFile(filepath.Join(bin, "dpkg-query"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"paste", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	ft := newTgtFakeTarget(true)
	ft.script(platSh(platPkgScript), tgtResult{stdout: "dpkg\tlibgnutls30\t3.8.3-1\n"})
	ft.script(platSh(platOpenSSLScript), tgtResult{stdout: "path " + opensslLink + "\nOpenSSL 3.0.13 30 Jan 2024\n"})
	ft.script(platSh(platLinuxLibFilesScript), tgtResult{stdout: real + "\n" + other + "\n" + unowned + "\n"})
	c := tgtCollection(&platOwnerLocalRun{ft}, Options{Platform: hostinventory.PlatformLinux})
	platLinuxLibraries(t.Context(), c)
	c.registry.finish(c.report)
	got := map[string]CryptoLibrary{}
	for _, l := range c.report.Libraries {
		if l.Source == "file" {
			got[l.Path] = l
		}
	}
	if l := got[real]; l.Package != "libgnutls30" || l.Version != "3.8.3-1" {
		t.Errorf("real file behind the soname link: %+v", l)
	}
	if l := got[other]; l.Package != "libgnutls-dane0" {
		t.Errorf("a similarly named library of another package: %+v", l)
	}
	if l := got[unowned]; l.Package != "" || l.Version != "" {
		t.Errorf("an unowned copy got an owner: %+v", l)
	}
	if l := got[opensslLink]; l.Package != "openssl" || l.Version != "3.0.13" {
		t.Errorf("the openssl on PATH, a link: %+v", l)
	}
}

// platOwnerLocalRun is the fake host for files and the scripted commands,
// but runs the owner lookup for real on this machine.
type platOwnerLocalRun struct{ *tgtFakeTarget }

func (t *platOwnerLocalRun) Run(ctx context.Context, argv []string) ([]byte, []byte, int, error) {
	if len(argv) > 4 && argv[4] == platOwnerScript {
		return NewLocalTarget().Run(ctx, argv)
	}
	return t.tgtFakeTarget.Run(ctx, argv)
}

// A derived candidate the host cannot pass on safely is dropped: a link whose
// target is a glob would make dpkg-query read it as a pattern, and a target
// holding a line break would split into a second path that some package does
// own. Neither may give an owner; the glob never reaches dpkg-query.
func TestPlatOwnerScriptDropsUnsafeCandidates(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("runs the POSIX sh lookup")
	}
	for _, tool := range []string{"sh", "readlink", "awk", "sort", "head", "paste", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	root := t.TempDir()
	lib := filepath.Join(root, "usr", "lib")
	bin := filepath.Join(root, "bin")
	for _, d := range []string{lib, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	owned := filepath.Join(lib, "libgnutls.so.30.37.1")
	if err := os.WriteFile(owned, []byte("\x7fELF"), 0o644); err != nil {
		t.Fatal(err)
	}
	// libssl.so.globlink -> <lib>/lib*
	globLink := filepath.Join(root, "libssl.so.globlink")
	if err := os.Symlink(filepath.Join(lib, "lib*"), globLink); err != nil {
		t.Fatal(err)
	}
	// libssl.so.rogue -> "<root>/nl\n<owned>": its parent must exist for readlink -f.
	rogueTarget := filepath.Join(root, "nl") + "\n" + owned
	if err := os.MkdirAll(filepath.Dir(rogueTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	rogue := filepath.Join(root, "libssl.so.rogue")
	if err := os.Symlink(rogueTarget, rogue); err != nil {
		t.Fatal(err)
	}

	listFile := filepath.Join(root, "owners")
	if err := os.WriteFile(listFile, []byte("libgnutls30\t"+owned+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(root, "args")
	fake := `#!/bin/sh
db=` + listFile + `
for a do printf '%s\n' "$a" >> ` + argsLog + `; done
if [ "$1" = -S ]; then
  shift; rc=0
  for p do
    case $p in *[*?[]*) o=$(awk -F'\t' '{ print $1 }' "$db" | paste -sd, - | sed 's/,/, /g');;
    *) o=$(awk -F'\t' -v p="$p" '$2 == p { print $1 }' "$db" | paste -sd, - | sed 's/,/, /g');; esac
    if [ -n "$o" ]; then printf '%s: %s\n' "$o" "$p"; else rc=1; fi
  done
  exit $rc
fi
if [ "$1" = -W ]; then
  shift 2; [ "$1" = -- ] && shift
  for p do printf 'v\t%s\t%s\n' "$p" 3.8.3-1; done
  exit 0
fi
exit 2
`
	if err := os.WriteFile(filepath.Join(bin, "dpkg-query"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	ft := newTgtFakeTarget(true)
	ft.script(platSh(platPkgScript), tgtResult{stdout: "dpkg\tlibgnutls30\t3.8.3-1\n"})
	ft.script(platSh(platLinuxLibFilesScript), tgtResult{stdout: globLink + "\n" + rogue + "\n" + owned + "\n"})
	// The listing names only files; these two are named as libraries here to
	// put links in front of the lookup.
	ft.script(platSh(platOpenSSLScript), tgtResult{stdout: "", exit: 0})
	c := tgtCollection(&platOwnerLocalRun{ft}, Options{Platform: hostinventory.PlatformLinux})
	platLinuxLibraries(t.Context(), c)
	c.registry.finish(c.report)
	got := map[string]CryptoLibrary{}
	for _, l := range c.report.Libraries {
		if l.Source == "file" {
			got[l.Path] = l
		}
	}
	if l := got[globLink]; l.Path == "" || l.Package != "" {
		t.Errorf("link to a glob: %+v", l)
	}
	if l := got[rogue]; l.Path == "" || l.Package != "" {
		t.Errorf("link to a target with a line break: %+v", l)
	}
	if l := got[owned]; l.Package != "libgnutls30" || l.Version != "3.8.3-1" {
		t.Errorf("the real owner was lost: %+v", l)
	}
	sent, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sent), "lib*") {
		t.Errorf("a pattern reached dpkg-query: %q", sent)
	}
}

// The parser refuses a candidate line it would otherwise accept when the
// candidate could be a pattern.
func TestPlatParseOwnersRefusesPatternCandidates(t *testing.T) {
	out := "c\t/usr/lib/libx.so.1\t/usr/lib/lib*\n" +
		"d\tpkg-a: /usr/lib/lib*\n"
	if got := platParseOwners([]byte(out), []string{"/usr/lib/libx.so.1"}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}
