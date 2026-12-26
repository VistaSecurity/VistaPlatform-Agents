package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Setting a filter from hand-written instructions ends the process on Windows
// (see pcapSetFilter). Only a Windows machine with Npcap shows that, and CI has
// none, so this holds the source instead.
func TestNoFilterIsSetFromHandWrittenInstructions(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 10 {
		t.Fatalf("found %d source files, want the package's", len(files))
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), ".SetBPFInstructionFilter(") {
			t.Errorf("%s calls SetBPFInstructionFilter, which corrupts the heap on Windows; use pcapSetFilter", f)
		}
	}
}
