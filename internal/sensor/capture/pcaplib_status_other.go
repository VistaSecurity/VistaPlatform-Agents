//go:build !linux || nocapture

package capture

// LibraryStatus is "" where the question does not arise: a build without
// capture, macOS (libpcap is part of the system), and Windows, where finding
// out would load Npcap.
func LibraryStatus() (string, error) { return "", nil }
