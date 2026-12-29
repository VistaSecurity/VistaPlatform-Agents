# Vista Platform sensor

> **Just trying it out, without a Vista Platform?** This page is for sensors
> that report to a platform. Start with
> [your first scan](../getting-started.md) instead: about five minutes, no
> account, nothing installed.

The passive network sensor of Vista Platform: it captures traffic on the
interfaces you choose, reports the cryptography it observes to your Vista
Platform, and runs the active scans the platform hands it.

## Installing

Install the sensor from a verified release with its installer, which sets it up
as a service and lets it register itself with your platform:

1. In your Vista Platform console, open Discovery → Sensors & Agents and choose
   **Register sensor or agent**. The dialog creates a single-use registration
   key and prints the install commands for your system, with your platform's
   URL and, for a platform with a private CA, its CA fingerprint.
2. Download the sensor for your system from the release your console names.
3. Verify the download: [verify-release.md](../verify-release.md).
4. Run the installer from the directory holding the downloaded files, as the
   console's commands show.

| System | Guide |
|---|---|
| Linux (systemd) | [LINUX_SETUP.md](LINUX_SETUP.md) |
| macOS (launchd) | [MACOS_SETUP.md](MACOS_SETUP.md) |
| Windows (service) | [WINDOWS_SETUP.md](WINDOWS_SETUP.md) |

Use the installer published with the release, never a copy from this
repository's source tree, and no rename is needed: each installer finds the
binary beside it under its archive name (`crypto-sensor`, `crypto-sensor.exe`)
or its release name (`vista-sensor_<version>_<os>_<arch>[.exe]`).

On a host installed under the old `crypto-sensor` names, running the new Linux
installer moves it to the `vista-sensor` names and keeps its enrolment; see
"Linux host names" in the [repository README](../../README.md).

## Runtime dependencies

- **Linux:** glibc 2.34 or later, and libpcap from the distribution, for example
  `libpcap0.8` on Debian and Ubuntu or `libpcap` on RHEL and Fedora
  ([LINUX_SETUP.md](LINUX_SETUP.md) lists the systems and packages).
  `bash install-sensor.sh --check-dependencies` checks, without root and
  without changing anything, that the binary starts on the host and finds libpcap.
- **macOS:** nothing; macOS includes libpcap.
- **Windows:** [Npcap](https://npcap.com/#download), installed with
  "API-compatible Mode" checked.

## Configuration

The installers write a YAML configuration file and start the sensor with
`-config <file>`:

| System | Configuration file |
|---|---|
| Linux | `/opt/vista-sensor/sensor-config.yaml` |
| macOS | `/usr/local/vista-sensor/etc/sensor-config.yaml` |
| Windows | `%ProgramFiles%\VistaSensor\sensor-config.yaml` |

The keys the sensor reads are listed, with their defaults, in
[`examples/sensor/config.example.yaml`](../../examples/sensor/config.example.yaml);
where the sensor keeps its files, in
[CONFIGURATION_AND_LOGS.md](CONFIGURATION_AND_LOGS.md). Settings the console
manages (for example the additional TLS ports) are delivered by the platform and
written back into the file.

A few capture settings worth knowing:

- `capture.dedupTTLMinutes`: minimum minutes before the same passive
  observation (same destination address, port and protocol) is reported again.
  Default 60. Also set by the `DEDUP_TTL_MINUTES` environment variable, and by
  the platform, whose value applies at the next heartbeat without a restart. The
  window is shared by the passive connection cache and the TLS enricher's
  debounce. One record more can be sent in a window: a complete record (both
  hellos and, below TLS 1.3, the certificate chain; both sides of an SSH key
  exchange) is reported once even when an incomplete record of the same
  endpoint already was, so that the first connection the sensor happens to see
  (a resumed session, a handshake the filter admitted only the start of) does
  not hide the certificate for the rest of the window.
- `capture.thirdPartyTLSEnrichment` (`THIRD_PARTY_TLS_ENRICHMENT`): default
  false. Lets the TLS enricher connect to third-party TLS services the network
  talks to, to read their certificates. Without it the enricher connects only to
  private addresses, `capture.ownedNetworks` or platform-declared networks, and
  elevated connections. It is a local value: it applies only while the platform
  has never delivered its own setting. The platform's value wins from its first
  delivery and is recorded in `<dataPath>/platform-probe-consent.json`, so it
  keeps winning after a restart; delete that file to hand control back to the
  local value.
- `capture.ownedNetworks` (`OWNED_NETWORKS`, comma-separated): public CIDRs this
  sensor may treat as the tenant's own, for an air-gapped sensor with no
  platform-declared networks. IPv4 must be /8 or narrower, IPv6 /16 or narrower;
  wider entries are ignored. Same precedence as `thirdPartyTLSEnrichment`.
- `capture.bufferSize` (`BUFFER_SIZE`): the kernel buffer, in bytes, of each
  interface's capture. It holds the packets that arrive while the sensor is
  busy elsewhere (a garbage collection, a loaded CPU); when it fills, the
  kernel drops what arrives until the sensor reads again. Default and least
  32 MiB (33554432): a smaller value, such as the 1048576 that configuration
  files written by older sensors contain, is raised to it. Values above 256 MiB
  are lowered to 256 MiB. On Linux the buffer is a ring of 256 KiB blocks, and
  the kernel hands over a block at least every 10 ms however little it holds,
  so a pause the buffer rides out is bounded by time as well as by bytes: the
  default holds about 1.3 s of a quiet link, and, measured with a download
  running (a few thousand packets a second), a 0.3 s pause without loss where
  16 MiB lost packets. The capture library's own default (2 MiB) holds about
  80 ms. It takes effect when the capture opens (restart). It
  does not limit how much of each packet is captured: every packet is captured
  whole, up to 262144 bytes. The buffer is kernel memory that cannot be paged
  out, per interface: with the default, 32 MiB on Linux and Windows and up to
  twice that on macOS, whose capture device keeps two buffers of the size
  asked (and bounds it by the `debug.bpf_maxbufsize` sysctl), plus 4 MiB (8 MiB
  on macOS) for the second capture that reads endpoints followed after an
  incomplete record. If the system cannot give the size asked, the sensor
  logs a warning and captures with the capture library's default buffer.
  When the kernel drops packets the sensor logs a warning naming the
  interface and the count, at most once a minute per interface and once more
  when the capture stops, and counts them in the heartbeat's `drop_count`
  (see [the managed protocol](../managed-protocol.md)). Drops that recur are
  the sign to raise it.

## Running and troubleshooting

[USAGE_GUIDE.md](USAGE_GUIDE.md) covers the installed service, its logs, and
running the binary by hand in the foreground to diagnose a problem. To capture
or scan without a platform, see [standalone mode](../standalone.md).
[CERTIFICATE_MANAGEMENT.md](CERTIFICATE_MANAGEMENT.md) covers registration and
the sensor's certificate.

## Building from source

```sh
make sensor                # builds bin/crypto-sensor for this machine (CGO, libpcap-dev)
make sensor-all            # builds every released target into dist/sensor/<os>-<arch>/
```

Release archives, checksums and signatures are produced by the repository's
release workflow, not by a local make target ([releasing.md](../releasing.md)).
A binary you build yourself is not a release and carries no signature.
