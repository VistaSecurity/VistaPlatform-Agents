# Managed protocol, version 1

The passive sensor and the device interrogation agent talk to a Vista Platform
control plane over one written contract: **managed protocol version 1**. This
page says what that contract is, what an operator sees when an agent and a
platform do not share it, and how it is tested.

The message schemas are in [`schemas/managed/v1/`](../schemas/managed/v1/)
(JSON Schema 2020-12), one per message, with the certificate entry and the
discovery envelope under `defs/` and the platform's vocabularies under
`enums/`. Synthetic examples of every message, and of the answers an agent must
refuse, are in [`fixtures/managed/v1/`](../fixtures/managed/v1/).

What an agent sends is closed: a field its schema does not name is an error,
so an agent cannot drift from the published contract unnoticed. What the
platform answers is open to fields an agent does not know, which it ignores;
the fields an agent acts on are typed, and the rules below (a protocol object,
no private key, sealed credentials, the scan plan as the only job shape) are
enforced whatever else an answer carries.

## The shape of it

- **HTTPS and JSON, agent to platform only.** The platform never connects to an
  agent. TLS 1.2 or later; the agent verifies the platform against the anchor
  its operator approved at setup and never disables verification.
- **Enrollment with a key that never leaves the host.** The agent generates its
  key pair, proposes its id, and sends a certificate signing request with the
  single-use registration key. The platform signs the request and answers with
  the client certificate, the platform CA, a per-agent secret and, when it has
  a dedicated agent endpoint, that endpoint's URL. There is no enrollment
  without a CSR and the platform never generates or returns an agent's private
  key: an answer carrying one is refused.
- **Mutual TLS on every later call.** The agent presents the certificate it was
  issued; the platform checks it is that agent's current certificate.
- **Heartbeats carry desired state.** The heartbeat answer carries the
  configuration the agent should run, the sensor's commands (including
  discovery jobs) and the networks the tenant owns, which the sensor checks
  before it probes anything.
- **Discovery jobs are scan plans.** A sensor discovery job carries a per-target
  scan plan; it is the only job shape. The older "protocols × ports" payload is
  not part of version 1 and is refused.
- **Credentials travel sealed.** A device-agent job's credentials are an
  envelope: AES-256-GCM under a key derived from the job id and the agent's
  secret. The agent refuses a plaintext credentials map and derives no key
  without its agent secret.
- **Results keep the formats the platform reads.** Certificates ride in the one
  certificate format (`defs/certificate.json`); a sensor discovery is the
  metadata envelope (`defs/envelope.json`). Everything a device collector
  returns has passed the agent's projection allowlists and redaction before it
  is sent: the agents collect posture, never key material.
- **A TLS record names its server as the client wrote it, and names are
  compared by one stated key.** `raw_metadata.sni` is the `server_name` the
  client sent, unchanged: `Shop.Example.TEST.` stays that. A connection that
  named no server has no `sni` key at all. With the setting
  `record_per_server_name` on, a sensor reports an endpoint once per dedup
  window for each server name, at most 64 names per endpoint per window, and
  it decides which names are the same with this key, which a platform that
  stores names under an endpoint applies too:
  1. drop leading and trailing white space;
  2. drop one trailing dot;
  3. lower-case it;
  4. if the result is empty, longer than 253 bytes, or has a byte outside
     printable ASCII or a `|`, it is no name.

  A connection with no name, with a value that is no name, or beyond the 64
  is reported as the endpoint's own record (which still carries whatever
  `sni` the client sent). Each name's record carries what was negotiated for
  that name and, below TLS 1.3, the certificate chain the server presented
  for it. In the sensor the key is `capture.ServerNameKey`; four goldens pin
  one endpoint reported for two names, for no name, and for the first name
  in another spelling.
- **A passive record's metadata keys are named.** `raw_metadata` is open, so
  that a collector can add evidence without a protocol change, and the
  platform reads it by key name: a key the sensor renames, retypes or stops
  sending is read as empty with no error on either side. So every key a
  passive TLS, SSH or SMB record carries is named and typed in
  `defs/envelope.json`, and the records themselves are pinned as goldens in
  [`fixtures/discovery-shapes/records/`](../fixtures/discovery-shapes/records/),
  written by the real decoders. A key is present only when the sensor saw the
  thing it names: absent means not seen. To add or change a key, change the
  schema and the decoder together and regenerate the goldens
  (`go test ./internal/sensor/capture/ -run TestPassiveRecords -update`); the
  diff of the goldens is the change the platform has to be checked against.
- **An endpoint can be reported twice in a dedup window, the second time
  complete.** A sensor reports a passive TLS or SSH endpoint once per window
  (per server name where `capture.recordPerServerName` is on). When that
  record was incomplete (no certificate chain below TLS 1.3, a ClientHello cut
  short, one side of an SSH key exchange) and a later connection is read
  whole, the sensor sends one more record for the same endpoint, with the same
  keys and more of them present. The two may describe different client
  connections. A platform merges them as it merges any two records of an
  endpoint: a key the second record lacks is not a retraction of the first.
- **A Kubernetes inventory carries no credentials.** A `kubernetes_inventory`
  job (capability `kubernetes_inventory_v1`, offered only by a device agent
  running in a cluster) describes the cluster the agent runs in through the
  agent's own service account. Its result is the typed, closed record of
  `defs/kubernetes-inventory.json`, sent as one job result per part. See
  [`design/kubernetes-inventory.md`](design/kubernetes-inventory.md).
  Traefik's members and the `traefik` section are sent only when the job's
  parameters carry `"traefik": true`; parameters are open, so this needs no
  capability: an agent that does not know the parameter ignores it and sends
  the record without them, and a platform reads a missing `traefik` section
  as "not collected by this agent".
- **A sensor heartbeat's `interface_stats` count what the capture lost.** The
  sensor sends one entry, `interface_name` `aggregate`, covering every
  interface. `packet_count` is the packets read from the capture.
  `drop_count` is the packets the capture filter admitted that no decoder
  saw: those the kernel dropped because the capture buffer was full (the
  sensor fell behind for longer than `capture.bufferSize` holds), and those
  read and then dropped because the decoders' queue was full. `drop_rate_pct`
  is `drop_count` over the packets admitted, which is `packet_count` plus the
  kernel's drops, as a percentage. Earlier sensor releases counted only
  the queue's drops, so a sensor whose buffer overflowed reported
  `drop_count` 0. Drops by the network interface itself are in neither field:
  they cover all of the interface's traffic, and the sensor logs them.
- **Certificate rotation** happens when the client certificate has under 30 days
  left: a fresh key, a new certificate, a new agent secret, and the old
  certificate is revoked.

## Version and capabilities

Every request names the protocol in a header:

    Vista-Agent-Protocol: 1

The registration request also carries the agent's kind and offer:

    "agent_kind": "sensor",
    "protocol": {"version": 1, "capabilities": ["identity_dns_v1", "scan_plan_v1", "verify_certificate_v1"]}

Every registration, heartbeat and job answer names the platform's protocol in
the same object, with the capabilities the platform will use with this agent.
An answer without a body (the device agent's empty job poll, `204`) carries
them in the header: `Vista-Agent-Protocol: 1; capabilities=device_discovery`.
Today the sensor offers `identity_dns_v1`, `scan_plan_v1` and
`verify_certificate_v1`; the device agent offers `device_discovery` and
`host_crypto_v1`.

The agent keeps the intersection of its capabilities and the platform's.
Capabilities are additive: an unknown one is ignored by both sides. Work whose
capability was not negotiated, and any command or job type the agent does not
run, is acknowledged as refused with the code `unsupported_command`; nothing is
run.

The integer is a major version. Additive features are capabilities; a new
major version is a new schema directory (`v2/`), and `v1/` is never changed
incompatibly once released. Matching release numbers of an agent and a
platform are not evidence that they work together; only the tested pairs
published with each platform release are.

## Host crypto inventory (`host_crypto_v1`)

A device agent that offers `host_crypto_v1` runs two things for a platform
that negotiates it ([`host-crypto.md`](host-crypto.md)):

- **`host_crypto` jobs.** Parameters
  ([`defs/host-crypto-job.json`](../schemas/managed/v1/defs/host-crypto-job.json)):
  `mode` (`local`, the agent's own host, or `remote`); for `remote` the target
  and transport exactly as a remote `host_inventory` job (`ip_address` or
  `hostname`, `ssh_port`, `ssh_host_key_fingerprint`, `transport` `ssh`) and
  the sealed credentials (`username` with `password` or `private_key` and
  `passphrase`); and `options`, a closed object (`home_directories`,
  `default_keystore_passwords`, `exclude_paths`, `sweep_roots`, `max_files`,
  `max_file_bytes`, `max_records_per_section`, `max_duration_seconds`). An
  option the agent does not know is refused; a bound above its maximum is
  lowered to it. The agent adds its `host_crypto_exclude_paths` and
  `host_crypto_sweep_roots` settings to every job's `exclude_paths` and
  `sweep_roots`. A sweep root may not be a whole filesystem. The result carries the report as `host_crypto`
  ([`defs/host-crypto-report.json`](../schemas/managed/v1/defs/host-crypto-report.json)),
  also on a failure that has a partial report. A job's overall timeout, when
  it names no `timeout_seconds`, is its `max_duration_seconds` (15 minutes by
  default) plus two minutes. A remote job's result carries the SSH host key
  it connected through in `metadata`: `ssh_host_key_fingerprint`,
  `ssh_host_key_type` and `ssh_host_key_verification` (`pinned`,
  `known_hosts`, `first_use` or `skipped`), the names device interrogation
  already uses, so the platform can pin a key first seen on first use. A job
  runs whether or not the scheduled collection (`host_crypto_enabled`) is on,
  but its `home_directories` and `default_keystore_passwords` never exceed the
  agent's confirmed settings: the agent lowers them and says so in the
  report's errors (step `scope`).
- **Local submissions.** With the setting `host_crypto_enabled` on, the agent
  collects its own host on a schedule and posts
  `POST /api/v1/device-interrogation-service/agents/{id}/host-crypto`
  ([`host-crypto.submission.schema.json`](../schemas/managed/v1/host-crypto.submission.schema.json)),
  which, like a local host inventory, has no job. Without the capability
  negotiated it collects and sends nothing.

There is no message in parts: a report is at most 16 MiB of the 32 MiB a
result may be. Past that the agent cuts it honestly (certificate PEM first,
then the longest lists), marks each cut section `partial` and lists a
`max_result_bytes` limit for it.

## When an agent and a platform do not share version 1

Both sides fail closed. Nothing is guessed.

**The platform refuses the agent** with `426 Upgrade Required`:

    {"code": "agent_protocol_unsupported", "agent_protocol": 2, "supported": [1],
     "message": "This agent speaks managed protocol 2; this platform (version X) supports 1. Install the agent version listed under Discovery -> Sensors & Agents."}

No job is handed out and nothing is ingested. The console shows the agent as
incompatible rather than offline.

**The agent refuses the platform** when an answer names no protocol (a platform
that predates version 1), names another version, or is a 426. It then runs no
job, submits no result and applies no configuration, and logs one line:

    platform speaks managed protocol 2; this agent supports 1; nothing will be collected until the agent or the platform is changed

The next heartbeat it can send carries that line as `protocol_error`, and the
agent keeps heartbeating, so a platform that is changed to version 1 is picked
up on its next answer without a restart.

**At enrollment** the same refusal, or an answer that breaks version 1 (a
private key in it, or no agent secret), stops the agent with exit status 78
(`EX_CONFIG`). The installers' service units do not restart on 78, so the agent
does not hammer the platform with a key it cannot use. What to do: install the
agent version the platform lists under **Discovery → Sensors & Agents**, or
upgrade the platform, and generate a new registration key if the old one was
spent.

## How it is tested

In this repository, with no platform and no network:

- `internal/testsupport/protocolschema` validates every fixture against its
  schema: each `valid*` and `refused*` fixture must validate, each `invalid*`
  fixture must not, every schema needs a valid fixture, every fixture needs a
  schema, and a `$ref` that leaves `schemas/managed/v1/` does not compile.
- `internal/sensor/capture` runs one connection of each passive shape (SSH
  with both halves, SMB, a STARTTLS upgrade, TLS on a port no table lists, TLS
  with a ClientHello cut short, and one endpoint reported per server name:
  TLS 1.2 with its certificate, TLS 1.3 for another name, no name, and the
  first name in another spelling) through the real capture path and compares the
  record with its golden; each record must be a valid envelope and may carry
  no metadata key the schema does not name. The same records, as one upload,
  are `fixtures/managed/v1/discovery-batch/valid-passive-records.json`.
- `internal/testsupport/fakeplatform` is an in-process platform for tests: it
  enrolls agents with a CA generated at test time, requires mTLS afterwards,
  hands out commands and jobs, takes results and rotates certificates. It
  validates everything an agent sends against the schemas and, while it
  behaves, everything it answers; it can be told to misbehave (no protocol,
  version 2, 426, a private key or no secret in the enrollment answer,
  unsealed credentials). The agents' real clients are tested against it for
  every flow and every refusal.

Both run in `go test ./...`, which the pull-request gate runs.

The platform's side of the contract is tested privately: the platform vendors
a pinned copy of these schemas and holds its own handlers to them, and the
exact released agent binaries are qualified against fresh platform deployments
before a pairing is published. The fake platform here stands in for none of
that.
