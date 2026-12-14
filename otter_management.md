# Managed Otter operation

OTserver can enroll Otter as a machine principal, bind it to one exact site, manage scan
configurations, and schedule or start scans. Scanner credentials authorize only the managed Otter
API and that scanner's own imports. They are not Payload user credentials.

## Set up a managed scanner

1. Configure a stable `OTSERVER_OTTER_ENCRYPTION_KEY` and the public controller URL in **Settings >
   Application settings**. Generate the encryption key with `openssl rand -hex 32`, back it up, and
   provide the same value to the web process and any external workers.
2. Create an Otter scanner from **Otter > Scanners**. Enroll it with the single-use token shown by
   OTserver:

   ```sh
   otserver-otter controller --server-url https://otserver.example --enroll --ack-authorized
   ```

   Paste the enrollment token into the scanner's standard input when prompted. For same-host
   development, `http://localhost:3000` is allowed. Other controller hosts require HTTPS.

3. Create an **Otter configuration** for that scanner and exact site. Select the scan interface,
   targets, protocol options, and any human import overrides. The scanner must report its selected
   interface and adapter inventory to OTserver. **Include scanner host (self-report)**
   (`configuration.selfReport`) is disabled by default; enabling it requires a scanner advertising
   `self-report-v1` or `self-report-v2` and records the scanner host's own operating system,
   hardware, and network adapter details as a high-quality `self-report` observation and protocol
   type (`self-report-v2` embeds the full Micro-Otter `inventory-v1` document including installed
   software and security posture). **Query Micro-Otter agents** (`configuration.microOtter`) is
   also disabled by default; enabling it requires a scanner advertising `micro-otter-v1`. Optional
   `configuration.microOtterCaPem` or `configuration.microOtterPinnedFingerprints` tighten server
   verification; when omitted, Otter uses mandatory PQ-TLS 1.3 with any valid ML-DSA-65 server
   certificate. Store Micro-Otter HTTP Basic passwords or custom ML-DSA-65 mutual PQ-TLS client
   certificates/keys in the write-only **Credentials** section, or let a scanner advertising
   `micro-otter-client-cert-v1` generate its own ML-DSA-65 client CA and client certificate locally
   from the management interface.
4. Start a manual run from the configuration or create a schedule that references it. Manual runs
   require an explicit authorization confirmation. Scans and imports remain separate: a queued scan
   import can still be processing after Otter finishes the run.

See the [Otter operator guide](otserver-otter/README.md#managed-controller-operation) for scanner
installation, credential storage, updates, and troubleshooting.

## Wire routes

Administrators can download the full generated OpenAPI reference from **API documentation** in the
admin navigation (`GET /api-docs/openapi.json`); it documents every route below with its principal,
limits, and status codes. Other signed-in users receive only the inventory subset. Scanner routes use
the machine credential (`Authorization: Otter <token>`); human routes require the Otter Config
capability (plus same-origin browser checks on writes). The passive-status payload contract below
remains authoritative for that endpoint.

| Method and path                                                                                      | Principal                                   | Purpose                                                                                       |
| ---------------------------------------------------------------------------------------------------- | ------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `POST /api/otter/v1/enroll`                                                                          | Enrollment token (body, single-use, 15 min) | Exchange token + scanner report for a 365-day machine credential                              |
| `POST /api/otter/v1/poll`                                                                            | Scanner                                     | Heartbeat + report; returns one run, update, cancellation, passive policy, or idle            |
| `POST /api/otter/v1/passive-status`                                                                  | Scanner                                     | Passive batch report / final acknowledgement                                                  |
| `POST /api/otter/v1/credentials/rotate`                                                              | Scanner                                     | Replace own machine credential                                                                |
| `POST /api/otter/v1/runs/{id}/start`                                                                 | Scanner (run owner, lease)                  | Mark assigned run running (30-min lease)                                                      |
| `POST /api/otter/v1/runs/{id}/heartbeat`                                                             | Scanner (run owner, lease)                  | Renew lease, report progress                                                                  |
| `POST /api/otter/v1/runs/{id}/finish`                                                                | Scanner (run owner, lease)                  | Report terminal run outcome                                                                   |
| `GET /api/otter/v1/updates/{id}/binary`                                                              | Scanner (own update)                        | Download the assigned signed release                                                          |
| `POST /api/otter/v1/updates/{id}/status`                                                             | Scanner (own update)                        | Report verify/install/failure progress                                                        |
| `POST /api/asset-imports`, `GET /api/asset-imports/{id}`, `POST /api/asset-imports/{id}/retry`       | Scanner (own site) or user                  | Upload and track managed import results                                                       |
| `GET /api/otter/v1/overview`                                                                         | Human                                       | Management UI aggregation                                                                     |
| `GET /api/otter/v1/updates/releases`, `POST /api/otter/v1/updates`                                   | Human                                       | List releases, queue scanner updates                                                          |
| `POST /api/otter/v1/scanners`, `GET /api/otter/v1/scanners/{id}`, `POST …/revoke`, `POST …/reenroll` | Human                                       | Scanner enrollment management                                                                 |
| `GET/POST /api/otter/v1/profiles/{id}/credentials`                                                   | Human                                       | Redacted credential state; encrypted SNMP, OPC UA, and Micro-Otter credential writes          |
| `GET/POST /api/otter/v1/scanners/{id}/internal-micro-otter-credentials`                              | Human                                       | Redacted state and write-only encrypted password for the scanner's embedded Micro-Otter agent |
| `POST /api/otter/v1/scanners/{id}/micro-otter-client-cert`                                           | Human                                       | Request scanner-local generation or regeneration of ML-DSA-65 mTLS client/CA certificates     |
| `POST /api/otter/v1/runs`, `POST /api/otter/v1/runs/{id}/cancel`                                     | Human                                       | Queue manual runs; cancel (no current client calls cancel)                                    |

## Micro-Otter host inventory

Otter scanners advertising `micro-otter-v1` can query read-only
[OTserver Micro-Otter](https://github.com/OTserverOtter/OTserver-micro-otter) endpoint inventory
agents (`HTTPS GET /api/v1/all`, default TCP `7984`) over mandatory post-quantum TLS 1.3
(`X25519MLKEM768` + `ML-DSA-65`), and scanners advertising `self-report-v2` emit the same
canonical `micro-otter.inventory` v1 schema for the scanner host itself.

- **Capability gating and defaults**: `configuration.microOtter` defaults to `false`. An upgrade
  migration (`20261212_120000_otter_micro_otter_defaults`) sets unset `configuration.microOtter`
  values on existing configurations to `false`. When disabled, all `microOtter*` configuration
  fields and `microOtterCredentials` are omitted from run snapshots so older scanners continue
  running unchanged.
- **PQ-TLS server verification**: Enabling `configuration.microOtter` uses mandatory PQ-TLS 1.3
  (`X25519MLKEM768` + `ML-DSA-65`). Optional `configuration.microOtterCaPem` (ML-DSA-65 CA bundle)
  or `configuration.microOtterPinnedFingerprints` (IPv4 or `"*"` mapped to a 64-hex SHA-256 leaf
  fingerprint) tighten server trust; when omitted, Otter accepts any valid, in-window ML-DSA-65
  server certificate (`trustMode: "unpinned"`).
- **Scanner-generated mTLS client certificates**: Scanners advertising
  `micro-otter-client-cert-v1` can generate their own ML-DSA-65 Client CA and client leaf
  certificate locally on request (`POST /api/otter/v1/scanners/{id}/micro-otter-client-cert`,
  automatically triggered when saving an `mtls_pq` profile for a scanner with no certificates yet,
  and auto-initialized before `mtls_pq` runs if no explicit client credentials are stored). Private
  keys never leave the scanner; the public Client CA PEM and client certificate PEM are reported
  back and exposed in the management UI for deployment to Micro-Otter agents.
- **Endpoint security metadata**: `GET /` advertises `Micro-Otter-Encryption: pq-tls-1.3` and
  `Micro-Otter-Auth-Mode: none`, `password`, or `mtls_pq`. Otter reads the headers only over
  verified PQ-TLS and sends no Basic credentials on this request. A server using mTLS still
  requires a valid client certificate to serve `GET /`. An advertised mode must match an explicit
  configuration. Older agents that omit both headers still work with the configured auth mode
  and the same TLS checks. For legacy targets with mixed credentials, select the target's mode
  explicitly; without a selection Otter uses the first configured mode and retries only within it.
- **Authentication and encrypted credentials**: Select `configuration.microOtterAuthMode` (`none`,
  `password`, or `mtls_pq`). Password and `mtls_pq` modes require matching write-only entries in
  `microOtterCredentials` via `POST /api/otter/v1/profiles/{id}/credentials` (encrypted with
  `OTSERVER_OTTER_ENCRYPTION_KEY`, never returned to profile reads or audit logs). A new run
  snapshots only the credentials for its selected mode, or none for `none`. Changing the mode
  leaves the stored credentials available for future runs. The default password username is
  `otter` for new standalone and embedded agents and for Otter queries with no username supplied.
  Existing configured usernames are retained; enter the existing username when querying an agent
  set up with a different value.
- **Target scope and limits**: Optional `configuration.microOtterTargets` restricts queries to
  specific IPv4 addresses or CIDR ranges (otherwise scan targets are used). Optional
  `configuration.microOtterPort` (`1..65535`, default `7984`) and
  `configuration.microOtterTimeoutSeconds` (`1..120`, default `10`) tune transport behavior.
- **Contract enforcement and display**: Observations arrive as high-quality `micro-otter` (or
  `self-report`) observations carrying `raw.microOtterInventory` conforming to
  `otserver-otter/micro-otter/contracts/inventory-v1.schema.json`. Legacy `self-report-v1`
  imports without `raw.microOtterInventory` remain valid. SMBIOS/DMI serials stay descriptive only.
  Recorded host inventory (software packages, hardware, OS, and security posture) appears on the
  asset's **Host inventory**, **Hardware**, and **Security** tabs.
- **Internal Micro-Otter configuration**:
  - **Self-report collector (`configuration.selfReportConfig`)**: Configured under **Protocol
    Configuration → Self-report (Internal Micro-Otter collector)** to toggle collected inventory
    sections (`identity`, `hardware`, `os`, `network`, `software`, `security`) and optional
    dot-path `excludeFields`.
  - **Embedded PQ-TLS agent (`otter-scanners.internalMicroOtter`)**: The `internalMicroOtter`
    policy configures the embedded server's port, listen addresses, allowed CIDR networks,
    authentication, inventory sections, and `excludeFields`. Scanners advertising
    `internal-micro-otter-lease-v1` receive an `internalMicroOtterLease` (`revision`, `expiresAt`)
    on polls and run heartbeats. The lease lasts one hour and can be renewed without resending the
    policy once the scanner reports the applied revision. Expiry or a failed refresh marks the
    policy stale while the embedded listener continues with its last applied configuration. An
    explicit disable stops it. Older `internal-micro-otter-v1` scanners receive policies on idle
    polls only. Passwords are stored encrypted via
    `POST /api/otter/v1/scanners/{id}/internal-micro-otter-credentials` and never returned to human
    reads. Clearing the password disables password-mode listeners and removes the managed password
    file on the scanner. Scanner records show the reported lease, runtime state, and ML-DSA-65
    certificate fingerprint.

## Passive discovery between scans

Capable Otter scanners can listen for receive-only Layer-2 traffic while idle. Passive discovery does
not send probes, create scan imports, infer that a silent device is offline, or authorize a different
interface or site.

### Enable and select a configuration

New configurations have **Passive discovery** enabled and a report interval of 60 minutes. The
interval can be set from 1 to 1,440 minutes. An upgrade migration sets a missing
`configuration.passiveEnabled` on existing configurations to `false` and preserves explicit
choices. Back up the database, finish or cancel active runs, and run `pnpm migrate` before serving
the upgraded application. Enable passive discovery explicitly on any existing configuration that
should use it.

The scanner must advertise the `passive-v1` capability. OTserver only returns an idle policy when
the scanner is enabled, its machine credential is valid, the exact site allows imports, and at least
one eligible configuration exists. If one configuration is eligible, it is selected automatically.
If several are eligible, exactly one must have **Designate for passive capture** selected. Ambiguity
means no policy and no capture. A missing policy never grants permission.

The policy binds the configuration, site, adapter identity, interface, scan ranges, enabled passive
protocols, and report interval. The server returns it with an idle poll and expires it after five
minutes. Otter stops when the policy expires, the interface or adapter MAC changes, authorization
is revoked, the configuration changes, or the site blocks imports. It does not open every adapter.
The scanner intersects configured ranges with directly attached interface prefixes before retaining
address claims.

Passive frame decoding currently covers ARP, LLDP, CDP, and PROFINET DCP. It ignores self-originated
frames, invalid sender MACs, malformed frames, and protocols disabled in the policy. VLAN tags are
retained separately from an advertised port VLAN. This is evidence of what the selected interface
heard, not proof of physical adjacency. Advertised addresses do not expand scan scope.

### Status contract

Otter posts reports to `POST /api/otter/v1/passive-status` using its machine credential. The
scanner identity and site come from authentication; a report cannot choose an asset or site. The
versioned wire contract and fixtures are in
[`otserver-otter/contracts/otserver-passive-status-v1.schema.json`](otserver-otter/contracts/otserver-passive-status-v1.schema.json).

Each report has a UUID `batchId`, selected `configurationId`, 64-character hexadecimal policy
`generation`, `interface`, capture-window `from` and `to` timestamps, and a bounded `senders` list.
A sender is keyed by its unicast MAC and observed VLAN `segment` (`unknown`, `untagged`, or up to
two stacked VLAN IDs). It includes its latest `seenAt` and the protocols heard. Optional address
claims carry their own timestamps. Optional port facts carry a protocol, typed chassis and port IDs,
capture time, changed fields, and an optional withdrawal marker.

The server accepts at most 256,000 request bytes, 500 senders, 8 addresses and 16 port facts per
sender. A port fact's `set` is limited to 8,192 serialized bytes. Windows are limited to 26 hours;
timestamps allow five minutes of clock skew and reports older than 27 hours are rejected. The
scanner caps its own serialized batch at 240,000 bytes. Unknown fields, duplicate senders or port
keys, invalid VLANs, disabled protocols, and facts outside the active policy are rejected.

### Acknowledgement and application

**Settings > Application settings > Queue passive status updates** is enabled by default and is
independent of queued scan imports.

- With queueing enabled, OTserver durably records one pending receipt and queues the bounded job
  before returning `202 Accepted`. The response means accepted, not yet applied. The existing
  imports worker applies it. A retry of the same ID and content returns `202` while pending and
  `200` after application.
- With queueing disabled, the same validated application and audit writes run inline. OTserver
  returns `200` only after they commit.
- Only one unapplied batch may be pending per scanner. A second batch receives `429` and should be
  retried with the same body and ID. Reusing an ID with different content receives `409`. A
  missing, revoked, blocked, or changed policy is rejected; do not retry it until a fresh idle poll
  authorizes capture.

Queued work rechecks scanner enablement, credential expiry and identity, current configuration,
policy generation, site eligibility, and report age before writing. If authorization has changed
since queue acceptance, the job is discarded without inventory changes. Keep retries immutable:
the batch ID and body must not change between attempts. Otter retains pending batches in memory, so
an unaccepted batch can be lost if the scanner stops or restarts.

For a sender with one unambiguous active MAC endpoint in the exact site, OTserver advances asset and
endpoint `lastSeen` using capture time. It binds an address claim only when the address is inside the
configured scan ranges and is not held by another endpoint. Unknown, ambiguous, inaccessible, or
retired senders stay in a bounded unresolved list; passive reports never create physical assets.
LLDP, CDP, and DCP port facts are stored as site-scoped passive evidence and ordered by observation
time, so an older queued fact cannot replace newer evidence. Silence never closes an endpoint or
marks an asset offline.

Mutations use audited writes with the `otter` actor. No asset-import record or upload is created.
The scanner list shows passive status (`Listening`, `Partial coverage`, or the applicable failure
state) and its dropped-observation count. A nonzero drop count means coverage is partial.

Before starting an assigned scan, Otter stops and joins the listener, freezes the final nonempty
window, and waits for its acknowledgement. It starts no discovery probes if that delivery is
rejected or cannot complete within the run's authorization and lease. The final status job may be
queued; scan start does not wait for worker application.

On Linux, raw Ethernet capture requires root or `CAP_NET_RAW`. On Windows, Otter uses Npcap when
available and Microsoft `pktmon` otherwise. The fallback selects the chosen adapter's components;
PROFINET frames are additionally checked against that adapter's MAC. Platform permissions or
capture-driver failures stop passive listening without preventing ordinary controller polling.

## Upgrade and verification

For an upgrade that introduces passive discovery:

1. Back up the database and uploads, and drain or stop managed scans.
2. Upgrade OTserver and run `pnpm migrate`. Existing configurations with no passive choice remain
   disabled.
3. Start the web process and the imports worker, if external workers are used.
4. Upgrade Otter to a build that advertises `passive-v1`, enroll or poll it, then explicitly enable
   passive discovery on the intended configuration.
5. Confirm the scanner reports `Listening` and no unexpected drops. Disable the configuration or
   revoke the scanner to stop authorization. Verify that outstanding queued work is rejected after
   authorization changes.

The management integration suite covers queued and inline delivery, duplicate retries, audit
history, blocked sites, credential revocation, and the absence of imports. Rust unit tests cover
bounded aggregation, policy checks, frame parsing, VLAN context, and platform capture filtering.
Windows-native capture still requires verification on Windows with the selected adapter and its
actual pktmon output.
