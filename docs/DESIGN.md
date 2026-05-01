# DIoDL — Design Document
### Concept, Architecture, Optimization and Roadmap

---

## The problem

Segmenting IoT devices into a VLAN is the standard advice. It is not wrong — but it is incomplete. It protects your network from compromised devices. It does not prevent those devices from attacking the rest of the internet. A device isolated in a VLAN can still participate in a botnet, contribute to a DDoS, or exfiltrate data outbound. The problem is contained locally. The damage happens elsewhere.

DIoDL takes a different position: **no outbound connection is legitimate unless it was preceded by a DNS query that matches an authorized legitimation policy**. The DNS query is the declaration of intent. DIoDL intercepts that declaration, verifies it, and only then opens the communication path — for that device, to that destination, for the duration justified by the DNS TTL. Everything else is denied by default.

This is not network segmentation. It is **legitimation-based access control**.

---

## Core principles

**Default deny** — nothing passes without prior legitimation. The absence of a rule is a denial.

**DNS as the legitimation gate** — the resolver is the single point of verification. No DNS query, no connection. The device must declare intent before acting.

**Passive aggregation** — DIoDL does not generate data. It aggregates data that already exists: DNS queries, firewall logs, ARP tables, DHCP leases. No agents, no polling, no background resolution, no repeated queries. Everything is opportunistic and cached.

**Lightweight by design** — some processing overhead is honest and unavoidable. DIoDL processes firewall logs and DNS events. The goal is to minimize this overhead by reusing existing data and caching aggressively. DIoDL does not generate DNS traffic of its own.

**Fail loud** — if a dependency is missing or misconfigured, DIoDL says so clearly and does not start in a partial or silent failure state.

---

## Architecture

```
IoT Device (on selected interface)
    │
    ├─── DNS query ──────────────► Unbound
    │                                  │
    │                           DIoDL Python module
    │                                  │
    │                           checks legitimation policy
    │                           (vendor list / behavioral consensus)
    │                                  │
    │                           if legitimate:
    │                           resolves query
    │                           extracts IPs from response
    │                           adds IPs to brand/group pf table
    │                           caches PTR (one lookup, cached)
    │                                  │
    │◄─── DNS response ────────────────┘
    │
    ├─── connection ─────────────► ALLOWED (IP in pf table)
    │
    └─── connection (no prior DNS) ► DENIED → pf log → dashboard
```

---

## Device grouping

DIoDL does not create one firewall rule per device or one rule per DNS query. Rules are created per group. Groups are the primary unit of management.

**Three grouping modes, non-exclusive:**

**By brand (default, automatic)**
MAC OUI identifies the hardware vendor. All devices sharing the same OUI are grouped under the same brand profile. One pf rule per brand, not per device.

- 30 devices from 5 brands = 5 rules
- new Philips device added → joins existing Philips group automatically
- one legitimation list per brand: `philips.txt`, `meross.txt`, `ikea.txt`

This reflects how IoT networks are actually built — users tend to buy devices from the same brand as their hub/bridge.

**By chip/hardware OUI**
Some products use third-party WiFi chips. OUI may identify the chip vendor rather than the product vendor. This grouping is useful when product brand and chip brand diverge.

**Manual groups**
Administrator-defined groups: "cameras", "bulbs", "sensors", regardless of brand. Full manual control for edge cases.

**Unclassified devices**
Devices with unknown OUI or ambiguous identification are placed in a quarantine group with a conservative policy. The dashboard flags them for manual review.

---

## Legitimation policy

A connection is legitimated when the DNS query satisfies one of the following:

**Vendor declaration list**
Plain text file, one entry per line, associated with a brand or group profile. Each entry specifies domain, protocol, and port. The pf rule generated includes port and protocol — not just src/dst IP.

```
# meross.txt
api.meross.com       tcp/443
iot.meross.com       tcp/443
mqtt.meross.com      tcp/8883
time.cloudflare.com  udp/123
```

Common IoT ports: 80 (HTTP), 443 (HTTPS), 1883 (MQTT unencrypted), 8883 (MQTT TLS), 5683 (CoAP), 123 (NTP).

Port anomaly detection (v0.2): if a device connects on a port not present in its baseline history, DIoDL raises a dashboard alert. No blocking — alerting only, to avoid false positives. Data already available in pf logs, zero overhead.

Lists can be provided by the vendor, maintained by the DIoDL community, or derived from behavioral observation.

**Behavioral consensus**
DIoDL observes DNS query patterns across devices in the same group. A domain contacted by a statistically significant majority of devices in a group is considered baseline-legitimate.

Default threshold: 80% of devices in a group must contact a domain for it to enter the baseline.

This is robust against targeted compromise: 1 anomalous device out of 100 does not pollute the baseline. 100 out of 100 devices contacting a domain means it is almost certainly legitimate infrastructure.

**Manual override**
Administrator can explicitly authorize or deny any domain for any device or group, permanently.

---

## Hardcoded IPs — passive detection

Some devices bypass DNS entirely and connect to hardcoded IP addresses. DIoDL cannot legitimize these via DNS interception.

Detection is passive and free — the default deny rule already blocks these connections and logs them. DIoDL reads the pf block logs, identifies connections from the IoT interface with no associated prior DNS query, and surfaces them in the dashboard.

For each blocked hardcoded IP connection:
- PTR lookup (once, cached permanently or until TTL)
- MAC OUI whois of the source device
- automatic match: does the PTR hostname belong to the device brand's infrastructure?

Dashboard interpretation:
- PTR matches brand → probable legitimate hardcoded IP, suggest adding to static whitelist
- PTR does not match brand → suspicious, flag for review
- no PTR → unknown, flag for review

Static IP whitelists are managed separately from DNS-based legitimation lists.

---

## Caching strategy

DIoDL caches aggressively to avoid redundant lookups:

| Data | Source | Cache duration |
|------|--------|---------------|
| DNS resolved IPs | Unbound response | DNS TTL |
| PTR of destination IP | One lookup at first appearance | PTR TTL |
| MAC OUI → brand | Static local database | permanent |
| DHCP hostname | DHCP leases | lease duration |
| mDNS service type | mDNS observation | configurable |

No data is fetched if already in cache. PTR lookups for the same IP are never repeated within the cache TTL. The dashboard reads from the DIoDL local cache, not from live lookups.

---

## Firewall rules structure

Per-group pf tables, not per-device and not per-query:

```
# one table per group, populated dynamically by DIoDL
table <diodl_philips_dst> persist
table <diodl_meross_dst>  persist
table <diodl_unknown_dst> persist

# one rule per group — includes port and protocol
pass out on $iot_if proto tcp from <diodl_philips_src> to <diodl_philips_dst> port {443}
pass out on $iot_if proto tcp from <diodl_meross_src>  to <diodl_meross_dst>  port {443 8883}
pass out on $iot_if from <diodl_unknown_src> to <diodl_unknown_dst>

# default deny — everything else blocked and logged
block out log on $iot_if from any to any
```

`PlatformBase.add_to_table()` accepts ip, group, port, protocol, and ttl. Port and protocol are required — wildcard only for static whitelists where port is genuinely unknown.

---

## Self-protection — rate limiting

A compromised device can attempt to DDoS the firewall itself via DNS query floods or connection floods. DIoDL includes two layers of protection:

**DNS query rate limiting — Unbound native**
Configured in Unbound before the DIoDL module is invoked:
```
ip-ratelimit: 100
ip-ratelimit-factor: 10
```
Excessive queries from a single IP are dropped by Unbound before reaching DIoDL. Zero overhead on the Python module.

**Connection rate limiting — pf native**
```
block out on $iot_if from any to any max-src-conn-rate 20/1
```
Excessive connection attempts are blocked by pf before generating log entries. DIoDL never sees the flood.

Exceeding either rate limit triggers a dashboard alert — rate limiting events are themselves anomaly signals regardless of cause.

---

## IPv6

IPv6 support is available but **disabled by default**.

IPv6 removes NAT, giving each device a globally routable address. This eliminates an implicit (if unintentional) security boundary that many networks rely on. Enabling IPv6 on IoT devices requires careful consideration.

When IPv6 is enabled in DIoDL, the mechanism is identical to IPv4: AAAA records are intercepted, IPv6 destination tables are maintained per group, pf6 rules mirror the IPv4 structure.

**Dependency on pfSense master switch:**
If IPv6 is disabled at the pfSense level, the IPv6 option in DIoDL is greyed out and unavailable. DIoDL reads the pfSense IPv6 state at startup and reflects it in the UI. Enabling IPv6 in DIoDL requires IPv6 to be enabled in pfSense first.

---

## Interface selection

DIoDL operates on administrator-selected interfaces only. At configuration time, all available pfSense interfaces are presented in a multi-select list, using their actual names as configured in pfSense (VLAN_IOT, Samanta, OsvaldoNet — whatever the administrator named them).

DIoDL makes no assumptions about interface names.

**No interface selected** → DIoDL does not start. Warning: "select at least one interface."

**LAN selected** → DIoDL starts but displays a persistent warning: "DIoDL is active on LAN. This affects all devices on the network. A dedicated IoT interface is strongly recommended."

The warning does not block operation — the administrator's choice is respected. The risk is communicated clearly.

---

## DNS response timing

DIoDL must update the pf table before or after forwarding the DNS response to the device. The two modes have different trade-offs and are configurable per interface and per device (device-level overrides interface-level default).

**Blocking mode (default for IoT interfaces)**
DIoDL updates the pf table first, then forwards the DNS response. The device receives the answer only after the firewall rule is already active — no race condition, no failed first connection attempt.

Latency introduced: time of `pfctl -t table -T add IP` — a local Unix socket operation, typically 1–5ms. Irrelevant for IoT devices. Not acceptable for general-purpose interfaces.

**Async mode (default for non-IoT / general-purpose interfaces)**
DIoDL forwards the DNS response immediately and updates the pf table in a background thread. Race condition is theoretically possible but practically negligible — pfctl completes in 1–5ms, TCP connection setup takes longer. On cache hit (IP already in table) latency is zero regardless of mode.

**Configuration granularity:**
- per interface: set in interface profile (`blocking` or `async`)
- per device: explicit override, takes precedence over interface default

This allows mixed deployments: IoT VLAN in blocking mode, LAN in async mode, one specific LAN device in blocking mode if needed.

**Cache interaction:**
On cache hit the resolved IP is already in the pf table. Both modes are effectively zero-latency. The timing distinction only matters on the first resolution of a previously unseen IP.

---

## Pass list

Devices on the pass list are completely excluded from DIoDL processing. No legitimation check, no DNS interception, no firewall rules applied by DIoDL.

**Implementation:**
```
# pass list table — populated from DIoDL configuration
table <diodl_passlist> persist

# pass list rule — must appear before all DIoDL group rules
pass out on $iot_if from <diodl_passlist> to any
```

The pass list rule takes precedence over all DIoDL group rules by position in the pf ruleset. DIoDL also skips processing DNS queries originating from pass-listed devices — no legitimation check is performed, no pf table update is triggered.

**Pass list membership:**
- identified by MAC address (translated to current IP via ARP/DHCP)
- managed from the dashboard
- applies per interface: a device can be pass-listed on one interface but not another

**Intended use cases:**
- general-purpose devices on a shared interface (PC, laptop)
- devices whose traffic pattern is too complex or dynamic for legitimation lists
- temporary bypass during troubleshooting

**Dashboard:**
Pass-listed devices are shown in a dedicated section. Their traffic is not logged or analyzed by DIoDL. A warning is displayed if a pass-listed device is on an IoT-designated interface — this is unusual and worth flagging.

---

## Dashboard

The dashboard aggregates existing data for human-readable legitimation management. It does not generate additional DNS traffic or network queries.

**Three views, non-exclusive:**
- by brand (automatic, MAC OUI derived)
- by hardware chip (OUI of radio chip)
- by manual group (administrator-defined)

**Per group, the dashboard shows:**
- active legitimated connections (DNS query → resolved IP → rule active)
- blocked connections with no prior DNS (hardcoded IP attempts)
- blocked DNS queries (domain not in legitimation list)
- rate limit events (anomaly signal)
- devices in the group with MAC, OUI brand, DHCP hostname

**Per blocked event:**
- source device: MAC, OUI brand, DHCP hostname
- destination: IP, PTR (cached), subnet match with device brand
- suggested action: add to legitimation list / add to static whitelist / ignore

**Legitimation list management:**
- inline editing from the dashboard
- one-click "add to legitimation list" from a blocked DNS event
- one-click "add to static whitelist" from a blocked hardcoded IP event

---

## Dependencies and startup validation

DIoDL validates all dependencies at startup and reports clearly:

| Dependency | If missing |
|-----------|-----------|
| Unbound Python mode enabled | error, exit, instructions |
| pf active | error, exit |
| at least one interface selected | warning, do not start |
| IPv6 disabled in pfSense | IPv6 option greyed out in UI |
| pfBlockerNG present | optional integration available |

---

## Integration

**Current target:**
- Unbound (Python module via `module-config`)
- pf (table management via `pfctl`)
- pfSense (manual deployment)

**Planned:**
- pfBlockerNG plugin
- OPNsense (same Unbound mechanism)
- community legitimation list repository
- anonymized behavioral consensus federation

---

## Ongoing optimization

This document and the codebase are living artifacts. As the system matures, optimization passes will address:

- performance profiling of the Python module under load
- pf table size limits at scale
- cache eviction strategies
- behavioral consensus algorithm tuning
- federation privacy model

---

## Roadmap

**v0.1 — Proof of concept**
- [ ] Unbound Python module — DNS interception
- [ ] pf table management — per-group dynamic rules
- [ ] TTL-based rule expiry
- [ ] Basic legitimation list (plain text per brand)
- [ ] MAC OUI → brand automatic grouping
- [ ] Manual group support
- [ ] Unclassified device quarantine group
- [ ] Hardcoded IP detection via pf block logs
- [ ] PTR cache for blocked IPs
- [ ] DNS rate limiting (Unbound config)
- [ ] Connection rate limiting (pf config)
- [ ] Pass list — per-interface, MAC-based, full bypass
- [ ] DNS response timing: blocking mode (default) and async mode
- [ ] IPv4 only
- [ ] Tested on pfSense with Unbound

**v0.2 — Usable prototype**
- [ ] Learning mode (time-bounded observation)
- [ ] Candidate legitimation list from learning mode
- [ ] Device auto-identification (OUI + DHCP + mDNS)
- [ ] Confidence scoring for device-profile association
- [ ] Basic dashboard (read-only)
- [ ] IPv6 support (optional, switch)
- [ ] Interface selection UI with per-interface timing mode
- [ ] Per-device timing mode override
- [ ] Pass list management UI
- [ ] Startup dependency validation

**v0.3 — Community**
- [ ] Dashboard with inline legitimation management
- [ ] Community legitimation list format and repository
- [ ] Vendor-provided list support
- [ ] Behavioral consensus (local)
- [ ] pfBlockerNG plugin integration

**v1.0 — Production ready**
- [ ] Federated behavioral consensus (anonymized)
- [ ] OPNsense support
- [ ] Full documentation
- [ ] Automated tests

---

## Implementation notes

These decisions emerged during the v0.1 implementation and are recorded here for reference.

**EVENT_REPLY, not EVENT_NEW**
The Unbound Python module acts on `EVENT_REPLY`, not `EVENT_NEW`. Acting on the query before resolution would work for DENY paths (return REFUSED immediately), but for ALLOW paths the resolved IPs are only available in the response. Processing the reply allows a single code path for both outcomes.

**Fail open on unhandled exception**
If an unhandled exception occurs inside `_handle_reply`, DIoDL passes the query rather than blocking it. A bug in DIoDL must not cause a DNS outage. This tradeoff is explicit — the event is logged at ERROR level so the failure is visible.

**Hardcoded IP detection — no pf table update**
When a hardcoded IP is detected via pf block logs, DIoDL does not add the IP to any pf table. Detection is passive and informational only. The administrator decides whether to add the IP to a static whitelist. This is intentional — automatic whitelisting of unrecognized IPs would undermine the default deny principle.

**MAC extraction from Unbound qstate**
The Unbound Python API does not expose query source uniformly across versions. DIoDL tries two known struct layouts. If both fail, `mac` is `None` and the device is treated as quarantine group — the conservative fallback.

**Behavioral consensus — port default**
When a domain passes via consensus (not vendor list), the pf rule uses `tcp/443` as default port. This is reasonable for the majority of cloud IoT traffic but will need extension in v0.2 when historical port data is available from the baseline.

**DHCP lease parser — dual format**
`pf.py` auto-detects ISC dhcpd format (pfSense ≤ 2.6) and Kea CSV format (pfSense 2.7+). No configuration required.

**TTL sweep — conservative by design**
The TTL sweep runs every 30 seconds. A rule may remain active up to 30 seconds after DNS TTL expiry. This is intentional — cutting an active IoT session mid-transfer is worse than leaving a rule open slightly longer than strictly necessary.

---

## Out of scope by design

- LAN-to-LAN traffic control
- Deep packet inspection
- Replacing existing firewall, IDS/IPS, or segmentation tools
- Cloud connectivity or telemetry
- Endpoint agents

DIoDL composes with existing tools. It does not replace them.

---

## Threat model

| Threat | DIoDL response |
|--------|---------------|
| Device contacts unknown C2 domain | blocked — not in legitimation list |
| Device contacts unknown IP (hardcoded) | blocked — detected via pf logs, flagged in dashboard |
| Device participates in DDoS via DNS flood | rate limited by Unbound before reaching DIoDL |
| Device participates in DDoS via connection flood | rate limited by pf before generating log flood |
| Device compromised, contacts legitimate vendor domain | allowed — indistinguishable from normal behavior |
| Compromised device contacts new domain | blocked — not in legitimation list, flagged |
| Vendor infrastructure compromised | allowed — legitimate domain resolution |
| Device with hardcoded IP, PTR matches brand | flagged, administrator decision |
| Device with hardcoded IP, PTR does not match brand | flagged as suspicious, high priority |
