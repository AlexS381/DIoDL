# DIoDL
### Deny Implementation on DNS Legitimation

Segmenting IoT devices into a VLAN is the standard advice. It is not wrong — but it is incomplete. It protects your network from compromised devices. It does not prevent those devices from attacking the rest of the internet. A device isolated in a VLAN can still participate in a botnet, contribute to a DDoS, or exfiltrate data outbound. The problem is contained locally. The damage happens elsewhere.

DIoDL takes a different position: **no outbound connection is legitimate unless it was preceded by a DNS query that matches an authorized legitimation policy**.

The DNS query is the declaration of intent. DIoDL intercepts that declaration, verifies it, and only then opens the communication path — for that device, to that destination, for the duration justified by the DNS TTL. Everything else is denied by default.

This is not just network segmentation. It is **legitimation-based access control**.

---

## Core principles

**Default deny** — nothing passes without prior legitimation. The absence of a rule is a denial.

**DNS as the legitimation gate** — the resolver is the single point of verification. No DNS query, no connection. The device must declare intent before acting.

**Passive aggregation** — DIoDL does not generate data. It aggregates data that already exists: DNS queries, firewall logs, ARP tables, DHCP leases. No agents, no polling, no background resolution, no additional DNS traffic. Everything is opportunistic and cached.

**Lightweight by design** — DIoDL processes firewall logs and DNS events as they occur. What is already known is never fetched again.

**Fail loud** — if a dependency is missing or misconfigured, DIoDL says so clearly and does not start in a partial or silent failure state.

---

## How it works

```
IoT Device
    │
    ├─── DNS query ──────────────► DNS Resolver (Unbound)
    │                                   │
    │                            DIoDL Python module intercepts
    │                                   │
    │                            checks legitimation policy:
    │                            1. override DENY?
    │                            2. quarantine group?
    │                            3. override ALLOW?
    │                            4. vendor list match? (domain + port/proto)
    │                            5. behavioral consensus?
    │                            6. default deny
    │                                   │
    │                            if legitimate:
    │                            extracts resolved IPs from response
    │                            adds IP:port to group pf table (TTL-bound)
    │                                   │
    │◄─── DNS response ─────────────────┘
    │
    ├─── connection attempt ─────► ALLOWED (IP:port in group pf table)
    └─── any other destination ──► DENIED → logged → dashboard
```

---

## Requirements

- **pfSense** 2.6 or 2.7+ (tested), or compatible FreeBSD system with pf
- **Unbound** with Python module support enabled (`module-config: "python validator iterator"`)
- **Python 3.8+** (included in pfSense)
- **pfctl** available and pf active
- **tcpdump** for pflog parsing

> DIoDL is designed to coexist with pfBlockerNG. Install order does not matter — DIoDL operates on a separate anchor and does not modify pfBlockerNG rules.

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/AlexS381/DIoDL.git /usr/local/diodl
```

### 2. Configure Unbound

In pfSense: **Services → DNS Resolver → General Settings → Advanced**

Set Python module in module config:
```
module-config: "python validator iterator"
```

Set the script path:
```
python-script: /usr/local/diodl/diodl.py
```

### 3. Create legitimation lists

Create one file per brand in `/usr/local/diodl/lists/`. Format: `domain proto/port`, one entry per line. Lines starting with `#` are comments.

```bash
mkdir -p /usr/local/diodl/lists
```

Example `/usr/local/diodl/lists/meross.txt`:
```
# Meross IoT devices
api.meross.com          tcp/443
iot.meross.com          tcp/443
mqtt.meross.com         tcp/8883
time.cloudflare.com     udp/123
```

Common IoT ports: `tcp/80`, `tcp/443`, `tcp/1883` (MQTT), `tcp/8883` (MQTT TLS), `udp/5683` (CoAP), `udp/123` (NTP).

### 4. Configure DIoDL

Edit `/usr/local/diodl/config.py` (or equivalent config file):

```python
# Interfaces to monitor — DIoDL only processes queries from these
MONITORED_INTERFACES = ["em1"]  # your IoT VLAN interface

# DNS response timing per interface
# "blocking": pf rule added before DNS response is forwarded (IoT default)
# "async": DNS response forwarded immediately, pf rule added in background
TIMING_MODE = {
    "em1": "blocking",   # IoT VLAN
}

# Path to legitimation list directory
LIST_DIR = "/usr/local/diodl/lists"

# Log level filter: "block", "block_warn", "allow_warn", "allow"
LOG_LEVEL = "block_warn"

# Behavioral consensus threshold (0.0–1.0)
CONSENSUS_THRESHOLD = 0.80

# TTL sweep interval in seconds
TTL_SWEEP_INTERVAL = 30
```

### 5. Apply base firewall rules

DIoDL generates and loads its pf anchor on startup. You can verify the anchor after Unbound restarts:

```bash
pfctl -a diodl -s rules
pfctl -a diodl -s Tables
```

### 6. Restart Unbound

```bash
service unbound restart
```

On pfSense: **Services → DNS Resolver → Restart**.

---

## Pass list

Devices on the pass list bypass DIoDL entirely — no legitimation check, no DNS interception.

Add a device MAC to the pass list:
```python
PASS_LIST = [
    "aa:bb:cc:dd:ee:ff",  # laptop
]
```

Pass-listed devices on an IoT interface are flagged in the dashboard — this is unusual and worth reviewing.

---

## Static IP whitelist

For devices that bypass DNS and connect to hardcoded IPs, add the IP to the static whitelist with its group:

```python
STATIC_IP_WHITELIST = {
    "5.6.7.8": "meross",   # Meross cloud endpoint, hardcoded in firmware
}
```

Hardcoded IP events are always logged regardless of log level filter, and always flagged in the dashboard for review.

---

## Quarantine group

Devices with unknown OUI are placed in the quarantine group automatically. By default, all traffic from quarantine devices is blocked.

**Learning mode** — set quarantine to observe instead of block:
```python
QUARANTINE_LEARNING = True
```

In learning mode, traffic is allowed and observed. Disable after the observation period and review the consensus candidates in the dashboard.

---

## Legitimation list format

```
# Comment
domain.example.com          tcp/443
*.cdn.example.com           tcp/443    # wildcard — matches label boundary
mqtt.example.com            tcp/8883
ntp.example.com             udp/123
```

Wildcard `*` matches one or more label components. `*.cdn.example.com` matches `a.cdn.example.com` and `b.c.cdn.example.com` but not `cdn.example.com` directly.

---

## Verification

After installation, verify DIoDL is running:

```bash
# Check Unbound loaded the module
grep -i diodl /var/log/resolver.log

# Check pf anchor is active
pfctl -a diodl -s rules

# Check tables are populated after a device makes a DNS query
pfctl -a diodl -t diodl_meross_dst -T show
```

A device on the monitored interface making a DNS query for `api.meross.com` should result in the resolved IP appearing in `diodl_meross_dst`.

---

## Project structure

```
diodl.py              — Unbound Python module (entry point)
platform/
    base.py           — PlatformBase abstract interface
    pf.py             — FreeBSD/pf implementation
core/
    cache.py          — PTR, OUI, DNS resolve cache with TTL
    ttl.py            — TTL sweep thread, rule expiry
    legitimation.py   — policy evaluation engine
lists/
    meross.txt        — example legitimation list
    philips.txt       — example legitimation list
docs/
    DESIGN.md         — architecture, decisions, roadmap
    index.html        — interactive decision flow and test harness
```

---

## Status

Active development — v0.1 proof of concept.

Core modules are written and tested in simulation. Integration testing on pfSense in progress.

See [DESIGN.md](docs/DESIGN.md) for full architecture, implementation notes, threat model, and roadmap.

Contributions welcome.

---

## License

MIT
