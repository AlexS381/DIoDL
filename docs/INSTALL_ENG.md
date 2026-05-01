# DIoDL — pfSense Integration Guide

This guide takes DIoDL from zero to operational on pfSense. The target reader
is a pfSense administrator who has never seen the project before. No prior
knowledge of DIoDL is assumed, but familiarity with pfSense, Unbound, and the
FreeBSD shell is expected.

---

## Table of Contents

1. [What DIoDL does and does NOT do](#1-what-diodl-does-and-does-not-do)
2. [Prerequisites](#2-prerequisites)
3. [File structure](#3-file-structure)
4. [Deploying files to the firewall](#4-deploying-files-to-the-firewall)
5. [Configuring Unbound in pfSense](#5-configuring-unbound-in-pfsense)
6. [Configuring DIoDL](#6-configuring-diodl)
7. [Legitimation lists](#7-legitimation-lists)
8. [OUI database](#8-oui-database)
9. [Configuring the pf anchor](#9-configuring-the-pf-anchor)
10. [Restarting Unbound](#10-restarting-unbound)
11. [Post-installation verification](#11-post-installation-verification)
12. [Troubleshooting](#12-troubleshooting)
13. [Common post-installation operations](#13-common-post-installation-operations)

---

## 1. What DIoDL does and does NOT do

DIoDL enforces the following principle: **no outbound connection from an IoT
device is authorized unless it was preceded by a DNS query matching a
legitimation policy configured by the administrator.**

The concrete flow:

1. An IoT device sends a DNS query for `api.meross.com`.
2. Unbound intercepts it and calls the DIoDL Python module.
3. DIoDL checks whether `api.meross.com` appears in the Meross group legitimation
   list. If yes: it resolves the query, extracts the IPs from the response, and
   adds them to a dynamic pf table with a TTL. The connection is authorized.
4. If the domain is not in the list: the query is refused (REFUSED), no pf rule
   is created, the connection never starts.
5. If the device attempts to connect to a hardcoded IP without a prior DNS query:
   the default deny rule blocks and logs the connection. DIoDL detects it from
   the pf logs and flags it in the dashboard.

**DIoDL does NOT:**
- replace the firewall, IDS/IPS, or VLAN segmentation
- control LAN-to-LAN traffic
- perform deep packet inspection
- deploy agents on devices
- generate additional DNS traffic
- start in a partial state: if a dependency is missing, it stops with an explicit error

---

## 2. Prerequisites

### 2.1 Software

| Component | Minimum version | Notes |
|---|---|---|
| pfSense | 2.6 or 2.7+ | Both supported. The DHCP parser adapts automatically (ISC dhcpd on ≤2.6, Kea on 2.7+). |
| Unbound | any version bundled with pfSense | Must have Python module support compiled in. Included in standard pfSense builds. |
| Python | 3.8+ | Included in pfSense. No installation required. |
| tcpdump | any version bundled with pfSense | Used by DIoDL to read pflog. Present by default. |

### 2.2 Required network configuration

- **At least one interface dedicated to IoT devices.** A VLAN is not strictly
  required but is strongly recommended. Applying DIoDL to the main LAN works,
  but means DIoDL intercepts DNS queries from all devices — including computers —
  which is not the intended use case.
- **IoT devices must use Unbound as their DNS resolver.** If devices are
  configured (via DHCP) to use an external DNS (e.g. 8.8.8.8 directly), DIoDL
  never sees their queries and cannot do anything. Verify that the DHCP server
  on the IoT interface hands out the firewall IP as the DNS server.
- **pf must be active.** It is active by default on pfSense. DIoDL checks this
  at startup.
- **pf logging must be enabled on the IoT interface.** Required for hardcoded IP
  detection. See section [9](#9-configuring-the-pf-anchor).

### 2.3 Coexistence with pfBlockerNG

DIoDL operates on a separate pf anchor (`diodl`) and does not modify pfBlockerNG
rules. Installation order does not matter. Both coexist without conflict.

### 2.4 SSH access

The entire installation is done via SSH or from the pfSense console. Root (or
sudo) access to the shell is required.

---

## 3. File structure

After deployment, the on-firewall structure will be:

```
/usr/local/etc/diodl/
├── diodl.conf              ← main configuration (JSON)
├── oui.txt                 ← OUI → group/brand database
└── lists/
    ├── meross.txt           ← legitimation list for Meross
    ├── philips.txt          ← legitimation list for Philips
    └── <brand>.txt          ← one file per brand/group

/usr/local/etc/diodl/src/   ← source code
├── diodl.py                ← entry point, Unbound module
├── platform/
│   ├── base.py
│   └── pf.py
└── core/
    ├── cache.py
    ├── ttl.py
    └── legitimation.py

/etc/pf.anchors/diodl       ← pf anchor (written by DIoDL at startup)
```

The pf anchor at `/etc/pf.anchors/diodl` is written and managed automatically
by DIoDL. Do not edit it by hand.

---

## 4. Deploying files to the firewall

### 4.1 Clone the repository

From a machine with SSH access to the firewall, or directly from the pfSense
shell:

```bash
# Create the destination directory
mkdir -p /usr/local/etc/diodl

# Clone the repository
cd /tmp
git clone https://github.com/AlexS381/DIoDL.git diodl-src

# Copy the source code
cp -r /tmp/diodl-src/src /usr/local/etc/diodl/

# Create data directories
mkdir -p /usr/local/etc/diodl/lists
```

If git is not available on the firewall, transfer files via SCP or SFTP from
your local machine:

```bash
# From your local machine, after cloning the repo:
scp -r ./src root@<firewall-ip>:/usr/local/etc/diodl/
```

### 4.2 Verify files are in place

```bash
ls /usr/local/etc/diodl/src/
# Should show: diodl.py  platform/  core/

ls /usr/local/etc/diodl/src/platform/
# Should show: base.py  pf.py

ls /usr/local/etc/diodl/src/core/
# Should show: cache.py  legitimation.py  ttl.py
```

### 4.3 Permissions

```bash
# Code must be readable by root (Unbound runs as root on pfSense)
chmod -R 755 /usr/local/etc/diodl/src/
chmod 700 /usr/local/etc/diodl/
```

---

## 5. Configuring Unbound in pfSense

This part is done from the pfSense web interface. There are two settings to
change, both on the same page.

### 5.1 Open Unbound configuration

Navigate to: **Services → DNS Resolver → General Settings**

Scroll down to the **Advanced Settings** section and expand it if not already
expanded.

### 5.2 Enable the Python module

Find the **Custom Options** field (a large textarea near the bottom of the page).

Add these two lines — if Custom Options already contains other directives, add
these after the existing ones:

```
python-script: "/usr/local/etc/diodl/src/diodl.py"
module-config: "python validator iterator"
```

**What these lines do:**

- `python-script` tells Unbound where to find the Python module to load. The
  path must exactly match where `diodl.py` was placed during deployment.
- `module-config` defines the Unbound module chain. `python` must come first,
  before `validator` and `iterator`. If the order differs, Unbound will not
  call the module at the right moment. **Do not change the order.**

> **Note:** If you already have a custom `module-config` in Custom Options for
> other reasons, replace it with the one above — do not have two `module-config`
> lines. If you already have `python` in an existing `module-config` (e.g. for
> pfBlockerNG), leave that line and only add the `python-script` line.

> **Note — pfSense versions and module-config priority:** On some pfSense
> versions, Custom Options are written to a separate include file (e.g.
> `/var/unbound/unbound.conf` or a file included from it), and the
> `module-config` generated automatically by pfSense may take priority over the
> one written in Custom Options — resulting in the Python module not being loaded
> even though the configuration appears correct.
>
> To verify which configuration Unbound is actually using:
>
> ```bash
> # Show the main configuration file Unbound is reading
> unbound-checkconf -f /var/unbound/unbound.conf 2>&1 | head -5
>
> # Find which module-config is active after include expansion
> grep -r "module-config" /var/unbound/
> ```
>
> If `grep` finds a `module-config` in a file other than where pfSense writes
> Custom Options, add the directive directly to that file. The most common
> location is `/var/unbound/unbound.conf`. Note: pfSense regenerates this file
> on every DNS configuration save — a direct edit will be overwritten. In that
> case, use a post-save hook (package `shellcmd`, trigger
> `after_filter_configure_run`) to rewrite the line after each regeneration.

### 5.3 Enable DNS rate limiting (optional but recommended)

Still in Custom Options, add:

```
ip-ratelimit: 100
ip-ratelimit-factor: 10
```

This limits DNS queries per IP to 100/second with a 10x burst. A compromised
IoT device attempting a DNS flood is blocked by Unbound before it reaches the
Python module. Reasonable values for home or small business networks — they do
not affect normal traffic.

### 5.4 Save

Click **Save** at the bottom of the page.

**Do not restart Unbound yet.** The DIoDL configuration (section 6) and the
legitimation lists (section 7) must be created first. If Unbound restarts
without `diodl.conf`, the module fails on its first check and reports an error.

---

## 6. Configuring DIoDL

DIoDL reads its configuration from `/usr/local/etc/diodl/diodl.conf`. The file
is in JSON format.

### 6.1 Create diodl.conf

```bash
cat > /usr/local/etc/diodl/diodl.conf << 'EOF'
{
  "interfaces": ["em1"],
  "list_dir": "/usr/local/etc/diodl/lists",
  "oui_db_path": "/usr/local/etc/diodl/oui.txt",
  "timing_mode": "blocking",
  "quarantine_policy": "block",
  "sweep_interval": 30,
  "consensus_threshold": 0.80,
  "log_level": "INFO",
  "passlist": [],
  "static_ip_whitelist": {}
}
EOF
```

### 6.2 Required parameters

These four parameters must be present and correct, otherwise DIoDL will not
start.

**`interfaces`** — List of interfaces DIoDL operates on. Use FreeBSD interface
names (e.g. `em0`, `igb1`, `vlan10`), not pfSense names like `VLAN_IOT`. To
find the correct name:

```bash
ifconfig | grep -E '^[a-z]' | awk -F: '{print $1}'
```

Or in pfSense: **Interfaces → Interface Assignments** — the "Network port"
column shows the real interface name for each configured interface.

Example with VLANs: if the IoT VLAN is configured on `em0` as VLAN 10, the
interface name will be `em0.10` or `vlan10` depending on how pfSense created it.
Verify with `ifconfig`.

**`list_dir`** — Directory containing the legitimation lists. Leave the default
value unless using a different path.

**`oui_db_path`** — Path to the OUI database. See section [8](#8-oui-database).

**`timing_mode`** — `"blocking"` or `"async"`. For IoT interfaces use
`"blocking"`: Unbound waits for DIoDL to update the pf table before forwarding
the DNS response to the device, eliminating the race condition between the DNS
reply and the first connection attempt. Added latency is 1–5ms (one local pfctl
call), irrelevant for IoT devices. Use `"async"` only when applying DIoDL to
interfaces with interactive traffic (e.g. a general LAN).

**`quarantine_policy`** — `"block"` or `"learning"`. With `"block"`, devices
with an unknown OUI are blocked. With `"learning"`, they are observed and their
traffic is allowed through. Use `"learning"` temporarily to discover what new
devices do, then switch back to `"block"`.

### 6.3 Optional parameters

**`sweep_interval`** — How often (in seconds) the TTL sweep thread checks for
expired rules. Default: 30. A pf rule may remain active up to 30 seconds after
the DNS TTL expires — this is intentional: keeping a rule open a few extra
seconds is preferable to interrupting an active connection.

**`consensus_threshold`** — Fraction of devices in a group that must have
contacted a domain for it to be considered legitimate by consensus (0.0–1.0).
Default: 0.80 (80%). Do not go below 0.70 without a specific reason: the lower
the threshold, the easier it is for a compromised device to pollute the group
baseline.

**`log_level`** — `"DEBUG"`, `"INFO"`, or `"WARNING"`. Default: `"INFO"`. With
`"INFO"` every allow/deny query is logged. With `"WARNING"` only errors and
warnings are shown. Use `"DEBUG"` for initial troubleshooting, then return to
`"INFO"`.

**`passlist`** — List of MAC addresses that DIoDL ignores completely. Devices on
this list pass without any legitimation check. Format:
`["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]`. Use for devices that should not
be managed by DIoDL (e.g. a laptop on the IoT interface during troubleshooting).
MACs must be lowercase with `:` as separator.

**`static_ip_whitelist`** — Hardcoded IPs that a specific group is authorized to
connect to even without a prior DNS query. Format:
`{"1.2.3.4": "meross", "5.6.7.8": "philips"}`. Use for devices whose firmware
connects to fixed IPs without going through DNS. These IPs still appear in the
dashboard as flagged events.

### 6.4 Per-interface override (optional)

If you have multiple interfaces with different timing modes:

```json
{
  "interfaces": ["em1", "em2"],
  "timing_mode": "blocking",
  "interface_timing": {
    "em1": "blocking",
    "em2": "async"
  }
}
```

The `interface_timing` field overrides `timing_mode` for the specified
interfaces. Interfaces not listed in `interface_timing` use the global
`timing_mode`.

---

## 7. Legitimation lists

A legitimation list is a text file specifying which domains (and on which
ports/protocols) a group of devices is authorized to contact.

### 7.1 File format

One file per brand/group, named `<group>.txt` in the `list_dir` directory. The
filename (without `.txt`) becomes the group name, which must match the brand
name in the OUI database.

```
# Comment — lines starting with # are ignored
# Empty lines are ignored

# Format: domain  protocol/port
api.meross.com          tcp/443
iot.meross.com          tcp/443
mqtt.meross.com         tcp/8883
time.cloudflare.com     udp/123

# Wildcard: *.domain.com matches any subdomain
# but NOT the base domain itself
*.cdn.meross.com        tcp/443
```

**Supported protocols:** `tcp`, `udp`, `any`

**Common IoT ports:**
- `tcp/80` — HTTP
- `tcp/443` — HTTPS
- `tcp/1883` — MQTT unencrypted
- `tcp/8883` — MQTT TLS
- `udp/5683` — CoAP
- `udp/123` — NTP

**Wildcard:** `*.example.com` matches `foo.example.com` and `a.b.example.com`,
but NOT `example.com` itself. The wildcard covers only subdomains, not the root
domain.

### 7.2 Creating the first legitimation list

Example for Meross devices:

```bash
cat > /usr/local/etc/diodl/lists/meross.txt << 'EOF'
# Meross IoT devices

api.meross.com          tcp/443
iot.meross.com          tcp/443
mqtt.meross.com         tcp/8883
euiotc-api.meross.com   tcp/443
time.cloudflare.com     udp/123
EOF
```

### 7.3 Verify syntax before starting

DIoDL logs malformed lines and skips them without stopping, but it is better to
catch them early. A typical malformed line:

```bash
# Wrong — missing protocol/port
api.meross.com

# Wrong — port out of range
api.meross.com  tcp/99999

# Correct
api.meross.com  tcp/443
```

If a line is malformed, DIoDL logs:
```
WARNING legitimation: /usr/local/etc/diodl/lists/meross.txt:3: malformed entry (skipped)
```

The number after `:` is the line number in the file.

### 7.4 No list for a group

If a group has no list (the brand is in the OUI database but the corresponding
`.txt` file does not exist), DIoDL logs a warning and that group falls back to
behavioral consensus only. In practice, with `quarantine_policy: "block"`,
devices in that brand are classified correctly as a group but receive no
legitimation until the file is created.

---

## 8. OUI database

The OUI database maps the first three octets of a MAC address to the group
(brand) name. This is how DIoDL knows that `a4:c1:38:xx:xx:xx` is a Meross
device and not Philips.

### 8.1 File format

```
# OUI  <TAB or spaces>  group_name
# Group name must match the .txt filename in lists/

a4:c1:38    meross
ec:fa:bc    meross
b0:be:76    philips
00:17:88    philips
d8:0d:17    ikea
```

- First column: first three octets of the MAC, separated by `:`, lowercase.
- Second column: group name. Must be `[a-z0-9_-]`, max 32 characters. Must
  exactly match the `.txt` filename in `list_dir` (without extension).
- Lines starting with `#` are comments. Empty lines are ignored.

### 8.2 Creating the OUI database

```bash
cat > /usr/local/etc/diodl/oui.txt << 'EOF'
# DIoDL OUI database
# Format: OUI<TAB>group
# OUI = first 3 octets of MAC, lowercase, colon-separated

# Meross
a4:c1:38    meross
ec:fa:bc    meross

# Philips Hue
b0:be:76    philips
00:17:88    philips

# IKEA Tradfri
d8:0d:17    ikea
EOF
```

### 8.3 Finding a device's OUI

From pfSense, check the ARP table: **Diagnostics → ARP Table**. The MAC column
shows the full address. The first three octets (e.g. `a4:c1:38`) are the OUI.

To verify which vendor an OUI belongs to:

```bash
# From the pfSense shell
grep -i "a4:c1:38" /usr/local/etc/diodl/oui.txt
```

### 8.4 Getting a complete OUI database from the IEEE registry

The public IEEE registry contains all assigned OUIs with the corresponding
vendor name. It is freely available in CSV format:

**Registry URL:** `https://regauth.standards.ieee.org/standards-ra-web/pub/view.html#registries`

From that page, download the **MA-L** (MAC Address Block Large) file in CSV
format — it covers the vast majority of IoT vendors. The file is typically named
`oui.csv`.

The following script converts the IEEE CSV to the format DIoDL expects. The
vendor field is used as the group name, normalized to lowercase with spaces and
invalid characters removed. Since the IEEE registry often has long vendor names
with special characters, the result is a starting point: group names will need
manual renaming to match legitimation lists (e.g. `philips_lighting_bv` →
`philips`).

```bash
#!/bin/sh
# Converts IEEE OUI CSV to DIoDL oui.txt format
# Usage: sh ieee_oui_convert.sh oui.csv >> /usr/local/etc/diodl/oui.txt

INPUT="$1"

if [ -z "$INPUT" ] || [ ! -f "$INPUT" ]; then
  echo "Usage: $0 <ieee-csv-file>" >&2
  exit 1
fi

# IEEE CSV structure (first row = header):
# Registry,Assignment,Organization Name,Organization Address
# MA-L,A4C138,Meross Technology Co. Ltd,...

tail -n +2 "$INPUT" | while IFS=',' read -r registry assignment orgname rest; do
  [ -z "$assignment" ] && continue
  [ ${#assignment} -ne 6 ] && continue

  a=$(echo "$assignment" | cut -c1-2 | tr '[:upper:]' '[:lower:]')
  b=$(echo "$assignment" | cut -c3-4 | tr '[:upper:]' '[:lower:]')
  c=$(echo "$assignment" | cut -c5-6 | tr '[:upper:]' '[:lower:]')
  oui="${a}:${b}:${c}"

  group=$(echo "$orgname" | tr '[:upper:]' '[:lower:]' \
    | tr ' ' '_' \
    | tr -cd 'a-z0-9_-' \
    | cut -c1-32)

  [ -z "$group" ] && group="unknown"

  printf '%s\t%s\n' "$oui" "$group"
done
```

**Typical usage:**

```bash
# Download the IEEE CSV (from local machine or directly on the firewall)
fetch -o /tmp/oui.csv "https://standards-oui.ieee.org/oui/oui.csv"
# or: curl -o /tmp/oui.csv "https://standards-oui.ieee.org/oui/oui.csv"

# Convert and append to the database
sh ieee_oui_convert.sh /tmp/oui.csv >> /usr/local/etc/diodl/oui.txt
```

After conversion, find the brands present on your network and rename the groups
so they match the `.txt` files in `list_dir`. For example, if the CSV generates
`philips_lighting_bv` as the group name but the list file is `philips.txt`:

```bash
sed -i '' 's/\tphilips_lighting_bv$/\tphilips/' /usr/local/etc/diodl/oui.txt
```

### 8.5 Device with unknown OUI

If a device has an OUI not present in the database, DIoDL automatically assigns
it to the `quarantine` group. With `quarantine_policy: "block"`, the device
receives no legitimation. This is the correct behavior: unknown devices must be
explicitly classified before receiving access.

DIoDL logs:
```
INFO diodl: unknown OUI aa:bb:cc for mac aa:bb:cc:dd:ee:ff — assigned to quarantine
```

---

## 9. Configuring the pf anchor

DIoDL writes and loads its pf anchor automatically at startup
(`/etc/pf.anchors/diodl`). However, to make the rules persistent across pfSense
reboots, the anchor must be referenced in the main ruleset.

### 9.1 Adding the anchor to the pfSense ruleset

In pfSense, custom pf rules are added via: **Firewall → Rules → [interface tab]**,
or via **Floating Rules** for rules covering multiple interfaces.

The most direct way to anchor DIoDL rules is to add an anchor call to the pf
configuration. In recent pfSense versions, the supported method is using
**System Tunables** or adding directives in the pf **Custom Options**.

**Recommended method — add the anchor call via shell:**

```bash
cat >> /etc/pf.conf << 'EOF'

# DIoDL anchor
anchor "diodl"
load anchor "diodl" from "/etc/pf.anchors/diodl"
EOF
```

> **Important:** pfSense regenerates `/etc/pf.conf` on every reboot or rule
> change from the web interface. Direct edits to `/etc/pf.conf` will be
> overwritten. To ensure persistence, use `/etc/pf.conf.local` (if your pfSense
> version supports it) or a shell script executed via **System → Advanced →
> Notifications → Shellcmd** (package `shellcmd`) after each reboot.

**Immediate verification without reboot:**

```bash
# Load the anchor manually (DIoDL already does this at startup; this is for testing)
pfctl -a diodl -f /etc/pf.anchors/diodl
```

### 9.2 Anchor structure generated by DIoDL

At startup, DIoDL writes `/etc/pf.anchors/diodl` with this structure (adapted
to your interfaces):

```pf
# DIoDL anchor — managed automatically, do not edit by hand

table <diodl_passlist> persist

# Pass list — full bypass for MACs in list
pass out quick on em1 from <diodl_passlist> to any

# Default deny + log — must be the last rule per interface
block return out log on em1 from any to any
```

Dynamic group tables (`diodl_meross_dst`, `diodl_philips_dst`, etc.) are created
and populated by DIoDL at runtime as devices make DNS queries. They are not
present in the static anchor file because their content changes continuously.

### 9.3 Enabling pf logging on the IoT interface

Logging is required for hardcoded IP detection. If not already enabled:

**In pfSense:** **Firewall → Rules → [IoT interface tab]**

For each rule you want to log (or the default rule), enable the **Log** flag in
the rule configuration (pencil to edit → check "Log packets that are handled by
this rule").

Alternatively, verify that the block-out-log in the DIoDL anchor is active —
DIoDL adds it automatically to its default deny rule. Connections blocked by the
DIoDL anchor are always logged to `pflog0`.

---

## 10. Restarting Unbound

At this point:
- DIoDL files are in `/usr/local/etc/diodl/`
- `diodl.conf` is configured with the correct interfaces
- At least one legitimation list `.txt` exists in `list_dir`
- The OUI database exists at `oui_db_path`
- The Unbound configuration (`module-config` and `python-script`) has been saved

Restart Unbound.

**From the pfSense web UI:**
**Services → DNS Resolver** → click the **Restart** button (not Apply — Restart).

**From the shell:**
```bash
service unbound restart
```

**Verify Unbound started:**
```bash
service unbound status
# Expected: unbound is running as pid XXXX
```

---

## 11. Post-installation verification

Follow these steps in order. Each step builds on the previous verification. If
a step fails, stop and go to [Troubleshooting](#12-troubleshooting) before
continuing.

### Step 1 — Unbound is running

```bash
service unbound status
```

Expected output: `unbound is running as pid XXXX`

If Unbound does not start, see [Unbound does not start](#121-unbound-does-not-start).

### Step 2 — DIoDL loaded the module without errors

```bash
grep -i diodl /var/log/resolver.log | tail -20
```

Expected output (exact lines will vary, but these must be present):
```
2026-04-25 10:00:01 INFO     diodl: initialising (pid=1234)
2026-04-25 10:00:01 INFO     diodl: log level set to INFO
2026-04-25 10:00:01 INFO     platform/pf: dependency check passed
2026-04-25 10:00:01 INFO     oui: loaded 8 entries from /usr/local/etc/diodl/oui.txt
2026-04-25 10:00:01 INFO     legitimation: loaded 2 group(s): meross, philips
2026-04-25 10:00:01 INFO     platform/pf: base rules installed in anchor 'diodl'
2026-04-25 10:00:01 INFO     diodl: ready — interfaces=em1 timing=blocking quarantine=block ...
```

The `diodl: ready` line means everything is working. If it does not appear, see
[DIoDL does not start](#122-diodl-does-not-start).

### Step 3 — The pf anchor is active

```bash
pfctl -a diodl -s rules
```

Expected output:
```
pass out quick on em1 from <diodl_passlist> to any
block return out log on em1 from any to any
```

If nothing appears or you get `pfctl: anchor 'diodl' not found`, see
[pf anchor not found](#123-pf-anchor-not-found).

### Step 4 — pf tables exist

```bash
pfctl -a diodl -s Tables
```

Expected output (minimum):
```
diodl_passlist
```

This table is created at startup. Group tables (`diodl_meross_dst`, etc.) are
created only on the first DNS query intercepted for that group.

### Step 5 — Test with a real DNS query

From a device on the IoT network (or simulating from pfSense itself), send a
DNS query for a domain present in the legitimation list:

```bash
# From the pfSense shell — simulates a query from the IoT device IP
# (this does not simulate the MAC, so the device will go to quarantine,
#  but verifies that the resolver responds)
dig @127.0.0.1 api.meross.com A
```

Check the log:
```bash
grep -i "api.meross.com" /var/log/resolver.log | tail -5
```

If the domain is in the list and the device MAC is mapped to `meross` in the OUI
database:
```
INFO diodl: ALLOW [A] mac=a4:c1:38:xx:xx:xx group=meross domain=api.meross.com port=443/tcp source=vendor_list
```

### Step 6 — Verify that the table is populated

After a real IoT device (not the pfSense shell) has sent a query for a domain
in the list:

```bash
pfctl -a diodl -t diodl_meross_dst -T show
```

The IP (or IPs) returned by DNS for that domain should appear. If the table is
empty, the device MAC is probably not mapped to the correct OUI — see
[Device not classified](#126-device-not-classified-ends-up-in-quarantine).

### Step 7 — Verify blocking for domains not in the list

From the real IoT device, or from a client simulating that source, send a query
for a domain NOT in the legitimation list:

```bash
# This should be refused if the device is classified as meross
dig @<firewall-ip> some-random-domain.com A
```

Expected log:
```
INFO diodl: DENY [A] mac=a4:c1:38:xx:xx:xx group=meross domain=some-random-domain.com source=default_deny
```

The DNS response must be `REFUSED` (rcode 5), not `NXDOMAIN`.

---

## 12. Troubleshooting

### 12.1 Unbound does not start

**Symptom:** `service unbound status` shows Unbound is not running.

**First thing to check:**

```bash
# System log
tail -50 /var/log/resolver.log
# or
grep -i "unbound\|error\|fatal" /var/log/system.log | tail -30
```

**Frequent cause 1 — Syntax error in Custom Options**

An error in the `module-config` or `python-script` directive prevents Unbound
from starting.

Verify that **Services → DNS Resolver → General Settings → Custom Options**
contains exactly these two lines (no syntax variations):

```
python-script: "/usr/local/etc/diodl/src/diodl.py"
module-config: "python validator iterator"
```

Also verify there is no duplicate `module-config` line.

**Frequent cause 2 — Python file not found**

```bash
ls -la /usr/local/etc/diodl/src/diodl.py
```

If the file does not exist, the path in `python-script` does not match where
files were deployed. Correct the path in Unbound Custom Options.

**Frequent cause 3 — Syntax error in diodl.py**

```bash
python3 -c "import py_compile; py_compile.compile('/usr/local/etc/diodl/src/diodl.py')"
```

If it returns a syntax error, the file was corrupted during transfer. Redeploy.

---

### 12.2 DIoDL does not start (Unbound starts but the module does not load)

**Symptom:** Unbound starts, but `grep -i diodl /var/log/resolver.log` does not
show the `diodl: ready` line, or shows dependency errors.

**Frequent cause 1 — diodl.conf not found**

```
ERROR diodl: Configuration file not found: /usr/local/etc/diodl/diodl.conf
```

Create the file as described in section [6](#6-configuring-diodl).

**Frequent cause 2 — diodl.conf malformed**

```
ERROR diodl: Cannot parse configuration file /usr/local/etc/diodl/diodl.conf
```

Verify the JSON is valid:

```bash
python3 -c "import json; json.load(open('/usr/local/etc/diodl/diodl.conf'))"
```

If it returns an error, the JSON is invalid. Common issues: missing or extra
comma, unclosed quotes, comments in JSON (not supported by the JSON standard).

**Frequent cause 3 — Required keys missing**

```
ERROR diodl: Configuration file is missing required keys: oui_db_path, timing_mode
```

The message states exactly which keys are missing. Add those keys to `diodl.conf`.

**Frequent cause 4 — pf not active**

```
ERROR diodl: pf is installed but reports Disabled
```

pf must be active. It is active by default on pfSense. If disabled:
**Firewall → Settings → Advanced** and verify pf is enabled.

**Frequent cause 5 — tcpdump not found**

```
ERROR diodl: tcpdump not found
```

```bash
pkg install tcpdump
```

**Frequent cause 6 — pflog0 interface not found**

```
ERROR diodl: pflog interface pflog0 not found
```

Verify pf logging is enabled:

```bash
ifconfig pflog0
```

If the interface does not exist:

```bash
pfctl -e   # enable pf if disabled
# or verify 'set loginterface' is in pf.conf
```

---

### 12.3 pf anchor not found

**Symptom:** `pfctl -a diodl -s rules` returns nothing or an error.

This can happen if Unbound (and therefore DIoDL) never started successfully.
Verify first that the `diodl: ready` line is in the logs.

If DIoDL started correctly but the anchor is not visible:

```bash
pfctl -s Anchors
```

`diodl` must appear in the list. If not, load the anchor manually:

```bash
pfctl -a diodl -f /etc/pf.anchors/diodl
```

If `/etc/pf.anchors/diodl` does not exist, DIoDL never had a chance to write it
(init failed). Fix the startup errors first.

---

### 12.4 DNS queries are not intercepted

**Symptom:** IoT devices make DNS queries, Unbound responds, but DIoDL logs show
nothing for those devices.

**Frequent cause 1 — Wrong interface name in diodl.conf**

The `interfaces` field must contain the interface name as seen by FreeBSD, not
the pfSense name. Verify:

```bash
# See all interface names
ifconfig | grep -E '^[a-z]' | awk '{print $1}' | tr -d ':'

# Check which interface the IoT device is connected to
arp -an | grep <device-ip>
```

**Frequent cause 2 — Device uses a different DNS server**

DIoDL only intercepts queries that reach Unbound. If the IoT device is
configured (via DHCP or manually) to use a different DNS (e.g. 8.8.8.8, 1.1.1.1),
the queries never reach Unbound.

Check the DHCP configuration for the IoT interface: **Services → DHCP Server →
[IoT interface]** — the **DNS Servers** field must contain the firewall IP, not
external DNS servers.

Also verify there are no firewall rules allowing devices to reach external DNS
directly (e.g. a `pass` rule to `any:53`).

**Frequent cause 3 — Unbound not listening on the IoT interface**

Check in **Services → DNS Resolver → Network Interfaces** that Unbound is
configured to listen on the IoT interface, or on `All`.

---

### 12.5 pf tables remain empty

**Symptom:** DIoDL logs `ALLOW` for queries, but
`pfctl -a diodl -t diodl_<group>_dst -T show` shows no IPs.

**Frequent cause 1 — Wrong table name in the query**

The table name is `diodl_<group>_dst` where `<group>` is the group name
(e.g. `meross`, not `Meross`). The name is always lowercase.

```bash
# List all tables in the DIoDL anchor
pfctl -a diodl -s Tables
```

**Frequent cause 2 — pfctl fails silently**

Raise the log level to DEBUG and retry:

```bash
# In diodl.conf
"log_level": "DEBUG"
```

Then restart Unbound and make a query. The log will show pfctl call details.

```bash
grep -i "pf table\|pfctl" /var/log/resolver.log | tail -20
```

---

### 12.6 Device not classified (ends up in quarantine)

**Symptom:** `grep "quarantine" /var/log/resolver.log` shows the IoT device.

The device has an OUI not present in `oui.txt`.

```bash
# Find the device MAC from the ARP table
arp -an | grep <device-ip>
# Example output: ? (192.168.10.5) at a4:c1:38:xx:xx:xx on em1

# Check if the first three octets are in the OUI database
grep -i "a4:c1:38" /usr/local/etc/diodl/oui.txt
```

If not present: add the line to the OUI database and send SIGHUP to Unbound to
reload (or restart Unbound):

```bash
echo "a4:c1:38    meross" >> /usr/local/etc/diodl/oui.txt

# Reload lists without restarting Unbound (SIGHUP reloads legitimation lists,
# but the OUI database is only reloaded on full restart)
kill -HUP $(pgrep unbound)
```

SIGHUP reloads only legitimation lists (`.txt` files). To update the OUI
database, Unbound must be restarted.

---

### 12.7 Legitimate devices are blocked

**Symptom:** A device that should have access cannot connect to its servers, and
the log shows DENY for domains that should be in the list.

**Frequent cause 1 — Domain not in the legitimation list**

```bash
grep "api.meross.com" /usr/local/etc/diodl/lists/meross.txt
```

If not present, add it. Then reload lists with SIGHUP:

```bash
kill -HUP $(pgrep unbound)
```

SIGHUP reloads all legitimation lists without restarting Unbound.

**Frequent cause 2 — Wildcard does not cover the subdomain**

An entry `*.meross.com` does NOT cover `meross.com` itself. If the device
contacts the base domain directly, add it as an exact entry as well.

**Frequent cause 3 — CNAME chain**

Some providers resolve their domains via CNAME to a CDN. DIoDL intercepts the
final response, so the returned IP may belong to a CDN (e.g. Akamai,
Cloudflare). The connection goes to that IP, not the original domain. This is
correct behavior.

If the device contacts the CNAME domain directly (instead of the domain you have
in the list), add that domain to the list as well.

**Frequent cause 4 — Device uses a hardcoded IP**

If the log does not even show a DNS query for a destination the device is trying
to reach, the device may be using a hardcoded IP. Check pf blocks:

```bash
tcpdump -n -r /var/log/pflog -e 2>/dev/null | grep <device-ip> | tail -20
```

If a block appears toward an IP without a prior DNS query: add that IP to
`static_ip_whitelist` in `diodl.conf` associated with the correct group.

---

### 12.8 Quick diagnostic log commands

**See everything DIoDL is doing in real time:**

```bash
tail -f /var/log/resolver.log | grep diodl
```

**See only blocks:**

```bash
tail -f /var/log/resolver.log | grep "DENY"
```

**Full anchor and table status:**

```bash
pfctl -a diodl -s all
```

**Number of IPs in each table:**

```bash
pfctl -a diodl -s Tables | while read table; do
  count=$(pfctl -a diodl -t "$table" -T show 2>/dev/null | wc -l)
  echo "$table: $count IPs"
done
```

**pf statistics for the DIoDL anchor:**

```bash
pfctl -a diodl -s info
```

---

## 13. Common post-installation operations

### 13.1 Adding a new brand/group

1. Add the brand OUI to `/usr/local/etc/diodl/oui.txt`:
   ```bash
   echo "dc:a6:32    raspberry" >> /usr/local/etc/diodl/oui.txt
   ```

2. Create the legitimation list:
   ```bash
   cat > /usr/local/etc/diodl/lists/raspberry.txt << 'EOF'
   # Raspberry Pi
   archive.raspberrypi.org   tcp/443
   deb.debian.org            tcp/443
   EOF
   ```

3. Restart Unbound (required to reload the OUI database):
   ```bash
   service unbound restart
   ```

### 13.2 Adding a domain to an existing list

```bash
echo "new-endpoint.meross.com  tcp/443" >> /usr/local/etc/diodl/lists/meross.txt

# Reload lists without restarting Unbound
kill -HUP $(pgrep unbound)
```

Verify the reload happened:
```bash
grep "reloading all lists" /var/log/resolver.log | tail -3
```

### 13.3 Adding a device to the pass list

Add the MAC to `diodl.conf`:

```json
"passlist": ["aa:bb:cc:dd:ee:ff"]
```

Then restart Unbound.

### 13.4 Enabling learning mode for quarantined devices

```json
"quarantine_policy": "learning"
```

Restart Unbound. In learning mode, devices with an unknown OUI are observed:
their queries are logged and counted for behavioral consensus, but traffic is
allowed through. After the observation period, review the logs to determine
which OUI to add to the database, then switch back to `"block"` and restart.

### 13.5 Flushing all DIoDL pf tables

```bash
pfctl -a diodl -s Tables | while read table; do
  pfctl -a diodl -t "$table" -T flush
  echo "Flushed $table"
done
```

This removes all IPs from the tables. DIoDL repopulates them as devices make
new DNS queries. Useful after modifying `static_ip_whitelist` or during
troubleshooting.

### 13.6 Reloading configuration without restarting Unbound

**Legitimation lists** (`.txt` files): send SIGHUP to Unbound.
```bash
kill -HUP $(pgrep unbound)
```

**OUI database** (`oui.txt`): requires Unbound restart.

**diodl.conf**: requires Unbound restart.

---

## Final notes

DIoDL v0.1 is a proof of concept. The core is functional and tested. Some
planned features (dashboard, persistent behavioral consensus, management UI) are
under development and documented in `DESIGN.md`.

For issues not covered by this guide: check the logs with log level `DEBUG` and
open an issue with the relevant log content.

```bash
# Full diagnostic snapshot for an issue report
{
  echo "=== diodl.conf ==="
  cat /usr/local/etc/diodl/diodl.conf
  echo "=== OUI DB entries ==="
  grep -v "^#" /usr/local/etc/diodl/oui.txt | head -20
  echo "=== pf anchor rules ==="
  pfctl -a diodl -s rules 2>&1
  echo "=== pf tables ==="
  pfctl -a diodl -s Tables 2>&1
  echo "=== last 50 DIoDL log lines ==="
  grep diodl /var/log/resolver.log | tail -50
} > /tmp/diodl-diagnostics.txt 2>&1

cat /tmp/diodl-diagnostics.txt
```
