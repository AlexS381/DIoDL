"""
DIoDL — platform/pf.py
PlatformBase implementation for FreeBSD / pf (pfSense target).

Interaction model
-----------------
All firewall operations go through pfctl(8) via subprocess.  The
module maintains an in-process cache of table contents to avoid
redundant pfctl invocations on the hot path (ip_in_table).

Assumptions
-----------
- Running on FreeBSD with pf enabled.
- The process has permission to call pfctl (typically via sudo or
  running as root inside a pfSense package context).
- DHCP server is either ISC dhcpd (pfSense ≤ 2.6) or Kea (pfSense 2.7+).
  Both lease-file formats are handled.
- Block log is consumed via pflog(4) using tcpdump(8) — the standard
  approach on pfSense.  The log interface is pflog0 by default.
- IPv6 state is read from /cf/conf/config.xml (pfSense config).

Nothing in this file generates DNS queries or outbound network traffic.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Optional

from .base import (
    ArpEntry,
    BlockLogEntry,
    DhcpLease,
    PlatformBase,
    PlatformDependencyError,
    PlatformError,
    TableEntry,
)

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TABLE_PREFIX    = "diodl"
PASSLIST_TABLE  = f"{TABLE_PREFIX}_passlist"
QUARANTINE_GROUP = "quarantine"

# pfSense config path — readable without special perms inside a package
PFSENSE_CONFIG  = "/cf/conf/config.xml"

# ISC dhcpd lease file
DHCPD_LEASES    = "/var/dhcpd/var/db/dhcpd.leases"
# Kea lease file (pfSense 2.7+)
KEA_LEASES      = "/var/dhcpd/var/db/kea-leases4.csv"

# pflog interface used for block logging
PFLOG_IFACE     = "pflog0"

# Timeout for pfctl subprocess calls (seconds)
PFCTL_TIMEOUT   = 5


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _run(args: list[str], timeout: int = PFCTL_TIMEOUT) -> str:
    """
    Run a command, return stdout as str.
    Raises PlatformError on non-zero exit or timeout.
    """
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise PlatformError(f"Command timed out after {timeout}s: {args}")
    except FileNotFoundError:
        raise PlatformError(f"Executable not found: {args[0]}")

    if result.returncode != 0:
        raise PlatformError(
            f"Command failed (exit {result.returncode}): {args}\n"
            f"stderr: {result.stderr.strip()}"
        )
    return result.stdout


def _pfctl(*args: str) -> str:
    return _run(["pfctl"] + list(args))


def _table_name(group: str, direction: str = "dst") -> str:
    """diodl_{group}_dst or diodl_{group}_src"""
    return f"{TABLE_PREFIX}_{group}_{direction}"


def _validate_ip(ip: str) -> None:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise PlatformError(f"Invalid IP address: {ip!r}")


def _validate_group(group: str) -> None:
    if not re.fullmatch(r"[a-z0-9_-]{1,32}", group):
        raise PlatformError(
            f"Invalid group name {group!r}. "
            "Use lowercase alphanumeric, hyphens, underscores, max 32 chars."
        )


def _validate_protocol(protocol: str) -> None:
    if protocol not in ("tcp", "udp", "any"):
        raise PlatformError(
            f"Invalid protocol {protocol!r}. Use 'tcp', 'udp', or 'any'."
        )


# ---------------------------------------------------------------------------
# PfPlatform
# ---------------------------------------------------------------------------

class PfPlatform(PlatformBase):
    """
    FreeBSD / pf implementation.

    Parameters
    ----------
    pflog_iface : pflog interface to read block logs from (default: pflog0)
    config_path : path to pfSense config.xml (default: /cf/conf/config.xml)
    """

    def __init__(
        self,
        pflog_iface: str = PFLOG_IFACE,
        config_path: str = PFSENSE_CONFIG,
    ) -> None:
        self._pflog_iface = pflog_iface
        self._config_path = config_path

        # in-process cache: {group: {ip: TableEntry}}
        # populated lazily, invalidated on remove/flush
        self._table_cache: dict[str, dict[str, TableEntry]] = {}

    # ------------------------------------------------------------------
    # Startup
    # ------------------------------------------------------------------

    def validate_dependencies(self) -> None:
        errors: list[str] = []

        # pfctl must be present
        if not shutil.which("pfctl"):
            errors.append(
                "pfctl not found. pf is required. "
                "Enable pf in pfSense: Firewall → Rules → check pf is active."
            )

        # pf must be enabled
        if shutil.which("pfctl"):
            try:
                out = _pfctl("-si")
                if "Disabled" in out:
                    errors.append(
                        "pf is installed but reports Disabled. "
                        "Enable pf in pfSense: Firewall → Settings."
                    )
            except PlatformError as e:
                errors.append(f"pfctl -si failed: {e}")

        # tcpdump must be present (used for reading pflog)
        if not shutil.which("tcpdump"):
            errors.append(
                "tcpdump not found. Required to read pflog block entries. "
                "Install: pkg install tcpdump"
            )

        # pflog interface must exist
        pflog_present = os.path.exists(f"/dev/bpf") or True  # bpf always present
        try:
            _run(["ifconfig", self._pflog_iface])
        except PlatformError:
            errors.append(
                f"pflog interface {self._pflog_iface} not found. "
                "Ensure pf logging is enabled: pfctl -e and set loginterface in pf.conf."
            )

        if errors:
            raise PlatformDependencyError(
                "DIoDL cannot start — dependency check failed:\n"
                + "\n".join(f"  • {e}" for e in errors)
            )

        log.info("platform/pf: dependency check passed")

    def ensure_base_rules(self, interfaces: list[str]) -> None:
        """
        Ensure the static tables and anchor rules are present.

        In pfSense the recommended approach is to install rules inside
        a named anchor (diodl) so DIoDL's rules are isolated from the
        main ruleset.  This method writes the anchor file and reloads it.

        The passlist table must appear before all group rules in the anchor.
        The default deny+log rule must appear last.
        """
        if not interfaces:
            raise PlatformError(
                "No interfaces configured. Select at least one interface in DIoDL settings."
            )

        anchor_path = "/etc/pf.anchors/diodl"
        lines: list[str] = [
            "# DIoDL anchor — managed automatically, do not edit by hand",
            "",
            f"table <{PASSLIST_TABLE}> persist",
            "",
        ]

        for iface in interfaces:
            # pass list — full bypass, must come first per interface
            lines.append(
                f"pass out quick on {iface} from <{PASSLIST_TABLE}> to any"
            )

        lines.append("")

        # default deny + log — last rule in the anchor per interface
        for iface in interfaces:
            lines.append(
                f"block return out log on {iface} from any to any"
            )

        lines.append("")

        anchor_content = "\n".join(lines) + "\n"

        try:
            with open(anchor_path, "w") as f:
                f.write(anchor_content)
        except OSError as e:
            raise PlatformError(f"Cannot write anchor file {anchor_path}: {e}")

        # Load the anchor without reloading the entire ruleset
        try:
            _pfctl("-a", "diodl", "-f", anchor_path)
        except PlatformError as e:
            raise PlatformError(f"Failed to load DIoDL anchor: {e}")

        log.info("platform/pf: base rules installed in anchor 'diodl'")

    # ------------------------------------------------------------------
    # Table management
    # ------------------------------------------------------------------

    def add_to_table(
        self,
        ip:       str,
        group:    str,
        port:     int,
        protocol: str,
        ttl:      Optional[int],
    ) -> TableEntry:
        _validate_ip(ip)
        _validate_group(group)
        _validate_protocol(protocol)

        if port < 0 or port > 65535:
            raise PlatformError(f"Invalid port {port}")

        table = _table_name(group)

        # Ensure the table exists (idempotent)
        try:
            _pfctl("-a", "diodl", "-t", table, "-T", "show")
        except PlatformError:
            # Table does not exist yet — create it
            _pfctl("-a", "diodl", "-t", table, "-T", "add", ip)

        # Add the IP to the table
        _pfctl("-a", "diodl", "-t", table, "-T", "add", ip)
        log.debug("pf table +%s → %s (group=%s port=%s/%s ttl=%s)",
                  table, ip, group, port, protocol, ttl)

        entry = TableEntry(
            ip=ip,
            group=group,
            port=port,
            protocol=protocol,
            ttl=ttl,
            inserted=time.monotonic(),
        )

        # Update in-process cache
        if group not in self._table_cache:
            self._table_cache[group] = {}
        self._table_cache[group][ip] = entry

        return entry

    def remove_from_table(self, ip: str, group: str) -> None:
        _validate_ip(ip)
        _validate_group(group)

        table = _table_name(group)
        try:
            _pfctl("-a", "diodl", "-t", table, "-T", "delete", ip)
            log.debug("pf table -%s ← %s", table, ip)
        except PlatformError:
            # Not present — expected race with TTL expiry, not an error
            pass

        # Invalidate cache
        if group in self._table_cache:
            self._table_cache[group].pop(ip, None)

    def flush_table(self, group: str) -> None:
        _validate_group(group)
        table = _table_name(group)
        try:
            _pfctl("-a", "diodl", "-t", table, "-T", "flush")
        except PlatformError:
            pass  # Table may not exist yet

        self._table_cache.pop(group, None)
        log.debug("pf table flushed: %s", table)

    def table_contents(self, group: str) -> list[TableEntry]:
        """
        Read live table state from pf.

        The port/protocol/ttl/inserted fields cannot be recovered from
        pfctl output — those are tracked only in DIoDL's own cache.
        If the cache is populated, return from cache (consistent).
        If not, return stub entries with port=0/protocol='any' so the
        dashboard can at least show which IPs are active.
        """
        _validate_group(group)
        table = _table_name(group)

        try:
            out = _pfctl("-a", "diodl", "-t", table, "-T", "show")
        except PlatformError:
            return []  # Table does not exist yet

        live_ips = {line.strip() for line in out.splitlines() if line.strip()}
        cache = self._table_cache.get(group, {})
        result: list[TableEntry] = []

        for ip in live_ips:
            if ip in cache:
                result.append(cache[ip])
            else:
                # IP is in pf but not in our cache (e.g. after restart)
                result.append(TableEntry(
                    ip=ip,
                    group=group,
                    port=0,
                    protocol="any",
                    ttl=None,
                    inserted=0.0,
                ))

        return result

    def ip_in_table(self, ip: str, group: str) -> bool:
        # Cache-first: avoid pfctl on the hot path
        cache = self._table_cache.get(group, {})
        if ip in cache:
            return True

        # Cache miss: ask pf (cold path — first query after restart)
        table = _table_name(group)
        try:
            _pfctl("-a", "diodl", "-t", table, "-T", "test", ip)
            # pfctl exits 0 if the IP is in the table
            # Prime the cache with a stub entry so we don't ask again
            if group not in self._table_cache:
                self._table_cache[group] = {}
            self._table_cache[group][ip] = TableEntry(
                ip=ip, group=group, port=0, protocol="any",
                ttl=None, inserted=time.monotonic(),
            )
            return True
        except PlatformError:
            return False

    # ------------------------------------------------------------------
    # Pass list
    # ------------------------------------------------------------------

    def passlist_add(self, ip: str) -> None:
        _validate_ip(ip)
        _pfctl("-a", "diodl", "-t", PASSLIST_TABLE, "-T", "add", ip)
        log.debug("passlist +%s", ip)

    def passlist_remove(self, ip: str) -> None:
        _validate_ip(ip)
        try:
            _pfctl("-a", "diodl", "-t", PASSLIST_TABLE, "-T", "delete", ip)
        except PlatformError:
            pass

    def passlist_contents(self) -> list[str]:
        try:
            out = _pfctl("-a", "diodl", "-t", PASSLIST_TABLE, "-T", "show")
        except PlatformError:
            return []
        return [line.strip() for line in out.splitlines() if line.strip()]

    # ------------------------------------------------------------------
    # Block log — hardcoded IP detection
    # ------------------------------------------------------------------

    def read_block_log(
        self,
        interfaces: list[str],
        since: Optional[float] = None,
    ) -> list[BlockLogEntry]:
        """
        Read block log via tcpdump on pflog0.

        We read the binary pflog file with tcpdump -r for offline parsing.
        pfSense writes the pflog to /var/log/pflog by default.

        Format parsed: standard tcpdump -n output from pflog.
        Only entries with action=block are returned (pass entries in pflog
        are ignored — we only care about denies for hardcoded IP detection).
        """
        pflog_file = "/var/log/pflog"
        if not os.path.exists(pflog_file):
            log.warning("pflog file not found: %s", pflog_file)
            return []

        args = ["tcpdump", "-n", "-e", "-r", pflog_file]

        if since is not None:
            # tcpdump -r does not support time filtering natively;
            # we read everything and filter in Python.
            pass

        try:
            out = _run(args, timeout=10)
        except PlatformError as e:
            log.error("read_block_log: tcpdump failed: %s", e)
            return []

        entries: list[BlockLogEntry] = []
        iface_set = set(interfaces)

        for line in out.splitlines():
            entry = _parse_pflog_line(line)
            if entry is None:
                continue
            if entry.interface not in iface_set:
                continue
            if since is not None and entry.timestamp < since:
                continue
            entries.append(entry)

        entries.sort(key=lambda e: e.timestamp)
        return entries

    # ------------------------------------------------------------------
    # ARP / DHCP
    # ------------------------------------------------------------------

    def arp_table(self, interface: Optional[str] = None) -> list[ArpEntry]:
        args = ["arp", "-an"]
        try:
            out = _run(args)
        except PlatformError as e:
            log.error("arp_table: %s", e)
            return []

        entries: list[ArpEntry] = []
        # FreeBSD arp -an output:
        # ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on igb0 [ethernet]
        pattern = re.compile(
            r"\((?P<ip>[\d.]+)\)\s+at\s+(?P<mac>[0-9a-f:]{17})\s+on\s+(?P<iface>\S+)"
        )
        for line in out.splitlines():
            m = pattern.search(line)
            if m:
                iface = m.group("iface")
                if interface and iface != interface:
                    continue
                entries.append(ArpEntry(
                    ip=m.group("ip"),
                    mac=m.group("mac").lower(),
                    iface=iface,
                ))
        return entries

    def dhcp_leases(self) -> list[DhcpLease]:
        # Try ISC dhcpd format first, then Kea CSV
        if os.path.exists(DHCPD_LEASES):
            return _parse_isc_leases(DHCPD_LEASES)
        if os.path.exists(KEA_LEASES):
            return _parse_kea_leases(KEA_LEASES)
        log.warning("No DHCP lease file found (tried %s and %s)", DHCPD_LEASES, KEA_LEASES)
        return []

    def mac_for_ip(self, ip: str) -> Optional[str]:
        # ARP table first (most current)
        for entry in self.arp_table():
            if entry.ip == ip:
                return entry.mac
        # Fall back to DHCP leases
        for lease in self.dhcp_leases():
            if lease.ip == ip:
                return lease.mac
        return None

    # ------------------------------------------------------------------
    # IPv6 state
    # ------------------------------------------------------------------

    def ipv6_enabled(self) -> bool:
        """Read pfSense config.xml to determine IPv6 system state."""
        if not os.path.exists(self._config_path):
            # Not a pfSense system or config not found — assume disabled
            log.warning("pfSense config not found at %s; assuming IPv6 disabled", self._config_path)
            return False

        try:
            tree = ET.parse(self._config_path)
            root = tree.getroot()
            # pfSense stores <ipv6allow>enabled</ipv6allow> in <system>
            ipv6_node = root.find("./system/ipv6allow")
            if ipv6_node is not None and ipv6_node.text == "enabled":
                return True
            return False
        except ET.ParseError as e:
            log.error("Cannot parse %s: %s", self._config_path, e)
            return False

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    def platform_name(self) -> str:
        try:
            uname = _run(["uname", "-sr"]).strip()
        except PlatformError:
            uname = "FreeBSD (unknown version)"

        # Attempt to read pfSense version
        pfsense_version = ""
        for candidate in ("/etc/version", "/etc/pfsense-release"):
            if os.path.exists(candidate):
                try:
                    with open(candidate) as f:
                        pfsense_version = f.read().strip()
                    break
                except OSError:
                    pass

        if pfsense_version:
            return f"{uname} / pf (pfSense {pfsense_version})"
        return f"{uname} / pf"

    def firewall_status(self) -> dict:
        running = False
        rule_count = 0
        table_count = 0

        try:
            out = _pfctl("-si")
            running = "Enabled" in out
        except PlatformError:
            pass

        try:
            out = _pfctl("-a", "diodl", "-sr")
            rule_count = len([l for l in out.splitlines() if l.strip()])
        except PlatformError:
            pass

        try:
            out = _pfctl("-a", "diodl", "-sT")
            table_count = len([l for l in out.splitlines() if l.strip()])
        except PlatformError:
            pass

        return {
            "running":   running,
            "rules":     rule_count,
            "tables":    table_count,
            "anchor":    "diodl",
            "pflog":     self._pflog_iface,
        }


# ---------------------------------------------------------------------------
# pflog line parser
# ---------------------------------------------------------------------------

# Example tcpdump -n -e -r /var/log/pflog output line:
# 12:34:56.789012 rule 5/(match) block in on vlan10: 192.168.10.5.54321 > 1.2.3.4.443: ...
# The format varies across pfSense versions; we parse defensively.

_PFLOG_PATTERN = re.compile(
    r"(?P<ts>\d+\.\d+)\s+"       # Unix timestamp (with -tt flag) OR time
    r".*?"
    r"(?P<action>block|pass)\s+"
    r"(?:in|out)\s+on\s+(?P<iface>\S+):\s+"
    r"(?P<src_ip>[\d.]+)(?:\.(?P<src_port>\d+))?\s+>\s+"
    r"(?P<dst_ip>[\d.]+)(?:\.(?P<dst_port>\d+))?",
    re.IGNORECASE,
)

# tcpdump without -tt prints wall-clock time, not unix timestamp
# We accept both forms; unix timestamp preferred
_PFLOG_WALLCLOCK = re.compile(
    r"^(?P<hh>\d{2}):(?P<mm>\d{2}):(?P<ss>\d{2})\.(?P<us>\d+)"
)


def _parse_pflog_line(line: str) -> Optional[BlockLogEntry]:
    """
    Parse one line of tcpdump -n -e -r pflog output.

    Returns BlockLogEntry for block entries only; None for everything else.
    """
    if "block" not in line.lower():
        return None

    m = _PFLOG_PATTERN.search(line)
    if not m:
        return None

    if m.group("action").lower() != "block":
        return None

    # Timestamp: try to parse as float (unix) or wall-clock HH:MM:SS
    ts_str = m.group("ts")
    try:
        ts = float(ts_str)
    except ValueError:
        ts = time.time()  # fallback: now — imprecise but acceptable

    dst_port_str = m.group("dst_port")
    dst_port = int(dst_port_str) if dst_port_str else None

    # Protocol is not reliably present in all pflog formats at this stage;
    # it will be enriched by the caller if needed.
    proto = None
    if "tcp" in line.lower():
        proto = "tcp"
    elif "udp" in line.lower():
        proto = "udp"

    return BlockLogEntry(
        timestamp=ts,
        src_ip=m.group("src_ip"),
        src_mac=None,          # not in pflog; resolved via ARP by caller
        dst_ip=m.group("dst_ip"),
        dst_port=dst_port,
        protocol=proto,
        interface=m.group("iface"),
    )


# ---------------------------------------------------------------------------
# ISC dhcpd lease parser
# ---------------------------------------------------------------------------

def _parse_isc_leases(path: str) -> list[DhcpLease]:
    """
    Parse /var/dhcpd/var/db/dhcpd.leases (ISC dhcpd format).

    Only the most recent lease per IP is kept.  Expired leases are
    included — the caller decides relevance.
    """
    leases: dict[str, DhcpLease] = {}

    try:
        with open(path) as f:
            content = f.read()
    except OSError as e:
        log.warning("Cannot read ISC leases %s: %s", path, e)
        return []

    # Each lease block: lease <ip> { ... }
    block_re = re.compile(r"lease\s+([\d.]+)\s+\{([^}]+)\}", re.DOTALL)
    mac_re   = re.compile(r"hardware\s+ethernet\s+([0-9a-f:]{17})", re.I)
    host_re  = re.compile(r'client-hostname\s+"([^"]+)"')
    ends_re  = re.compile(r"ends\s+\d+\s+([\d/]+\s+[\d:]+);")

    for m in block_re.finditer(content):
        ip    = m.group(1)
        body  = m.group(2)

        mac_m  = mac_re.search(body)
        host_m = host_re.search(body)
        ends_m = ends_re.search(body)

        mac      = mac_m.group(1).lower() if mac_m else None
        hostname = host_m.group(1) if host_m else None
        expires  = None
        if ends_m:
            try:
                import calendar
                from datetime import datetime
                expires = calendar.timegm(
                    datetime.strptime(ends_m.group(1), "%Y/%m/%d %H:%M:%S").timetuple()
                )
            except ValueError:
                pass

        if mac:
            leases[ip] = DhcpLease(ip=ip, mac=mac, hostname=hostname, expires=expires)

    return list(leases.values())


# ---------------------------------------------------------------------------
# Kea DHCPv4 lease CSV parser (pfSense 2.7+)
# ---------------------------------------------------------------------------

def _parse_kea_leases(path: str) -> list[DhcpLease]:
    """
    Parse Kea lease4 CSV file.

    Columns: address,hwaddr,client_id,valid_lifetime,expire,subnet_id,
             fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
    """
    leases: dict[str, DhcpLease] = {}

    try:
        with open(path) as f:
            lines = f.readlines()
    except OSError as e:
        log.warning("Cannot read Kea leases %s: %s", path, e)
        return []

    if not lines:
        return []

    # Skip header row
    for line in lines[1:]:
        parts = line.strip().split(",")
        if len(parts) < 9:
            continue

        ip       = parts[0].strip()
        mac_raw  = parts[1].strip()
        expire_s = parts[4].strip()
        hostname = parts[8].strip() or None
        state    = parts[9].strip() if len(parts) > 9 else ""

        # state=1 means declined, skip
        if state == "1":
            continue

        # Kea stores MAC as "aa:bb:cc:dd:ee:ff" already
        mac = mac_raw.lower() if mac_raw else None
        expires: Optional[float] = None
        try:
            expires = float(expire_s)
        except ValueError:
            pass

        if mac and ip:
            leases[ip] = DhcpLease(ip=ip, mac=mac, hostname=hostname, expires=expires)

    return list(leases.values())
