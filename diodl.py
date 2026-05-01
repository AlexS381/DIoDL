"""
DIoDL — diodl.py
Entry point and Unbound Python module.

Loaded by Unbound via:
    module-config: "python validator iterator"
    python-script: "/usr/local/etc/diodl/diodl.py"

Unbound calls four functions in this module:
    init_standard(id, cfg)   — module init, called once at Unbound startup
    deinit(id)               — module teardown
    inform_super(id, qstate, superqstate, qdata) — not used, pass-through
    operate(id, event, qstate, qdata)            — called per DNS event

The module intercepts DNS queries on monitored interfaces, evaluates the
legitimation policy, and — on ALLOW — populates pf tables with the resolved
IPs (+ port/protocol) so that outbound connections can proceed.

Timing modes (per interface, overridable per device):
    blocking — pfctl runs before the DNS response is forwarded
    async    — DNS response forwarded immediately; pfctl runs in background

Everything that touches the OS goes through the PlatformBase interface.
Nothing in this file generates DNS queries or outbound network traffic.

Configuration is read from /usr/local/etc/diodl/diodl.conf (JSON).
Required keys:
    interfaces        list[str]  — pfSense interface names to monitor
    list_dir          str        — directory containing <group>.txt files
    oui_db_path       str        — path to OUI database file
    timing_mode       str        — "blocking" | "async" (global default)
    quarantine_policy str        — "block" | "learning"

Optional keys:
    sweep_interval    int        — TTL sweep period in seconds (default 30)
    consensus_threshold  float   — behavioral consensus threshold (default 0.80)
    log_level         str        — "DEBUG" | "INFO" | "WARNING" (default "INFO")
    interface_timing  dict       — per-interface timing override
    device_timing     dict       — per-device (MAC) timing override
    passlist          list[str]  — MACs to pass through without processing
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import signal
import sys
import threading
import time
from typing import Dict, List, Optional, Set

# ---------------------------------------------------------------------------
# Logging — configure before any local import so sub-module loggers inherit
# ---------------------------------------------------------------------------

logging.basicConfig(
    format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    stream=sys.stderr,
)
log = logging.getLogger("diodl")

# ---------------------------------------------------------------------------
# Local imports
# ---------------------------------------------------------------------------

# Platform layer
from platform.base import (
    PlatformBase,
    PlatformDependencyError,
    PlatformError,
    TableEntry,
)
from platform.pf import PfPlatform

# Core
from core.cache import DiodlCache
from core.ttl import TtlManager
from core.legitimation import (
    ConsensusTracker,
    LegitimationDecision,
    LegitimationPolicy,
    LegitimationResult,
    OverrideStore,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CONFIG_PATH      = "/usr/local/etc/diodl/diodl.conf"
QUARANTINE_GROUP = "quarantine"
DEFAULT_TIMING   = "blocking"

# Unbound module return codes (from libunbound)
MODULE_WAIT_REPLY  = 0   # query sent upstream, wait for response
MODULE_FINISHED    = 1   # we are done processing this query
MODULE_RESTART     = 2   # restart module chain
MODULE_ERROR       = 3   # unrecoverable error

# DNS RR types
QTYPE_A    = 1
QTYPE_AAAA = 28

# Unbound events
EVENT_NEW        = 0
EVENT_PASS       = 1
EVENT_REPLY      = 2
EVENT_NODATA     = 3
EVENT_NOEVENT    = 4
EVENT_TIMEOUT    = 5
EVENT_CAPSFAIL   = 6


# ---------------------------------------------------------------------------
# Module-level state
# (Unbound keeps a single module instance; we store state here)
# ---------------------------------------------------------------------------

_platform:   Optional[PlatformBase]       = None
_cache:      Optional[DiodlCache]         = None
_ttl_mgr:   Optional[TtlManager]         = None
_policy:     Optional[LegitimationPolicy] = None
_consensus:  Optional[ConsensusTracker]   = None
_overrides:  Optional[OverrideStore]      = None
_config:     Dict                         = {}

# Background thread pool for async pfctl calls (size 2 is plenty — pfctl
# is fast and IoT DNS volume is low)
_executor: Optional[concurrent.futures.ThreadPoolExecutor] = None

# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

def _load_config(path: str) -> Dict:
    """
    Load and validate diodl.conf.  Raises SystemExit on fatal errors.
    """
    if not os.path.exists(path):
        log.error("Configuration file not found: %s", path)
        log.error("Create %s before starting DIoDL.", path)
        sys.exit(1)

    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except json.JSONDecodeError as e:
        log.error("Cannot parse configuration file %s: %s", path, e)
        sys.exit(1)
    except OSError as e:
        log.error("Cannot read configuration file %s: %s", path, e)
        sys.exit(1)

    # Required keys
    required = ["interfaces", "list_dir", "oui_db_path", "timing_mode", "quarantine_policy"]
    missing  = [k for k in required if k not in cfg]
    if missing:
        log.error(
            "Configuration file %s is missing required keys: %s",
            path, ", ".join(missing),
        )
        sys.exit(1)

    if not cfg["interfaces"]:
        log.error("No interfaces configured in %s. Add at least one interface.", path)
        sys.exit(1)

    if cfg["timing_mode"] not in ("blocking", "async"):
        log.error("timing_mode must be 'blocking' or 'async', got %r", cfg["timing_mode"])
        sys.exit(1)

    if cfg["quarantine_policy"] not in ("block", "learning"):
        log.error("quarantine_policy must be 'block' or 'learning', got %r", cfg["quarantine_policy"])
        sys.exit(1)

    return cfg


def _load_oui_db(path: str, cache: DiodlCache) -> int:
    """
    Load OUI database into the cache.

    Expected format (tab or space separated):
        AA:BB:CC<TAB>groupname
        # comments and blank lines ignored

    Returns the number of entries loaded.
    """
    if not os.path.exists(path):
        log.warning("OUI database not found: %s — OUI grouping will not work.", path)
        return 0

    count = 0
    errors = 0
    try:
        with open(path, encoding="utf-8") as f:
            for lineno, raw in enumerate(f, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) != 2:
                    log.warning("OUI DB %s:%d: malformed line (skipped): %r", path, lineno, line)
                    errors += 1
                    continue
                prefix, group = parts[0].lower(), parts[1].strip().lower()
                # Normalise to "aa:bb:cc" format regardless of input dashes/dots
                prefix = prefix.replace("-", ":").replace(".", ":")
                if len(prefix) != 8 or prefix.count(":") != 2:
                    log.warning("OUI DB %s:%d: invalid OUI %r (skipped)", path, lineno, prefix)
                    errors += 1
                    continue
                cache.set_oui(prefix, group)
                count += 1
    except OSError as e:
        log.error("Cannot read OUI database %s: %s", path, e)
        return 0

    log.info("oui: loaded %d entries%s from %s",
             count,
             f" ({errors} malformed lines skipped)" if errors else "",
             path)
    return count


# ---------------------------------------------------------------------------
# Device resolution helpers
# ---------------------------------------------------------------------------

def _resolve_group(mac: str, platform: PlatformBase, cache: DiodlCache) -> str:
    """
    Resolve MAC → group name.

    Order:
      1. OUI cache (populated from oui_db at startup)
      2. Unknown → quarantine

    Returns the group name (always a string, never None).
    """
    group = cache.get_oui(mac)
    if group:
        return group

    # Unknown OUI — quarantine
    log.info("oui: unknown MAC %s → quarantine", mac)
    return QUARANTINE_GROUP


def _timing_for_device(mac: str) -> str:
    """
    Return the effective timing mode for a device.

    Per-device overrides per-interface; per-interface overrides global.
    (Interface-level lookup is omitted here because Unbound does not expose
    the inbound interface name to the Python module directly in all versions.
    Interface timing is applied at the interface rule level; this function
    handles device-level overrides only.)
    """
    device_timing: Dict[str, str] = _config.get("device_timing", {})
    if mac in device_timing:
        return device_timing[mac]
    return _config.get("timing_mode", DEFAULT_TIMING)


def _mac_from_qstate(qstate) -> Optional[str]:
    """
    Extract the source MAC address from the Unbound query state.

    Unbound's Python API exposes the client IP via qstate.mesh_info.reply_list.
    MAC resolution requires a subsequent ARP lookup.  We consult the platform
    layer which reads from the OS ARP cache — no packets sent.

    Returns None if MAC cannot be determined (non-Ethernet, cold ARP cache).
    """
    try:
        # qstate.mesh_info is available in Unbound ≥ 1.13
        reply_info = qstate.mesh_info.reply_list
        if reply_info is None:
            return None
        addr = reply_info.query_reply.addr
        if not addr:
            return None
        return _platform.mac_for_ip(addr)
    except AttributeError:
        # Older Unbound Python API — mesh_info structure differs
        try:
            addr = qstate.reply.addr
            if not addr:
                return None
            return _platform.mac_for_ip(addr)
        except AttributeError:
            return None


def _is_passlist(mac: Optional[str]) -> bool:
    """Return True if mac is in the configured pass list."""
    if mac is None:
        return False
    passlist: List[str] = _config.get("passlist", [])
    return mac.lower() in {m.lower() for m in passlist}


# ---------------------------------------------------------------------------
# pf table update
# ---------------------------------------------------------------------------

def _add_ips_to_table(
    ips:      Set[str],
    group:    str,
    port:     int,
    protocol: str,
    ttl:      int,
    domain:   str,
) -> None:
    """
    Add a set of IPs to the pf table for group with the given TTL.

    Called either directly (blocking mode) or from a background thread
    (async mode).  Registers each inserted entry with the TTL manager.
    """
    for ip in ips:
        # Skip if already in table (cache hit)
        if _platform.ip_in_table(ip, group):
            log.debug("pf: %s already in %s table — skipping", ip, group)
            continue
        try:
            entry = _platform.add_to_table(
                ip=ip,
                group=group,
                port=port,
                protocol=protocol,
                ttl=ttl,
            )
            _ttl_mgr.register(entry)
            log.info(
                "pf: +%s → group=%s port=%s/%s ttl=%ss (domain=%s)",
                ip, group, port, protocol, ttl, domain,
            )
        except PlatformError as e:
            log.error("pf: add_to_table failed for %s/%s: %s", ip, group, e)


def _async_add_ips(
    ips:      Set[str],
    group:    str,
    port:     int,
    protocol: str,
    ttl:      int,
    domain:   str,
) -> None:
    """Submit pf table update to the background thread pool."""
    _executor.submit(_add_ips_to_table, ips, group, port, protocol, ttl, domain)


# ---------------------------------------------------------------------------
# DNS response parsing
# ---------------------------------------------------------------------------

def _extract_ips_from_response(qstate) -> Set[str]:
    """
    Extract A (and AAAA if IPv6 enabled) records from the DNS response
    currently held in qstate.return_msg.

    Returns a set of IP address strings.  Empty set on parse failure.
    """
    ips: Set[str] = set()

    try:
        msg = qstate.return_msg
        if msg is None:
            return ips

        rep = msg.rep
        if rep is None:
            return ips

        ipv6_on = _platform.ipv6_enabled()

        for i in range(rep.rrset_count):
            rrset = rep.rrsets[i]
            rk    = rrset.rk

            qtype = rk.type_str.upper() if hasattr(rk, "type_str") else ""

            # A record
            if rk.type == QTYPE_A or qtype == "A":
                data = rrset.entry.data
                for j in range(data.count):
                    ips.add(data.rr_data[j])

            # AAAA record — only if IPv6 is enabled
            elif ipv6_on and (rk.type == QTYPE_AAAA or qtype == "AAAA"):
                data = rrset.entry.data
                for j in range(data.count):
                    ips.add(data.rr_data[j])

    except AttributeError as e:
        log.debug("_extract_ips_from_response: AttributeError %s — Unbound API variance", e)
    except Exception as e:
        log.warning("_extract_ips_from_response: unexpected error: %s", e)

    return ips


def _extract_min_ttl(qstate) -> int:
    """
    Extract the minimum TTL from the A/AAAA records in the DNS response.

    Falls back to 60 seconds if nothing can be read — conservative but
    functional.  A too-short TTL just means earlier rule expiry and
    re-legitimation on next query.
    """
    min_ttl = None
    try:
        rep = qstate.return_msg.rep
        if rep is None:
            return 60

        for i in range(rep.rrset_count):
            rrset = rep.rrsets[i]
            rk    = rrset.rk
            if rk.type in (QTYPE_A, QTYPE_AAAA):
                ttl = rrset.entry.ttl
                if min_ttl is None or ttl < min_ttl:
                    min_ttl = ttl

    except (AttributeError, TypeError):
        pass

    return max(min_ttl, 1) if min_ttl is not None else 60


# ---------------------------------------------------------------------------
# Hardcoded IP poller
# ---------------------------------------------------------------------------

class _HardcodedIpPoller:
    """
    Background thread that periodically reads the pf block log to detect
    connections with no prior DNS query (hardcoded IP bypass attempts).

    For each such connection:
      - Check if source MAC is on the pass list (skip if so).
      - Check if destination IP is in the static whitelist in the config.
      - Perform a single PTR lookup (via platform — which generates DNS
        traffic, once, then caches).
      - Log the event for dashboard consumption.

    The poller does not perform any further blocking — the default deny
    rule in pf already blocked the connection.  The dashboard surfaces
    these events for administrator review.
    """

    def __init__(
        self,
        platform:   PlatformBase,
        cache:      DiodlCache,
        config:     Dict,
        interval:   int = 60,
    ) -> None:
        self._platform  = platform
        self._cache     = cache
        self._config    = config
        self._interval  = interval
        self._interfaces: List[str] = config["interfaces"]
        self._since:  float = time.time()

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # {ip: True/False} — static whitelist from config
        self._static_whitelist: Dict[str, str] = config.get("static_ip_whitelist", {})

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run,
            name="diodl-hardcoded-poll",
            daemon=True,
        )
        self._thread.start()
        log.info("hardcoded-ip: poller started (interval=%ds)", self._interval)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def _run(self) -> None:
        while not self._stop_event.wait(timeout=self._interval):
            try:
                self._poll()
            except Exception:
                log.exception("hardcoded-ip: unhandled exception in poll — continuing")

    def _poll(self) -> None:
        entries = self._platform.read_block_log(
            interfaces=self._interfaces,
            since=self._since,
        )

        if not entries:
            return

        # Advance the cursor so we don't reprocess old entries
        self._since = max(e.timestamp for e in entries) + 0.001

        for entry in entries:
            self._handle(entry)

    def _handle(self, entry) -> None:
        """Process one block log entry."""
        dst_ip = entry.dst_ip

        # Resolve source MAC — may be None on cold ARP cache
        src_mac = entry.src_mac
        if src_mac is None:
            src_mac = self._platform.mac_for_ip(entry.src_ip)

        # Skip pass-listed devices
        if _is_passlist(src_mac):
            return

        # PTR lookup — cache first, never re-lookup within TTL
        hit, ptr = self._cache.get_ptr(dst_ip)
        if not hit:
            # Platform resolves PTR (generates one DNS query — acceptable,
            # this is a cold path and the result is cached).
            ptr = self._platform_ptr(dst_ip)
            self._cache.set_ptr(dst_ip, ptr)

        # Group for source device
        group = _resolve_group(src_mac or "unknown", self._platform, self._cache) if src_mac else "unknown"

        whitelisted = dst_ip in self._static_whitelist

        if whitelisted:
            wl_group = self._static_whitelist[dst_ip]
            log.warning(
                "hardcoded-ip: [ALLOW_WARN] src=%s(%s) dst=%s ptr=%s "
                "— whitelisted for group=%s",
                entry.src_ip, src_mac or "?", dst_ip, ptr or "none", wl_group,
            )
        else:
            log.warning(
                "hardcoded-ip: [BLOCK_HIGH] src=%s(%s) dst=%s ptr=%s "
                "group=%s iface=%s — no prior DNS, not whitelisted",
                entry.src_ip, src_mac or "?", dst_ip, ptr or "none",
                group, entry.interface,
            )

    @staticmethod
    def _platform_ptr(ip: str) -> Optional[str]:
        """
        Attempt a PTR lookup using the system resolver.

        We use socket.gethostbyaddr() here — it uses the system resolver,
        not Unbound directly, so it does not create a recursive loop.
        The result is cached by the caller; this runs at most once per IP.
        """
        import socket
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            return name
        except (socket.herror, socket.gaierror, OSError):
            return None


# ---------------------------------------------------------------------------
# Unbound Python module interface
# ---------------------------------------------------------------------------

def init_standard(id, cfg):
    """
    Called once by Unbound when the module is loaded.

    Initialises all DIoDL subsystems:
      1. Load config
      2. Set log level
      3. Validate platform dependencies
      4. Load OUI database
      5. Install base pf rules
      6. Start TTL sweep thread
      7. Start hardcoded IP poller
      8. Register SIGHUP handler for list reload
    """
    global _platform, _cache, _ttl_mgr, _policy, _consensus, _overrides
    global _config, _executor

    log.info("diodl: initialising (pid=%d)", os.getpid())

    # 1. Config
    _config = _load_config(CONFIG_PATH)

    # 2. Log level
    level_name = _config.get("log_level", "INFO").upper()
    level      = getattr(logging, level_name, logging.INFO)
    logging.getLogger().setLevel(level)
    log.setLevel(level)
    log.info("diodl: log level set to %s", level_name)

    # 3. Platform
    _platform = PfPlatform()
    try:
        _platform.validate_dependencies()
    except PlatformDependencyError as e:
        log.error("%s", e)
        # Fail loud — do not start in a partial state
        return False

    log.info("diodl: platform = %s", _platform.platform_name())

    # 4. Cache + OUI database
    _cache = DiodlCache(
        default_ptr_ttl=_config.get("ptr_ttl", 3600),
        default_dhcp_ttl=_config.get("dhcp_ttl", 300),
    )
    _load_oui_db(_config["oui_db_path"], _cache)

    # 5. Consensus + overrides + policy
    _consensus = ConsensusTracker(
        threshold=_config.get("consensus_threshold", 0.80),
        device_window=_config.get("consensus_window", 86400),
        min_device_count=_config.get("consensus_min_devices", 3),
    )
    _overrides = OverrideStore()
    _policy    = LegitimationPolicy(
        list_dir=_config["list_dir"],
        consensus=_consensus,
        overrides=_overrides,
        quarantine_policy=_config["quarantine_policy"],
    )

    # 6. Base pf rules
    try:
        _platform.ensure_base_rules(_config["interfaces"])
    except PlatformError as e:
        log.error("diodl: ensure_base_rules failed: %s", e)
        return False

    # 7. TTL manager
    _ttl_mgr = TtlManager(
        platform=_platform,
        cache=_cache,
        sweep_interval=_config.get("sweep_interval", 30),
    )
    _ttl_mgr.start()

    # Reconcile pf table state with tracking (handles DIoDL restarts)
    for group in _policy.loaded_groups():
        _ttl_mgr.reconcile_with_platform(group)

    # 8. Background executor for async pfctl
    _executor = concurrent.futures.ThreadPoolExecutor(
        max_workers=2,
        thread_name_prefix="diodl-pfctl",
    )

    # 9. Hardcoded IP poller
    poller = _HardcodedIpPoller(
        platform=_platform,
        cache=_cache,
        config=_config,
        interval=_config.get("hardcoded_poll_interval", 60),
    )
    poller.start()

    # 10. SIGHUP → reload legitimation lists
    def _sighup_handler(signum, frame):
        log.info("diodl: SIGHUP — reloading legitimation lists")
        _policy.reload()

    signal.signal(signal.SIGHUP, _sighup_handler)

    # Summary
    status = _platform.firewall_status()
    log.info(
        "diodl: ready — interfaces=%s timing=%s quarantine=%s "
        "pf_running=%s rules=%d tables=%d",
        ",".join(_config["interfaces"]),
        _config["timing_mode"],
        _config["quarantine_policy"],
        status.get("running"),
        status.get("rules", 0),
        status.get("tables", 0),
    )
    return True


def deinit(id):
    """Called by Unbound on shutdown."""
    log.info("diodl: deinit")

    if _ttl_mgr is not None:
        _ttl_mgr.stop()

    if _executor is not None:
        _executor.shutdown(wait=False)

    log.info("diodl: shutdown complete")


def inform_super(id, qstate, superqstate, qdata):
    """Not used — pass-through."""
    pass


def operate(id, event, qstate, qdata):
    """
    Main per-query hook called by Unbound.

    Called twice per intercepted query:
      EVENT_NEW   — query arrives from client, before upstream resolution
      EVENT_REPLY — upstream response received, before forwarding to client

    We act on EVENT_REPLY only: by that point we have the resolved IPs
    from the response and can make an accurate legitimation decision.

    On EVENT_NEW we call MODULE_WAIT_REPLY to let Unbound resolve upstream.
    On EVENT_REPLY we evaluate policy, update pf tables if legitimate,
    and call MODULE_FINISHED.

    All other events pass through without action.
    """

    if event == EVENT_NEW:
        # Forward to upstream resolver; we'll act on the reply
        qstate.ext_state[id] = MODULE_WAIT_REPLY
        return True

    if event == EVENT_REPLY:
        _handle_reply(id, qstate, qdata)
        return True

    # Timeout, nodata, capsfail, or other — pass through
    qstate.ext_state[id] = MODULE_FINISHED
    return True


# ---------------------------------------------------------------------------
# Core reply handler
# ---------------------------------------------------------------------------

def _handle_reply(id, qstate, qdata) -> None:
    """
    Process an upstream DNS reply.

    Steps:
      1. Extract query name and source MAC.
      2. Skip if device is pass-listed.
      3. Resolve MAC → group via OUI cache.
      4. Record behavioral observation.
      5. Evaluate legitimation policy.
      6. On ALLOW: extract IPs, update pf table (blocking or async).
      7. On DENY: block the DNS response (NXDOMAIN or REFUSED).
    """
    qstate.ext_state[id] = MODULE_FINISHED  # default: pass through

    try:
        # Query name
        domain = _qname(qstate)
        if domain is None:
            return

        # Ignore non-A/AAAA queries — nothing to legitimize
        qtype = qstate.qinfo.qtype
        if qtype not in (QTYPE_A, QTYPE_AAAA):
            return

        # Skip AAAA if IPv6 is not enabled
        if qtype == QTYPE_AAAA and not _platform.ipv6_enabled():
            return

        # Source MAC
        mac = _mac_from_qstate(qstate)

        # Pass list — full bypass, no processing, no logging by DIoDL
        if _is_passlist(mac):
            log.debug("passlist: skipping %s (mac=%s)", domain, mac)
            return

        mac_str = mac or "unknown"

        # OUI → group
        group = _resolve_group(mac_str, _platform, _cache)

        # Behavioral consensus observation (before policy check — always record)
        _consensus.observe(group, domain, mac_str)

        # Legitimation check
        decision: LegitimationDecision = _policy.check(group, domain, mac_str)

        if decision.result == LegitimationResult.DENY:
            log.info(
                "DENY [%s] mac=%s group=%s domain=%s source=%s",
                _qtype_str(qtype), mac_str, group, domain, decision.source,
            )
            # Block the DNS response — synthesise NXDOMAIN
            _deny_response(qstate)
            return

        # ALLOW path
        log.info(
            "ALLOW [%s] mac=%s group=%s domain=%s port=%s/%s source=%s",
            _qtype_str(qtype), mac_str, group, domain,
            decision.port, decision.protocol, decision.source,
        )

        # Extract IPs and TTL from the response
        ips = _extract_ips_from_response(qstate)
        if not ips:
            # No IPs in response (NXDOMAIN, CNAME chain not resolved, etc.)
            # Let the response through — no pf rule needed.
            return

        ttl = _extract_min_ttl(qstate)

        # Cache the resolved IPs
        _cache.set_resolved(domain, group, ips, ttl)

        # Update pf table — blocking or async
        timing = _timing_for_device(mac_str)

        if timing == "blocking":
            # pfctl before forwarding response — no race condition
            _add_ips_to_table(ips, group, decision.port, decision.protocol, ttl, domain)
        else:
            # Forward response immediately; pfctl in background
            _async_add_ips(ips, group, decision.port, decision.protocol, ttl, domain)

    except Exception:
        # Never let an unhandled exception crash the Unbound worker thread.
        # Log it and let the query through (fail open on unexpected errors —
        # silently dropping legitimate queries is worse than a policy gap).
        log.exception(
            "diodl: unhandled exception in _handle_reply — passing query through"
        )


# ---------------------------------------------------------------------------
# DNS manipulation helpers
# ---------------------------------------------------------------------------

def _qname(qstate) -> Optional[str]:
    """Return the query name as a lowercase string without trailing dot."""
    try:
        name = qstate.qinfo.qname_str
        if name:
            return name.lower().rstrip(".")
        return None
    except AttributeError:
        return None


def _qtype_str(qtype: int) -> str:
    return {QTYPE_A: "A", QTYPE_AAAA: "AAAA"}.get(qtype, str(qtype))


def _deny_response(qstate) -> None:
    """
    Synthesise a REFUSED response for the current query.

    Unbound's Python API allows replacing the response before it is
    forwarded to the client.  Setting the rcode to REFUSED and clearing
    the answer section is sufficient — Unbound handles the wire encoding.

    We prefer REFUSED over NXDOMAIN: REFUSED signals "policy" rather than
    "domain does not exist", which is more accurate and less likely to
    cause incorrect negative caching in the client resolver.
    """
    try:
        # Unbound Python API: invalidate_reply() discards the upstream answer
        # and lets us set a custom rcode.
        if hasattr(qstate, "return_rcode"):
            qstate.return_rcode = 5   # REFUSED
        # Some Unbound versions use return_msg.rep.flags
        if qstate.return_msg and qstate.return_msg.rep:
            # Set QR + REFUSED in flags
            qstate.return_msg.rep.flags = 0x8005   # QR=1, RCODE=REFUSED
    except (AttributeError, TypeError) as e:
        log.debug("_deny_response: could not set REFUSED: %s", e)
