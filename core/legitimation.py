"""
DIoDL — core/legitimation.py
Legitimation policy engine.

Responsibilities
----------------
Decide whether a DNS query from a group is legitimate, and if so,
what port/protocol pair to open.

Three legitimation sources, evaluated in order:
  1. Manual override  — administrator-defined allow/deny, always wins
  2. Vendor list      — plain-text file per group, one entry per line
  3. Behavioral consensus — domain contacted by ≥ threshold% of group devices

All three sources are consulted via LegitimationPolicy, the single
entry point called by diodl.py for every intercepted DNS query.

Design constraints
------------------
- No network traffic.  File reads only; no DNS, no HTTP.
- No platform dependency.  This module never imports platform/.
- Thread-safe.  Unbound may call from multiple threads.
- Fail loud on invalid list files.  A malformed entry is logged and
  skipped — one bad line does not silently discard the rest of the list.
- List files are loaded once at startup and reloaded on SIGHUP
  (reload() is idempotent and thread-safe).

List file format
----------------
  # comment line
  api.meross.com       tcp/443
  mqtt.meross.com      tcp/8883
  time.cloudflare.com  udp/123
  *.cdn.example.com    tcp/443   # wildcard prefix supported

  Domain match is exact unless the entry starts with '*.', in which
  case the suffix (everything after '*.' ) must match the query domain
  as a suffix at a label boundary.

  Protocol must be 'tcp', 'udp', or 'any'.
  Port must be 1–65535.  Port 0 is not valid in list files (use 'any/0'
  only for static whitelist entries, which go through platform/ not here).

Behavioral consensus
--------------------
  LegitimationPolicy tracks, per group, which device MACs have queried
  each domain.  When the fraction of active devices in the group that
  have queried a domain reaches the consensus_threshold, the domain is
  added to the in-memory consensus baseline for that group.

  "Active devices" = devices seen in the group within the observation
  window (default: 24 h).  A device that has never been seen is not
  counted in the denominator.

  Consensus data is volatile — it is rebuilt from observed queries
  between restarts.  It does not persist to disk in v0.1.

Manual overrides
----------------
  Overrides are stored in a dict keyed by (group, domain).  Value is
  OverrideAction.ALLOW or OverrideAction.DENY.  DENY wins over everything,
  including the vendor list.  ALLOW wins over a list miss.

  Overrides have no port/protocol constraint.  An ALLOW override opens
  tcp/443 + udp/443 by convention (the caller may extend this).
  A DENY override blocks regardless of other sources.
"""

from __future__ import annotations

import enum
import fnmatch
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------

class LegitimationResult(enum.Enum):
    ALLOW   = "allow"
    DENY    = "deny"


class OverrideAction(enum.Enum):
    ALLOW = "allow"
    DENY  = "deny"


@dataclass(frozen=True)
class PolicyEntry:
    """One legitimated (domain, port, protocol) triple from a vendor list."""
    domain:   str            # exact or wildcard ("*.example.com")
    port:     int            # 1–65535
    protocol: str            # "tcp" | "udp" | "any"
    wildcard: bool = False   # True when domain starts with "*."


@dataclass(frozen=True)
class LegitimationDecision:
    """
    The outcome of a single legitimation check.

    result     : ALLOW or DENY
    port       : port to open (0 = any — only from manual ALLOW overrides)
    protocol   : protocol to open
    source     : "override_allow" | "override_deny" | "vendor_list" |
                 "consensus" | "default_deny"
    entry      : matched PolicyEntry if source is vendor_list, else None
    """
    result:   LegitimationResult
    port:     int
    protocol: str
    source:   str
    entry:    Optional[PolicyEntry] = None


# Convenience singletons for the two denial outcomes
_DENY_OVERRIDE     = LegitimationDecision(LegitimationResult.DENY, 0, "any", "override_deny")
_DENY_DEFAULT      = LegitimationDecision(LegitimationResult.DENY, 0, "any", "default_deny")
_ALLOW_OVERRIDE    = LegitimationDecision(LegitimationResult.ALLOW, 443, "tcp", "override_allow")


# ---------------------------------------------------------------------------
# List file parsing
# ---------------------------------------------------------------------------

_ENTRY_RE = re.compile(
    r"^(?P<domain>[^\s#]+)\s+(?P<proto>tcp|udp|any)/(?P<port>\d+)\s*(?:#.*)?$",
    re.IGNORECASE,
)


def _parse_list_file(path: str) -> List[PolicyEntry]:
    """
    Parse a vendor legitimation list file.

    Returns a list of PolicyEntry objects.  Malformed lines are logged
    and skipped — the file is never silently ignored as a whole.

    Raises FileNotFoundError if path does not exist (caller decides
    whether this is fatal — for the quarantine group it is not).
    """
    entries: List[PolicyEntry] = []
    errors:  int = 0

    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            m = _ENTRY_RE.match(line)
            if not m:
                log.warning(
                    "%s:%d: malformed entry (skipped): %r — "
                    "expected 'domain proto/port'",
                    path, lineno, line,
                )
                errors += 1
                continue

            domain   = m.group("domain").lower()
            protocol = m.group("proto").lower()
            port     = int(m.group("port"))

            if port < 1 or port > 65535:
                log.warning(
                    "%s:%d: invalid port %d (skipped) — must be 1–65535",
                    path, lineno, port,
                )
                errors += 1
                continue

            wildcard = domain.startswith("*.")
            if wildcard:
                suffix = domain[2:]   # "*.cdn.example.com" → "cdn.example.com"
                if not suffix or "." not in suffix:
                    log.warning(
                        "%s:%d: invalid wildcard domain %r (skipped)",
                        path, lineno, domain,
                    )
                    errors += 1
                    continue

            entries.append(PolicyEntry(
                domain=domain,
                port=port,
                protocol=protocol,
                wildcard=wildcard,
            ))

    if errors:
        log.warning(
            "%s: loaded with %d malformed line(s) — fix the list file",
            path, errors,
        )

    log.info(
        "legitimation: loaded %d entries from %s",
        len(entries), os.path.basename(path),
    )
    return entries


def _domain_matches(query: str, entry: PolicyEntry) -> bool:
    """
    Return True if query matches the policy entry's domain.

    Exact match:    "api.meross.com" matches "api.meross.com"
    Wildcard match: "*.cdn.example.com" matches "foo.cdn.example.com"
                    but NOT "cdn.example.com" itself (label boundary).
    """
    q = query.lower()
    d = entry.domain

    if not entry.wildcard:
        return q == d

    # "*.cdn.example.com" — suffix after "*." must match at label boundary
    suffix = d[2:]   # "cdn.example.com"
    if q == suffix:
        # Wildcard does not match the suffix itself
        return False
    return q.endswith("." + suffix)


# ---------------------------------------------------------------------------
# Behavioral consensus tracker
# ---------------------------------------------------------------------------

class ConsensusTracker:
    """
    Tracks DNS query observations per group to derive baseline-legitimate
    domains via behavioral consensus.

    Parameters
    ----------
    threshold            : fraction of active devices required (default 0.80)
    device_window        : seconds a device is considered "active" after
                           its last observed query (default 86400 = 24 h)
    min_device_count     : minimum devices that must be active before
                           consensus can trigger.  Prevents a single device
                           from self-legitimating at 100%.  Default: 3.
    """

    def __init__(
        self,
        threshold:        float = 0.80,
        device_window:    int   = 86400,
        min_device_count: int   = 3,
    ) -> None:
        if not 0.0 < threshold <= 1.0:
            raise ValueError(f"threshold must be in (0, 1], got {threshold}")

        self._threshold        = threshold
        self._device_window    = device_window
        self._min_device_count = min_device_count
        self._lock             = threading.Lock()

        # {group: {domain: set[mac]}}
        self._queries: Dict[str, Dict[str, Set[str]]] = {}
        # {group: {mac: last_seen_monotonic}}
        self._devices: Dict[str, Dict[str, float]]    = {}

    def observe(self, group: str, domain: str, mac: str) -> None:
        """
        Record that mac (in group) queried domain.

        Called by diodl.py after OUI → group resolution, before the
        legitimation check, so consensus data is always up to date.
        """
        now = time.monotonic()
        domain = domain.lower()

        with self._lock:
            # Update device last-seen
            if group not in self._devices:
                self._devices[group] = {}
            self._devices[group][mac] = now

            # Record domain query
            if group not in self._queries:
                self._queries[group] = {}
            if domain not in self._queries[group]:
                self._queries[group][domain] = set()
            self._queries[group][domain].add(mac)

    def is_consensus(self, group: str, domain: str) -> bool:
        """
        Return True if domain has been queried by ≥ threshold fraction of
        currently active devices in group, and active device count ≥
        min_device_count.
        """
        domain = domain.lower()
        now    = time.monotonic()
        cutoff = now - self._device_window

        with self._lock:
            device_map = self._devices.get(group, {})
            active_macs = {
                mac for mac, last in device_map.items()
                if last >= cutoff
            }
            n_active = len(active_macs)

            if n_active < self._min_device_count:
                return False

            queriers = self._queries.get(group, {}).get(domain, set())
            # Intersect with currently active devices
            active_queriers = queriers & active_macs
            fraction = len(active_queriers) / n_active

        result = fraction >= self._threshold
        if result:
            log.debug(
                "consensus: %s/%s — %.0f%% of %d active devices queried (≥%.0f%%)",
                group, domain, fraction * 100, n_active, self._threshold * 100,
            )
        return result

    def group_stats(self, group: str) -> dict:
        """Return debug/dashboard stats for a group."""
        now    = time.monotonic()
        cutoff = now - self._device_window

        with self._lock:
            device_map  = self._devices.get(group, {})
            active_count = sum(1 for t in device_map.values() if t >= cutoff)
            domain_count = len(self._queries.get(group, {}))

        return {
            "group":          group,
            "active_devices": active_count,
            "domains_seen":   domain_count,
            "threshold":      self._threshold,
            "min_devices":    self._min_device_count,
        }

    def consensus_domains(self, group: str) -> List[str]:
        """
        Return all domains currently at or above consensus threshold for group.
        Useful for the dashboard and for learning-mode candidate list export.
        """
        now    = time.monotonic()
        cutoff = now - self._device_window

        with self._lock:
            device_map  = self._devices.get(group, {})
            active_macs = {mac for mac, t in device_map.items() if t >= cutoff}
            n_active    = len(active_macs)

            if n_active < self._min_device_count:
                return []

            result = []
            for domain, queriers in self._queries.get(group, {}).items():
                active_q = queriers & active_macs
                if len(active_q) / n_active >= self._threshold:
                    result.append(domain)

        return sorted(result)


# ---------------------------------------------------------------------------
# Manual override store
# ---------------------------------------------------------------------------

class OverrideStore:
    """
    Thread-safe store for administrator manual overrides.

    Overrides are keyed by (group, domain).  Domain is exact — wildcards
    are not supported in overrides (use the vendor list for those).

    DENY always wins over ALLOW if both are present for the same key
    (shouldn't happen, but the API allows replacing an existing override,
    so the last write wins).
    """

    def __init__(self) -> None:
        self._lock:      threading.Lock                            = threading.Lock()
        self._overrides: Dict[Tuple[str, str], OverrideAction]    = {}

    def set(self, group: str, domain: str, action: OverrideAction) -> None:
        """Add or replace an override for (group, domain)."""
        key = (group, domain.lower())
        with self._lock:
            self._overrides[key] = action
        log.info(
            "override: %s/%s → %s",
            group, domain, action.value,
        )

    def remove(self, group: str, domain: str) -> bool:
        """Remove an override.  Returns True if it existed."""
        key = (group, domain.lower())
        with self._lock:
            existed = key in self._overrides
            self._overrides.pop(key, None)
        if existed:
            log.info("override: %s/%s removed", group, domain)
        return existed

    def get(self, group: str, domain: str) -> Optional[OverrideAction]:
        """Return the override action for (group, domain), or None."""
        key = (group, domain.lower())
        with self._lock:
            return self._overrides.get(key)

    def all_overrides(self) -> List[Tuple[str, str, OverrideAction]]:
        """Return a snapshot of all overrides (for dashboard display)."""
        with self._lock:
            return [
                (g, d, a)
                for (g, d), a in self._overrides.items()
            ]


# ---------------------------------------------------------------------------
# LegitimationPolicy — main entry point
# ---------------------------------------------------------------------------

class LegitimationPolicy:
    """
    Central legitimation policy engine.

    Parameters
    ----------
    list_dir          : directory containing per-group list files
                        (e.g. /usr/local/etc/diodl/lists/)
                        Files named <group>.txt.
    consensus         : ConsensusTracker instance (shared with diodl.py)
    overrides         : OverrideStore instance (shared with dashboard)
    quarantine_policy : what to do for the quarantine group.
                        "block"    — deny all (default).
                        "learning" — allow all, no pf rule, observation only.
                        (In learning mode diodl.py must not add pf rules.)
    """

    QUARANTINE_GROUP = "quarantine"

    def __init__(
        self,
        list_dir:          str,
        consensus:         ConsensusTracker,
        overrides:         OverrideStore,
        quarantine_policy: str = "block",
    ) -> None:
        if quarantine_policy not in ("block", "learning"):
            raise ValueError(
                f"quarantine_policy must be 'block' or 'learning', "
                f"got {quarantine_policy!r}"
            )

        self._list_dir          = list_dir
        self._consensus         = consensus
        self._overrides         = overrides
        self._quarantine_policy = quarantine_policy
        self._lock              = threading.RLock()

        # {group: [PolicyEntry, ...]}
        self._lists: Dict[str, List[PolicyEntry]] = {}

        self._load_all_lists()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check(
        self,
        group:  str,
        domain: str,
        mac:    str,
    ) -> LegitimationDecision:
        """
        Evaluate whether group/domain is legitimate.

        Must be called for every DNS query intercepted by diodl.py,
        after OUI → group resolution and after consensus.observe().

        Parameters
        ----------
        group  : group name (brand, manual, or "quarantine")
        domain : query name, e.g. "api.meross.com" (no trailing dot)
        mac    : source device MAC address (used only for logging)

        Returns a LegitimationDecision with result ALLOW or DENY and
        the port/protocol to open (on ALLOW) or why it was denied.

        Evaluation order:
          1. Manual override DENY  → _DENY_OVERRIDE
          2. Quarantine group      → block or learning allow
          3. Manual override ALLOW → _ALLOW_OVERRIDE (port 443/tcp)
          4. Vendor list match     → first matching PolicyEntry
          5. Behavioral consensus  → allow with port 443/tcp
          6. Default deny          → _DENY_DEFAULT
        """
        domain = domain.lower().rstrip(".")

        # 1. Manual override DENY — always wins
        override = self._overrides.get(group, domain)
        if override is OverrideAction.DENY:
            log.info(
                "legitimation: DENY override — %s/%s [mac=%s]",
                group, domain, mac,
            )
            return _DENY_OVERRIDE

        # 2. Quarantine group
        if group == self.QUARANTINE_GROUP:
            if self._quarantine_policy == "learning":
                log.debug(
                    "legitimation: quarantine/learning — %s [mac=%s]",
                    domain, mac,
                )
                return LegitimationDecision(
                    result=LegitimationResult.ALLOW,
                    port=443,
                    protocol="tcp",
                    source="quarantine_learning",
                )
            else:
                log.info(
                    "legitimation: quarantine/block — %s [mac=%s]",
                    domain, mac,
                )
                return LegitimationDecision(
                    result=LegitimationResult.DENY,
                    port=0,
                    protocol="any",
                    source="quarantine_block",
                )

        # 3. Manual override ALLOW
        if override is OverrideAction.ALLOW:
            log.info(
                "legitimation: ALLOW override — %s/%s [mac=%s]",
                group, domain, mac,
            )
            return _ALLOW_OVERRIDE

        # 4. Vendor list
        match = self._list_match(group, domain)
        if match is not None:
            log.debug(
                "legitimation: vendor list match — %s/%s %s/%d [mac=%s]",
                group, domain, match.protocol, match.port, mac,
            )
            return LegitimationDecision(
                result=LegitimationResult.ALLOW,
                port=match.port,
                protocol=match.protocol,
                source="vendor_list",
                entry=match,
            )

        # 5. Behavioral consensus
        if self._consensus.is_consensus(group, domain):
            log.info(
                "legitimation: consensus allow — %s/%s [mac=%s]",
                group, domain, mac,
            )
            return LegitimationDecision(
                result=LegitimationResult.ALLOW,
                port=443,
                protocol="tcp",
                source="consensus",
            )

        # 6. Default deny
        log.info(
            "legitimation: default deny — %s/%s [mac=%s]",
            group, domain, mac,
        )
        return _DENY_DEFAULT

    def reload(self) -> None:
        """
        Reload all vendor list files from disk.

        Thread-safe.  Called on SIGHUP or from the dashboard.
        Lists that fail to load are replaced with an empty list and
        logged — DIoDL continues running with whatever it can load.
        """
        log.info("legitimation: reloading all lists from %s", self._list_dir)
        self._load_all_lists()

    def reload_group(self, group: str) -> None:
        """Reload the vendor list for a single group."""
        self._load_group_list(group)

    def loaded_groups(self) -> List[str]:
        """Return names of all groups with a loaded vendor list."""
        with self._lock:
            return list(self._lists.keys())

    def list_entries(self, group: str) -> List[PolicyEntry]:
        """Return a copy of the loaded policy entries for group."""
        with self._lock:
            return list(self._lists.get(group, []))

    def list_file_path(self, group: str) -> str:
        """Return the expected path of the list file for group."""
        return os.path.join(self._list_dir, f"{group}.txt")

    # ------------------------------------------------------------------
    # List loading (internal)
    # ------------------------------------------------------------------

    def _load_all_lists(self) -> None:
        """
        Scan list_dir and load all *.txt files.

        File stem → group name.  Non-.txt files are ignored.
        Missing or unreadable files are logged and skipped.
        """
        new_lists: Dict[str, List[PolicyEntry]] = {}

        if not os.path.isdir(self._list_dir):
            log.warning(
                "legitimation: list directory not found: %s — "
                "no vendor lists loaded.  Create the directory and add "
                "<group>.txt files.",
                self._list_dir,
            )
        else:
            try:
                filenames = os.listdir(self._list_dir)
            except OSError as e:
                log.error("legitimation: cannot read list directory %s: %s", self._list_dir, e)
                filenames = []

            for fname in sorted(filenames):
                if not fname.endswith(".txt"):
                    continue
                group = fname[:-4]   # strip ".txt"
                if not group:
                    continue
                path = os.path.join(self._list_dir, fname)
                entries = self._try_load_file(path)
                new_lists[group] = entries

        with self._lock:
            self._lists = new_lists

        log.info(
            "legitimation: loaded %d group(s): %s",
            len(new_lists),
            ", ".join(sorted(new_lists)) or "(none)",
        )

    def _load_group_list(self, group: str) -> None:
        path    = self.list_file_path(group)
        entries = self._try_load_file(path)
        with self._lock:
            self._lists[group] = entries

    def _try_load_file(self, path: str) -> List[PolicyEntry]:
        """Load a list file, returning [] on any error (logged)."""
        try:
            return _parse_list_file(path)
        except FileNotFoundError:
            log.warning(
                "legitimation: list file not found: %s — group will have no vendor entries",
                path,
            )
            return []
        except OSError as e:
            log.error("legitimation: cannot read %s: %s", path, e)
            return []

    def _list_match(self, group: str, domain: str) -> Optional[PolicyEntry]:
        """
        Return the first PolicyEntry in group's list that matches domain,
        or None if no match.

        Exact entries are checked before wildcard entries within the list
        (file order is preserved; callers should put exact entries first).
        """
        with self._lock:
            entries = self._lists.get(group, [])

        for entry in entries:
            if _domain_matches(domain, entry):
                return entry

        return None
