"""
DIoDL — core/cache.py
In-process cache for all data DIoDL derives from existing sources.

Design constraints
------------------
- Zero network traffic.  Nothing in this module performs DNS lookups,
  ARP requests, or any outbound query.  Data enters the cache only via
  explicit set() calls from the caller (diodl.py, platform layer).
- Cache-first on every hot-path query.  A miss is a signal to the caller
  to fetch once from the appropriate source, then populate the cache.
- TTL-aware but not TTL-enforcing.  Expiry is checked at read time
  (lazy eviction).  Active eviction is the responsibility of core/ttl.py,
  which calls evict() periodically.
- Thread-safe for the Unbound Python module context: Unbound may call
  the module from multiple threads.  A single RLock guards all mutations.

Cache namespaces
----------------
  ptr       — IP → hostname (PTR record)   — keyed by dst IP string
  oui       — OUI prefix → group/brand     — keyed by "aa:bb:cc" (3 octets)
  resolved  — (domain, group) → set[IP]    — keyed by (domain, group) tuple
  dhcp      — IP → (hostname, expires_ts)  — keyed by IP string

Each namespace has its own TTL policy.  The OUI namespace is permanent
(static database, never expires).  The others respect the TTL supplied at
insertion time.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional, Set, Tuple

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Internal entry types
# ---------------------------------------------------------------------------

@dataclass
class _Entry:
    value:    object
    inserted: float          # time.monotonic()
    ttl:      Optional[int]  # seconds; None = permanent

    def expired(self) -> bool:
        if self.ttl is None:
            return False
        return (time.monotonic() - self.inserted) >= self.ttl

    def remaining(self) -> Optional[float]:
        """Seconds until expiry, or None if permanent."""
        if self.ttl is None:
            return None
        elapsed = time.monotonic() - self.inserted
        return max(0.0, self.ttl - elapsed)


# ---------------------------------------------------------------------------
# DiodlCache
# ---------------------------------------------------------------------------

class DiodlCache:
    """
    Central in-process cache for DIoDL.

    All public methods are thread-safe.

    Parameters
    ----------
    default_ptr_ttl   : seconds — TTL for PTR entries when not supplied by
                        the DNS response (fallback).  Default: 3600 (1 h).
    default_dhcp_ttl  : seconds — TTL for DHCP hostname entries.
                        Default: 300 (5 min); DHCP leases change slowly but
                        we don't want stale hostnames in the dashboard forever.
    """

    def __init__(
        self,
        default_ptr_ttl:  int = 3600,
        default_dhcp_ttl: int = 300,
    ) -> None:
        self._default_ptr_ttl  = default_ptr_ttl
        self._default_dhcp_ttl = default_dhcp_ttl
        self._lock             = threading.RLock()

        # {ip: _Entry(value=hostname_str)}
        self._ptr:      dict[str, _Entry] = {}
        # {oui_prefix: _Entry(value=group_str, ttl=None)}
        self._oui:      dict[str, _Entry] = {}
        # {(domain, group): _Entry(value=frozenset[str])}
        self._resolved: dict[Tuple[str, str], _Entry] = {}
        # {ip: _Entry(value=(hostname|None, expires_ts|None))}
        self._dhcp:     dict[str, _Entry] = {}

    # ------------------------------------------------------------------
    # PTR cache
    # ------------------------------------------------------------------

    def set_ptr(self, ip: str, hostname: Optional[str], ttl: Optional[int] = None) -> None:
        """
        Store a PTR result for ip.

        hostname=None is a valid cached result (NXDOMAIN / no PTR) — we
        cache the absence so we don't look up the same IP repeatedly.

        ttl : seconds until this entry expires.  None → use default_ptr_ttl.
        """
        effective_ttl = ttl if ttl is not None else self._default_ptr_ttl
        with self._lock:
            self._ptr[ip] = _Entry(
                value=hostname,
                inserted=time.monotonic(),
                ttl=effective_ttl,
            )
        log.debug("cache.ptr set: %s → %s (ttl=%ss)", ip, hostname, effective_ttl)

    def get_ptr(self, ip: str) -> Tuple[bool, Optional[str]]:
        """
        Look up a PTR entry.

        Returns (hit, hostname).
          hit=True, hostname=str   — cached positive result
          hit=True, hostname=None  — cached negative result (no PTR)
          hit=False, hostname=None — cache miss; caller must perform lookup
        """
        with self._lock:
            entry = self._ptr.get(ip)
            if entry is None:
                return False, None
            if entry.expired():
                del self._ptr[ip]
                return False, None
            return True, entry.value  # type: ignore[return-value]

    def ptr_remaining(self, ip: str) -> Optional[float]:
        """Seconds until PTR entry expires, or None if not cached / permanent."""
        with self._lock:
            entry = self._ptr.get(ip)
            if entry is None or entry.expired():
                return None
            return entry.remaining()

    # ------------------------------------------------------------------
    # OUI cache  (permanent — static database)
    # ------------------------------------------------------------------

    def set_oui(self, prefix: str, group: str) -> None:
        """
        Store OUI prefix → group mapping.  Entry is permanent (ttl=None).

        prefix : "aa:bb:cc" (first 3 octets, lowercase, colon-separated)
        group  : brand/group name as used in pf table names
        """
        key = prefix.lower()
        with self._lock:
            self._oui[key] = _Entry(value=group, inserted=time.monotonic(), ttl=None)
        log.debug("cache.oui set: %s → %s (permanent)", key, group)

    def get_oui(self, mac: str) -> Optional[str]:
        """
        Look up the group for a MAC address.

        mac : full MAC string in any colon-separated format ("AA:BB:CC:DD:EE:FF")
        Returns group name, or None if not in cache.

        OUI entries never expire; a miss means the OUI is genuinely unknown.
        """
        prefix = ":".join(mac.lower().split(":")[:3])
        with self._lock:
            entry = self._oui.get(prefix)
            if entry is None:
                return None
            return entry.value  # type: ignore[return-value]

    def oui_count(self) -> int:
        with self._lock:
            return len(self._oui)

    # ------------------------------------------------------------------
    # Resolved IP cache
    # ------------------------------------------------------------------

    def set_resolved(
        self,
        domain: str,
        group:  str,
        ips:    Set[str],
        ttl:    int,
    ) -> None:
        """
        Store the set of IPs resolved for domain within group context.

        ttl : DNS TTL from the response (seconds).  This is the authoritative
              TTL — we do not override it with a default.
        """
        key = (domain.lower(), group)
        with self._lock:
            self._resolved[key] = _Entry(
                value=frozenset(ips),
                inserted=time.monotonic(),
                ttl=ttl,
            )
        log.debug(
            "cache.resolved set: %s [%s] → %s IPs (ttl=%ss)",
            domain, group, len(ips), ttl,
        )

    def get_resolved(self, domain: str, group: str) -> Tuple[bool, Optional[frozenset]]:
        """
        Look up resolved IPs for (domain, group).

        Returns (hit, frozenset[str]) or (False, None) on miss/expiry.
        """
        key = (domain.lower(), group)
        with self._lock:
            entry = self._resolved.get(key)
            if entry is None:
                return False, None
            if entry.expired():
                del self._resolved[key]
                return False, None
            return True, entry.value  # type: ignore[return-value]

    def resolved_remaining(self, domain: str, group: str) -> Optional[float]:
        """Seconds until resolved entry expires, or None."""
        key = (domain.lower(), group)
        with self._lock:
            entry = self._resolved.get(key)
            if entry is None or entry.expired():
                return None
            return entry.remaining()

    # ------------------------------------------------------------------
    # DHCP hostname cache
    # ------------------------------------------------------------------

    def set_dhcp(
        self,
        ip:       str,
        hostname: Optional[str],
        expires:  Optional[float] = None,
        ttl:      Optional[int]   = None,
    ) -> None:
        """
        Cache a DHCP hostname for ip.

        expires : Unix timestamp when the DHCP lease expires (optional).
                  Used only for informational display in the dashboard.
        ttl     : seconds until this cache entry is refreshed.
                  None → use default_dhcp_ttl.
        """
        effective_ttl = ttl if ttl is not None else self._default_dhcp_ttl
        with self._lock:
            self._dhcp[ip] = _Entry(
                value=(hostname, expires),
                inserted=time.monotonic(),
                ttl=effective_ttl,
            )
        log.debug("cache.dhcp set: %s → %s (ttl=%ss)", ip, hostname, effective_ttl)

    def get_dhcp(self, ip: str) -> Tuple[bool, Optional[str], Optional[float]]:
        """
        Look up DHCP hostname and lease expiry for ip.

        Returns (hit, hostname, lease_expires_ts).
        hostname may be None even on a hit (device had no hostname in lease).
        """
        with self._lock:
            entry = self._dhcp.get(ip)
            if entry is None:
                return False, None, None
            if entry.expired():
                del self._dhcp[ip]
                return False, None, None
            hostname, expires = entry.value  # type: ignore[misc]
            return True, hostname, expires

    # ------------------------------------------------------------------
    # Bulk eviction  (called by core/ttl.py)
    # ------------------------------------------------------------------

    def evict_expired(self) -> dict[str, int]:
        """
        Remove all expired entries from all namespaces.

        Returns a dict with counts of evicted entries per namespace,
        useful for debug logging.  OUI entries are permanent and never
        evicted.
        """
        evicted: dict[str, int] = {"ptr": 0, "resolved": 0, "dhcp": 0}

        with self._lock:
            for key in [k for k, v in self._ptr.items() if v.expired()]:
                del self._ptr[key]
                evicted["ptr"] += 1

            for key in [k for k, v in self._resolved.items() if v.expired()]:
                del self._resolved[key]
                evicted["resolved"] += 1

            for key in [k for k, v in self._dhcp.items() if v.expired()]:
                del self._dhcp[key]
                evicted["dhcp"] += 1

        if any(evicted.values()):
            log.debug("cache.evict: %s", evicted)

        return evicted

    # ------------------------------------------------------------------
    # Diagnostics / stats
    # ------------------------------------------------------------------

    def stats(self) -> dict:
        """
        Return a snapshot of cache sizes and approximate memory usage.
        Intended for the dashboard health view and for debug logging.
        """
        with self._lock:
            return {
                "ptr":      len(self._ptr),
                "oui":      len(self._oui),
                "resolved": len(self._resolved),
                "dhcp":     len(self._dhcp),
            }

    def dump_ptr(self) -> list[dict]:
        """Return all PTR entries as a list of dicts (debug / dashboard)."""
        with self._lock:
            return [
                {
                    "ip":        ip,
                    "hostname":  e.value,
                    "remaining": e.remaining(),
                }
                for ip, e in self._ptr.items()
                if not e.expired()
            ]

    def dump_resolved(self) -> list[dict]:
        """Return all resolved entries (debug / dashboard)."""
        with self._lock:
            return [
                {
                    "domain":    domain,
                    "group":     group,
                    "ips":       sorted(e.value),  # type: ignore[arg-type]
                    "remaining": e.remaining(),
                }
                for (domain, group), e in self._resolved.items()
                if not e.expired()
            ]
