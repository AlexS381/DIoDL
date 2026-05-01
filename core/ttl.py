"""
DIoDL — core/ttl.py
TTL expiry management for pf table entries and cache eviction.

Responsibilities
----------------
1. Track when each pf table entry expires (based on DNS TTL at insertion).
2. Remove expired entries from the platform's pf tables via PlatformBase.
3. Trigger cache eviction in DiodlCache on the same sweep cycle.

Design
------
- One background thread, started once at DIoDL startup.
- Sweep interval is configurable; default 30 s.  This is a worst-case lag —
  entries are never *added* late, only removed slightly after their TTL.
  A 30-second lag on expiry is acceptable for IoT legitimation; it errs on
  the side of allowing a connection to continue rather than abruptly cutting
  it mid-session.
- Permanent entries (ttl=None, used for static whitelists) are registered
  but never expired.
- Thread is a daemon thread — it does not prevent clean process exit.
- stop() is idempotent and safe to call multiple times.

Registration model
------------------
  ttl_manager.register(entry)   → called by diodl.py after add_to_table()
  ttl_manager.unregister(ip, group) → called if an entry is manually removed

The TTL manager does not call add_to_table() — that is the caller's job.
It only calls remove_from_table() when an entry expires.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from platform.base import PlatformBase, TableEntry
    from core.cache import DiodlCache

log = logging.getLogger(__name__)

DEFAULT_SWEEP_INTERVAL = 30  # seconds


# ---------------------------------------------------------------------------
# Internal record
# ---------------------------------------------------------------------------

@dataclass
class _TrackedEntry:
    ip:         str
    group:      str
    port:       int
    protocol:   str
    ttl:        Optional[int]   # None = permanent
    deadline:   Optional[float]  # monotonic timestamp; None = permanent


# ---------------------------------------------------------------------------
# TtlManager
# ---------------------------------------------------------------------------

class TtlManager:
    """
    Background TTL expiry manager.

    Parameters
    ----------
    platform        : PlatformBase implementation (pf.py or future nftables.py)
    cache           : DiodlCache instance — evict_expired() called each sweep
    sweep_interval  : seconds between expiry sweeps (default: 30)
    """

    def __init__(
        self,
        platform:        "PlatformBase",
        cache:           "DiodlCache",
        sweep_interval:  int = DEFAULT_SWEEP_INTERVAL,
    ) -> None:
        self._platform       = platform
        self._cache          = cache
        self._sweep_interval = sweep_interval

        self._lock    = threading.Lock()
        self._entries: dict[tuple[str, str], _TrackedEntry] = {}  # (ip, group) → entry

        self._stop_event = threading.Event()
        self._thread:    Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the background sweep thread.  Safe to call once."""
        if self._thread is not None and self._thread.is_alive():
            log.warning("ttl: start() called but thread already running — ignored")
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="diodl-ttl-sweep",
            daemon=True,
        )
        self._thread.start()
        log.info(
            "ttl: sweep thread started (interval=%ss, tracking %d entries)",
            self._sweep_interval,
            len(self._entries),
        )

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the sweep thread to stop and wait for it to exit."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            if self._thread.is_alive():
                log.warning("ttl: sweep thread did not exit within %.1fs", timeout)
            else:
                log.info("ttl: sweep thread stopped")
        self._thread = None

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, entry: "TableEntry") -> None:
        """
        Track a pf table entry for TTL expiry.

        Permanent entries (ttl=None) are registered but never acted on.
        Registering the same (ip, group) twice replaces the previous record —
        this handles DNS re-resolution refreshing the TTL on a cached IP.
        """
        deadline: Optional[float]
        if entry.ttl is None:
            deadline = None
        else:
            # entry.inserted is time.monotonic() at insertion
            deadline = entry.inserted + entry.ttl

        tracked = _TrackedEntry(
            ip=entry.ip,
            group=entry.group,
            port=entry.port,
            protocol=entry.protocol,
            ttl=entry.ttl,
            deadline=deadline,
        )

        with self._lock:
            self._entries[(entry.ip, entry.group)] = tracked

        log.debug(
            "ttl.register: %s/%s (group=%s ttl=%s)",
            entry.ip, entry.port, entry.group,
            f"{entry.ttl}s" if entry.ttl is not None else "permanent",
        )

    def unregister(self, ip: str, group: str) -> None:
        """
        Remove a tracked entry without touching the pf table.

        Called when an entry is removed externally (manual override,
        group flush, etc.) so the TTL manager doesn't attempt a
        redundant remove_from_table() later.
        """
        with self._lock:
            removed = self._entries.pop((ip, group), None)
        if removed:
            log.debug("ttl.unregister: %s (group=%s)", ip, group)

    def registered_count(self) -> int:
        with self._lock:
            return len(self._entries)

    def pending_expirations(self) -> list[dict]:
        """
        Return a list of entries that will expire within the next sweep,
        sorted by deadline.  Permanent entries are excluded.
        Useful for the dashboard and for testing.
        """
        now = time.monotonic()
        with self._lock:
            items = [
                {
                    "ip":       e.ip,
                    "group":    e.group,
                    "port":     e.port,
                    "protocol": e.protocol,
                    "ttl":      e.ttl,
                    "remaining": max(0.0, e.deadline - now) if e.deadline else None,
                }
                for e in self._entries.values()
                if e.deadline is not None
            ]
        items.sort(key=lambda x: x["remaining"] or 0)
        return items

    # ------------------------------------------------------------------
    # Sweep logic
    # ------------------------------------------------------------------

    def _run(self) -> None:
        """Main loop of the background thread."""
        log.info("ttl: sweep thread running")
        while not self._stop_event.wait(timeout=self._sweep_interval):
            try:
                self._sweep()
            except Exception:
                # Never let an unhandled exception kill the sweep thread.
                log.exception("ttl: unhandled exception in sweep — continuing")
        # Final sweep on shutdown so entries don't linger if DIoDL restarts.
        try:
            self._sweep()
        except Exception:
            log.exception("ttl: exception during shutdown sweep — ignored")
        log.info("ttl: sweep thread exiting")

    def _sweep(self) -> None:
        """
        One expiry sweep:
          1. Find all entries whose deadline has passed.
          2. Remove them from the pf table via the platform layer.
          3. Unregister them from our tracking dict.
          4. Trigger cache eviction.
        """
        now = time.monotonic()
        expired: list[_TrackedEntry] = []

        with self._lock:
            for key, entry in list(self._entries.items()):
                if entry.deadline is not None and now >= entry.deadline:
                    expired.append(entry)
                    del self._entries[key]

        if expired:
            log.debug("ttl.sweep: %d entr%s expired", len(expired), "y" if len(expired) == 1 else "ies")

        for entry in expired:
            try:
                self._platform.remove_from_table(entry.ip, entry.group)
                log.info(
                    "ttl: expired — %s removed from group=%s (was port=%s/%s ttl=%ss)",
                    entry.ip, entry.group, entry.port, entry.protocol, entry.ttl,
                )
            except Exception as e:
                # Log but don't crash.  The entry is already removed from
                # our tracking dict; a stale pf table entry is less bad
                # than a crashed sweep thread.
                log.error(
                    "ttl: remove_from_table failed for %s group=%s: %s",
                    entry.ip, entry.group, e,
                )

        # Cache eviction runs every sweep regardless of pf table changes.
        evicted = self._cache.evict_expired()
        if any(evicted.values()):
            log.debug("ttl.sweep: cache evicted %s", evicted)

    # ------------------------------------------------------------------
    # Manual / immediate expiry (testing + admin override)
    # ------------------------------------------------------------------

    def expire_now(self, ip: str, group: str) -> bool:
        """
        Immediately expire a specific entry.

        Removes it from the pf table and from tracking.
        Returns True if the entry was found and expired, False if not tracked.
        """
        with self._lock:
            entry = self._entries.pop((ip, group), None)

        if entry is None:
            return False

        try:
            self._platform.remove_from_table(ip, group)
            log.info("ttl.expire_now: %s group=%s removed on demand", ip, group)
        except Exception as e:
            log.error("ttl.expire_now: remove_from_table failed for %s: %s", ip, e)

        return True

    def expire_group(self, group: str) -> int:
        """
        Immediately expire all entries in a group.

        Used when a group is reconfigured or deleted.
        Returns the number of entries expired.
        """
        to_expire: list[_TrackedEntry] = []

        with self._lock:
            for key in list(self._entries.keys()):
                if key[1] == group:
                    to_expire.append(self._entries.pop(key))

        if not to_expire:
            return 0

        for entry in to_expire:
            try:
                self._platform.remove_from_table(entry.ip, entry.group)
            except Exception as e:
                log.error(
                    "ttl.expire_group: remove_from_table failed for %s: %s",
                    entry.ip, e,
                )

        log.info("ttl.expire_group: %d entries expired for group=%s", len(to_expire), group)
        return len(to_expire)

    # ------------------------------------------------------------------
    # Reconciliation (startup)
    # ------------------------------------------------------------------

    def reconcile_with_platform(self, group: str) -> None:
        """
        Read the live pf table for group and unregister any entries that
        are no longer present (were removed externally while DIoDL was down).

        Called once per group at startup, after the thread is started.
        Entries in the pf table that are NOT in our tracking dict are left
        alone — they may be from a previous run with a still-valid TTL.
        The dashboard will surface them as stale entries without TTL info.
        """
        try:
            live_entries = self._platform.table_contents(group)
        except Exception as e:
            log.error("ttl.reconcile: table_contents failed for group=%s: %s", group, e)
            return

        live_ips = {e.ip for e in live_entries}

        with self._lock:
            tracked_keys = [k for k in self._entries if k[1] == group]
            for key in tracked_keys:
                if key[0] not in live_ips:
                    # Entry was removed externally (reboot, manual pfctl, etc.)
                    del self._entries[key]
                    log.info(
                        "ttl.reconcile: %s group=%s was absent from pf table — unregistered",
                        key[0], group,
                    )
