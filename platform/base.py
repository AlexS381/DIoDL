"""
DIoDL — platform/base.py
PlatformBase: abstract interface for platform-specific operations.

Implementations:
  platform/pf.py       — FreeBSD / pf (pfSense, OPNsense)
  platform/nftables.py — Linux / nftables (OpenWrt) [planned]

All methods that touch the OS must go through this interface.
The core (legitimation, cache, ttl) never imports platform directly —
it receives a PlatformBase instance at init time.
"""

from __future__ import annotations

import abc
import dataclasses
from typing import Optional


# ---------------------------------------------------------------------------
# Data types shared across the interface
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class TableEntry:
    """One IP:port/proto rule active in a group table."""
    ip:       str
    group:    str
    port:     int
    protocol: str          # "tcp" | "udp" | "any"
    ttl:      Optional[int]  # seconds; None = permanent (static whitelist)
    inserted: float          # time.monotonic() at insertion


@dataclasses.dataclass(frozen=True)
class BlockLogEntry:
    """One entry from the firewall block log (hardcoded IP detection)."""
    timestamp:   float
    src_ip:      str
    src_mac:     Optional[str]
    dst_ip:      str
    dst_port:    Optional[int]
    protocol:    Optional[str]
    interface:   str


@dataclasses.dataclass(frozen=True)
class ArpEntry:
    ip:  str
    mac: str
    iface: str


@dataclasses.dataclass(frozen=True)
class DhcpLease:
    ip:       str
    mac:      str
    hostname: Optional[str]
    expires:  Optional[float]  # Unix timestamp; None = static


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class PlatformError(RuntimeError):
    """Raised when a platform operation fails hard."""


class PlatformDependencyError(PlatformError):
    """
    Raised during validate_dependencies() when a required component is
    absent or misconfigured.  Message must be actionable — DIoDL does not
    start in a partial or silent failure state.
    """


# ---------------------------------------------------------------------------
# PlatformBase
# ---------------------------------------------------------------------------

class PlatformBase(abc.ABC):
    """
    Abstract base for all platform implementations.

    Contract:
    - Every method is synchronous from the caller's perspective.
    - Implementations may use subprocess, sockets, or OS APIs internally.
    - No method generates DNS traffic or network queries of its own.
    - Failures raise PlatformError; missing dependencies raise
      PlatformDependencyError with a clear, actionable message.
    """

    # ------------------------------------------------------------------
    # Startup
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def validate_dependencies(self) -> None:
        """
        Check that all required OS components are present and functional.

        Must verify (at minimum):
          - firewall daemon is running
          - required kernel features / modules are loaded
          - DIoDL has the permissions it needs

        Raises PlatformDependencyError with a specific message for each
        missing or misconfigured dependency.  Does not raise if everything
        is fine.  Called once at startup; DIoDL will not start if this
        raises.
        """

    @abc.abstractmethod
    def ensure_base_rules(self, interfaces: list[str]) -> None:
        """
        Install or verify the static scaffold that DIoDL requires:
          - per-group persistent tables
          - pass list table + rule (must precede group rules)
          - default deny + log rule on each monitored interface

        Idempotent: safe to call on every startup.  Existing rules that
        already match are left untouched.  Rules that are missing are
        added.  Rules that conflict are reported via PlatformError.

        Parameters
        ----------
        interfaces : list of interface names as configured in pfSense
                     (e.g. ["VLAN_IOT", "OsvaldoNet"])
        """

    # ------------------------------------------------------------------
    # Table management
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def add_to_table(
        self,
        ip:       str,
        group:    str,
        port:     int,
        protocol: str,
        ttl:      Optional[int],
    ) -> TableEntry:
        """
        Add ip:port/protocol to the destination table for group.

        Table name convention: diodl_{group}_dst
        The entry is valid for ttl seconds.  ttl=None means permanent
        (static whitelist entries only).

        Port and protocol are required.  Wildcard port (0) is only
        accepted when called from the static whitelist path — the caller
        is responsible for this constraint.

        Returns the TableEntry that was inserted.
        Raises PlatformError if the underlying operation fails.
        """

    @abc.abstractmethod
    def remove_from_table(self, ip: str, group: str) -> None:
        """
        Remove ip from diodl_{group}_dst.

        Called by the TTL expiry path (core/ttl.py).
        No-op if the entry is not present — TTL expiry races are expected.
        Raises PlatformError on hard failure.
        """

    @abc.abstractmethod
    def flush_table(self, group: str) -> None:
        """
        Remove all entries from diodl_{group}_dst.

        Used during group reconfiguration and for testing.
        """

    @abc.abstractmethod
    def table_contents(self, group: str) -> list[TableEntry]:
        """
        Return the current contents of diodl_{group}_dst.

        Reads live state from the firewall, not from DIoDL's cache.
        Used for startup reconciliation and dashboard display.
        """

    @abc.abstractmethod
    def ip_in_table(self, ip: str, group: str) -> bool:
        """
        Return True if ip is currently in diodl_{group}_dst.

        Implementations should prefer an in-process cache over a live
        firewall query for performance.  The cache must be consistent
        with the firewall state (invalidated on remove/flush).
        """

    # ------------------------------------------------------------------
    # Pass list
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def passlist_add(self, ip: str) -> None:
        """Add ip to diodl_passlist table."""

    @abc.abstractmethod
    def passlist_remove(self, ip: str) -> None:
        """Remove ip from diodl_passlist table. No-op if not present."""

    @abc.abstractmethod
    def passlist_contents(self) -> list[str]:
        """Return current IPs in diodl_passlist."""

    # ------------------------------------------------------------------
    # Block log — hardcoded IP detection
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def read_block_log(
        self,
        interfaces: list[str],
        since:      Optional[float] = None,
    ) -> list[BlockLogEntry]:
        """
        Read firewall block log entries from the monitored interfaces.

        Parameters
        ----------
        interfaces : limit results to these interface names
        since      : Unix timestamp; only return entries after this time.
                     None = return all available entries.

        Returns entries in chronological order (oldest first).
        Does not generate any network traffic.  Reads from the OS log
        facility only.

        This is the sole input path for hardcoded IP detection.
        """

    # ------------------------------------------------------------------
    # ARP / DHCP — device identification
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def arp_table(self, interface: Optional[str] = None) -> list[ArpEntry]:
        """
        Return current ARP table entries.

        Parameters
        ----------
        interface : limit to entries on this interface; None = all.

        Reads from the OS ARP cache.  No packets are sent.
        """

    @abc.abstractmethod
    def dhcp_leases(self) -> list[DhcpLease]:
        """
        Return current DHCP leases (including static mappings).

        Source is the DHCP server lease file — no network queries.
        """

    @abc.abstractmethod
    def mac_for_ip(self, ip: str) -> Optional[str]:
        """
        Return the MAC address for ip, consulting ARP and DHCP.

        Returns None if the mapping is not currently known.
        Does not send ARP requests.
        """

    # ------------------------------------------------------------------
    # IPv6 state
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def ipv6_enabled(self) -> bool:
        """
        Return True if IPv6 is enabled at the platform level.

        On pfSense this reads the system configuration; the result
        determines whether the IPv6 toggle in DIoDL's UI is available
        or greyed out.
        """

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def platform_name(self) -> str:
        """Human-readable platform identifier, e.g. 'FreeBSD/pf (pfSense 2.7)'."""

    @abc.abstractmethod
    def firewall_status(self) -> dict:
        """
        Return a dict with basic firewall health information suitable for
        the startup validation report and dashboard.

        Minimum keys: {"running": bool, "rules": int, "tables": int}
        Implementations may add platform-specific keys.
        """
