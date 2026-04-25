"""
NetGraph ARP Cache Reader

Reads the host operating system's ARP cache and returns a mapping of
IPv4 addresses to normalised MAC addresses.  Supports Linux, Windows, and
macOS with automatic platform detection.

No external dependencies — uses only Python standard library.
"""

from __future__ import annotations

import logging
import re
import subprocess
import sys
from typing import TypedDict

logger = logging.getLogger(__name__)

# MAC addresses to filter out (broadcast, unresolved, etc.)
_INVALID_MACS = frozenset({
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
})


class _ARPCache(TypedDict):
    ip: str
    mac: str


def _normalise_mac(raw_mac: str) -> str:
    """Convert a MAC string to lowercase colon-separated form."""
    return (
        raw_mac.strip()
        .lower()
        .replace("-", ":")
        .replace(".", ":")
    )


def _read_arp_linux() -> dict[str, str]:
    """Parse ``/proc/net/arp`` on Linux.

    Expected format (tab/space separated):
        IP address       HW type  Flags       HW address            Mask     Device
        192.168.1.1      0x1      0x2         aa:bb:cc:dd:ee:ff     *        eth0
    """
    result: dict[str, str] = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError as exc:
        logger.warning("Failed to read /proc/net/arp: %s", exc)
        return result

    # Skip the header line
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue

        ip = parts[0].strip()
        hw_type = parts[1].strip()
        flags_str = parts[2].strip()
        mac_raw = parts[3].strip()

        # Parse flags — first two hex chars are the value
        try:
            flags = int(flags_str, 16)
        except ValueError:
            continue

        # Skip incomplete entries (flag bit 0x02 not set)
        if (flags & 0x02) == 0:
            continue

        mac = _normalise_mac(mac_raw)
        if mac in _INVALID_MACS:
            continue

        result[ip] = mac

    return result


def _read_arp_windows() -> dict[str, str]:
    """Parse the output of ``arp -a`` on Windows.

    Expected format (whitespace separated):
        Internet Address      Physical Address      Type
          192.168.1.1         aa-bb-cc-dd-ee-ff     dynamic
    """
    result: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        logger.warning("Failed to run 'arp -a': %s", exc)
        return result

    # Regex: IPv4 address followed by MAC address (dashes or colons)
    pattern = re.compile(
        r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
        r"\s+"
        r"([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}"
        r"[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})",
    )

    for match in pattern.finditer(proc.stdout):
        ip = match.group(1)
        mac = _normalise_mac(match.group(2))
        if mac not in _INVALID_MACS:
            result[ip] = mac

    return result


def _read_arp_macos() -> dict[str, str]:
    """Parse the output of ``arp -an`` on macOS.

    Expected format:
        ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
    """
    result: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["arp", "-an"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        logger.warning("Failed to run 'arp -an': %s", exc)
        return result

    # Regex: parentheses around IP, "at" keyword, MAC address, "on" keyword
    pattern = re.compile(
        r"\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)"
        r"\s+at\s+"
        r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}"
        r":[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})",
    )

    for match in pattern.finditer(proc.stdout):
        ip = match.group(1)
        mac = _normalise_mac(match.group(2))
        if mac not in _INVALID_MACS:
            result[ip] = mac

    return result


def read_arp_table() -> dict[str, str]:
    """Read the host ARP cache and return a mapping of IPv4 → MAC.

    The function auto-detects the platform via ``sys.platform`` and
    dispatches to the appropriate parser.  On failure or on an unknown
    platform, an empty dictionary is returned and a warning is logged.

    Returns
    -------
    dict[str, str]
        Mapping from IPv4 address string to MAC address string (lowercase,
        colon-separated).  Unresolved or broadcast MACs are excluded.
    """
    platform = sys.platform

    try:
        if platform.startswith("linux"):
            return _read_arp_linux()
        elif platform == "win32":
            return _read_arp_windows()
        elif platform == "darwin":
            return _read_arp_macos()
        else:
            logger.warning("Unsupported platform for ARP reading: %s", platform)
            return {}
    except Exception as exc:
        logger.warning("Unexpected error reading ARP table: %s", exc)
        return {}
