"""
NetGraph Network Scanner

Provides threaded TCP connect scanning and local interface detection.

Uses **psutil** for interface enumeration and Python stdlib ``socket`` /
``threading`` for the actual scan.  Results are communicated via callbacks
so the caller (typically the FastAPI server) can maintain shared state.
"""

from __future__ import annotations

import errno
import http.client
import ipaddress
import logging
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import urlparse

import psutil

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

# Expanded port list — covers routers, IoT, printers, dev machines, smart TVs
TARGET_PORTS: list[int] = [
    21,     # FTP
    22,     # SSH
    23,     # Telnet
    53,     # DNS
    80,     # HTTP
    88,     # Kerberos
    135,    # Windows RPC
    139,    # NetBIOS
    443,    # HTTPS
    445,    # SMB
    993,    # IMAPS
    995,    # POP3S
    1433,   # MSSQL
    1900,   # UPnP / SSDP
    2049,   # NFS
    3306,   # MySQL
    3389,   # RDP
    5353,   # mDNS
    5432,   # PostgreSQL
    5900,   # VNC
    6379,   # Redis
    8006,   # Proxmox
    8080,   # Alternate HTTP
    8443,   # Alternate HTTPS
    8530,   # WSUS
    9100,   # JetDirect (printers)
    27017,  # MongoDB
    11211,  # Memcached
]

DEFAULT_TIMEOUT: float = 0.4

MAX_THREADS: int = 100

MIN_PREFIX_LEN: int = 24

# Ports that typically serve HTTP — used for service fingerprinting
HTTP_PORTS: set[int] = {80, 443, 8080, 8443, 8006, 8000, 8888, 3000, 5000, 9000}

# ---------------------------------------------------------------------------
# Virtual / VPN / loopback interface prefixes
# ---------------------------------------------------------------------------

VIRTUAL_PREFIXES: list[str] = [
    "docker",
    "br-",
    "veth",
    "virbr",
    "VMnet",
    "vEthernet",
    "VirtualBox",
    "VBoxNet",
    "tailscale",
    "zt",
    "wg",
]

VPN_PREFIXES: list[str] = ["tun", "tap", "ppp", "utun"]

LOOPBACK_NAMES: list[str] = ["lo", "loopback"]

# Loopback IP ranges that should never be scanned
LOOPBACK_NETWORKS: list[str] = ["127.0.0.0/8", "::1/128"]

# ---------------------------------------------------------------------------
# Cross-platform ECONNREFUSED codes
# ---------------------------------------------------------------------------

_REFUSED_CODES: set[int] = {errno.ECONNREFUSED}
if sys.platform == "win32":
    _REFUSED_CODES.add(10061)  # WSAECONNREFUSED

# ---------------------------------------------------------------------------
# Interface helpers
# ---------------------------------------------------------------------------


def _is_virtual_interface(name: str) -> bool:
    """Return *True* if the interface name matches a known virtual prefix."""
    lower = name.lower()
    for prefix in VIRTUAL_PREFIXES:
        if lower.startswith(prefix.lower()):
            return True
    return False


def _is_vpn_interface(name: str) -> bool:
    """Return *True* if the interface name matches a known VPN prefix."""
    lower = name.lower()
    for prefix in VPN_PREFIXES:
        if lower.startswith(prefix.lower()):
            return True
    return False


def _is_loopback(name: str) -> bool:
    """Return *True* if the interface is a loopback device.

    Checks both the interface name and whether the name contains
    'loopback' (handles Windows 'Loopback Pseudo-Interface 1').
    """
    lower = name.lower()
    if lower in LOOPBACK_NAMES:
        return True
    if "loopback" in lower:
        return True
    return False


def _is_loopback_ip(ip: str) -> bool:
    """Return *True* if the IP belongs to a loopback range (127.x.x.x)."""
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_loopback
    except ValueError:
        return False


def _detect_default_gateway_interface_linux() -> str | None:
    """Read ``/proc/net/route`` on Linux to find the default gateway interface."""
    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None

    for line in lines[1:]:
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        if parts[1] == "00000000":
            return parts[0]
    return None


def _detect_default_gateway_interface_macos() -> str | None:
    """Parse ``route -n get default`` on macOS to find the default gateway interface."""
    try:
        proc = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None

    match = re.search(r"interface:\s*(\S+)", proc.stdout)
    return match.group(1) if match else None


def _detect_default_gateway_interface_windows() -> str | None:
    """Parse ``route print 0.0.0.0`` on Windows to find the default gateway interface."""
    try:
        proc = subprocess.run(
            ["route", "print", "0.0.0.0"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None

    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "0.0.0.0":
            return parts[-1]
    return None


def _detect_default_gateway_interface() -> str | None:
    """Detect the default gateway interface name on the current platform."""
    if sys.platform.startswith("linux"):
        return _detect_default_gateway_interface_linux()
    elif sys.platform == "darwin":
        return _detect_default_gateway_interface_macos()
    elif sys.platform == "win32":
        return _detect_default_gateway_interface_windows()
    return None


# ---------------------------------------------------------------------------
# Public: interface detection
# ---------------------------------------------------------------------------


def detect_interfaces() -> list[dict[str, str]]:
    """Detect non-virtual IPv4 interfaces using psutil."""
    default_iface = _detect_default_gateway_interface()
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    interfaces: list[dict[str, str]] = []

    for iface_name, iface_addrs in addrs.items():
        if _is_loopback(iface_name):
            continue
        if _is_virtual_interface(iface_name):
            continue
        if _is_vpn_interface(iface_name):
            continue
        if iface_name in stats and not stats[iface_name].isup:
            continue

        for addr in iface_addrs:
            if addr.family != socket.AF_INET:
                continue

            ip = addr.address
            netmask = addr.netmask

            if not ip or not netmask:
                continue

            # Skip loopback IP ranges (127.x.x.x)
            if _is_loopback_ip(ip):
                continue

            try:
                network = ipaddress.IPv4Network(
                    f"{ip}/{netmask}", strict=False
                )
            except (ipaddress.AddressValueError, ValueError):
                continue

            if network.prefixlen == 32:
                continue

            if network.prefixlen < MIN_PREFIX_LEN:
                network = ipaddress.IPv4Network(
                    f"{network.network_address}/{MIN_PREFIX_LEN}", strict=False
                )

            interfaces.append({
                "name": iface_name,
                "ip": ip,
                "subnet": str(network),
                "netmask": netmask,
            })
            break

    def _sort_key(iface: dict[str, str]) -> tuple[int, str]:
        is_default = 0 if iface["name"] == default_iface else 1
        return (is_default, iface["name"].lower())

    interfaces.sort(key=_sort_key)
    return interfaces


# ---------------------------------------------------------------------------
# Reverse DNS lookup
# ---------------------------------------------------------------------------


def reverse_dns(ip: str) -> str:
    """Attempt a reverse DNS lookup. Returns hostname or empty string."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        if hostname and hostname != ip:
            # Strip trailing domain for brevity
            short = hostname.split(".")[0]
            return short if short else hostname
    except (socket.herror, socket.gaierror, OSError):
        pass
    return ""


# ---------------------------------------------------------------------------
# HTTP title grabber — fingerprint web services
# ---------------------------------------------------------------------------


def grab_http_title(ip: str, port: int, timeout: float = 2.0) -> str:
    """Connect to an HTTP port and extract the <title> from the response.

    Returns the page title or empty string on failure.
    """
    scheme = "https" if port in {443, 8443} else "http"
    conn: http.client.HTTPConnection | http.client.HTTPSConnection | None = None
    try:
        if scheme == "https":
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(4096).decode("utf-8", errors="replace")
        # Extract <title>...</title>
        match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        if match:
            title = match.group(1).strip()
            # Truncate very long titles
            return title[:80] if len(title) > 80 else title
    except Exception:
        pass
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    return ""


# ---------------------------------------------------------------------------
# Scanning internals
# ---------------------------------------------------------------------------


def _scan_host(
    ip: str,
    ports: list[int],
    timeout: float,
) -> dict[str, Any]:
    """Scan a single host on the given ports using TCP connect.

    Returns a dictionary with keys ``ip``, ``alive`` (bool), and ``ports``
    (list of open port numbers).
    """
    open_ports: list[int] = []
    alive = False

    for port in ports:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))

            if result == 0:
                open_ports.append(port)
                alive = True
            elif result in _REFUSED_CODES:
                alive = True
        except socket.timeout:
            pass
        except OSError:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    return {"ip": ip, "alive": alive, "ports": open_ports}


# ---------------------------------------------------------------------------
# Public: subnet scanning
# ---------------------------------------------------------------------------


def scan_subnet(
    subnet_str: str,
    results_callback: Callable[[dict[str, Any]], None],
    progress_callback: Callable[..., None],
    cancel_event: threading.Event,
    ports: list[int] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_threads: int = MAX_THREADS,
) -> None:
    """Scan a /24 (or smaller) subnet for live hosts."""
    scan_ports = ports if ports is not None else TARGET_PORTS

    try:
        network = ipaddress.IPv4Network(subnet_str, strict=False)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"Invalid subnet '{subnet_str}': {exc}") from exc

    if network.prefixlen < MIN_PREFIX_LEN:
        raise ValueError(
            f"Subnet too large ({subnet_str}). "
            f"Maximum scan size is /{MIN_PREFIX_LEN}."
        )

    hosts = list(network.hosts())
    total = len(hosts)

    if total == 0:
        progress_callback(total=0, phase="tcp_scan", start_time=time.time())
        progress_callback(phase="enriching")
        progress_callback(status="complete")
        return

    progress_callback(phase="tcp_scan", total=total, start_time=time.time())

    scanned_count = 0

    try:
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_ip: dict[Any, str] = {}
            for host in hosts:
                future = executor.submit(_scan_host, str(host), scan_ports, timeout)
                future_to_ip[future] = str(host)

            for future in as_completed(future_to_ip):
                if cancel_event.is_set():
                    executor.shutdown(wait=False, cancel_futures=True)
                    progress_callback(phase="enriching")
                    progress_callback(status="complete")
                    return

                try:
                    result = future.result()
                except Exception:
                    scanned_count += 1
                    progress_callback(scanned=scanned_count)
                    continue

                scanned_count += 1
                progress_callback(scanned=scanned_count)

                if result["alive"]:
                    results_callback(result)

        # TCP scan phase complete — signal ARP phase
        progress_callback(phase="arp_read")

    except Exception as exc:
        logger.error("Error during scan: %s", exc)
    finally:
        progress_callback(phase="enriching")
        progress_callback(status="complete")
