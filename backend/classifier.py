"""
NetGraph Device Classifier

Classifies network devices based on MAC OUI prefixes and open port patterns.
Produces device dictionaries consumable by the Cytoscape.js frontend.

No external dependencies — uses only Python standard library.

Environment Variables
---------------------
NETGRAPH_ONLINE_MAC_LOOKUP
    Set to "false" to disable the external macvendors.com API lookup.
    Useful in air-gapped, corporate, or containerised environments where
    leaking internal MAC prefixes to a third-party is undesirable.
    Default: "true".
"""

from __future__ import annotations

import http.client as _http_client
import os as _os
import threading as _threading
import time as _time

from typing import Any

# ---------------------------------------------------------------------------
# Environment-variable configuration
# ---------------------------------------------------------------------------

# Set to False to skip the external MAC vendor API entirely.
_ONLINE_MAC_LOOKUP_ENABLED: bool = (
    _os.environ.get("NETGRAPH_ONLINE_MAC_LOOKUP", "true").lower() != "false"
)

# ---------------------------------------------------------------------------
# MAC OUI (Organizationally Unique Identifier) lookup table
# ---------------------------------------------------------------------------

MAC_OUI_MAP: dict[str, dict[str, str]] = {
    # Docker containers
    "02:42:": {
        "type": "Docker Container",
        "type_key": "container",
        "color": "#22c55e",
        "shape": "hexagon",
        "vendor": "Docker",
    },
    "02:42:ac:": {
        "type": "Docker Container",
        "type_key": "container",
        "color": "#22c55e",
        "shape": "hexagon",
        "vendor": "Docker",
    },
    # Virtual machines
    "52:54:": {
        "type": "QEMU/KVM VM",
        "type_key": "vm",
        "color": "#a855f7",
        "shape": "ellipse",
        "vendor": "QEMU/KVM",
    },
    "00:0c:29": {
        "type": "VMware VM",
        "type_key": "vm",
        "color": "#a855f7",
        "shape": "ellipse",
        "vendor": "VMware",
    },
    "00:50:56": {
        "type": "VMware VM",
        "type_key": "vm",
        "color": "#a855f7",
        "shape": "ellipse",
        "vendor": "VMware",
    },
    "00:15:5d": {
        "type": "Hyper-V VM",
        "type_key": "vm",
        "color": "#a855f7",
        "shape": "ellipse",
        "vendor": "Microsoft (Hyper-V)",
    },
    "00:1c:42": {
        "type": "Parallels VM",
        "type_key": "vm",
        "color": "#a855f7",
        "shape": "ellipse",
        "vendor": "Parallels",
    },
    # Raspberry Pi
    "b8:27:eb": {
        "type": "Raspberry Pi",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Raspberry Pi Foundation",
    },
    "dc:a6:32": {
        "type": "Raspberry Pi",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Raspberry Pi Foundation",
    },
    "e4:5f:01": {
        "type": "Raspberry Pi",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Raspberry Pi Foundation",
    },
    # Espressif / generic IoT
    "00:1a:2b": {
        "type": "Espressif/IoT",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Espressif",
    },
    "30:ae:a4": {
        "type": "Espressif/IoT",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Espressif",
    },
    # Apple
    "f0:18:98": {
        "type": "Apple/iOS",
        "type_key": "phone_mobile",
        "color": "#f97316",
        "shape": "triangle",
        "vendor": "Apple",
    },
    "a4:83:e7": {
        "type": "Apple/iOS",
        "type_key": "phone_mobile",
        "color": "#f97316",
        "shape": "triangle",
        "vendor": "Apple",
    },
    "3c:22:fb": {
        "type": "Apple Device",
        "type_key": "phone_mobile",
        "color": "#f97316",
        "shape": "triangle",
        "vendor": "Apple",
    },
    "ac:de:48": {
        "type": "Private MAC (Randomized)",
        "type_key": "unknown",
        "color": "#6b7280",
        "shape": "circle",
        "vendor": "Randomized",
    },
    # Samsung
    "a0:cb:fd": {
        "type": "Samsung Device",
        "type_key": "phone_mobile",
        "color": "#f97316",
        "shape": "triangle",
        "vendor": "Samsung",
    },
    "dc:2b:61": {
        "type": "Samsung Device",
        "type_key": "phone_mobile",
        "color": "#f97316",
        "shape": "triangle",
        "vendor": "Samsung",
    },
    # Intel
    "3c:97:0e": {
        "type": "Intel Device",
        "type_key": "computer",
        "color": "#3b82f6",
        "shape": "round-rectangle",
        "vendor": "Intel",
    },
    "f8:b1:56": {
        "type": "Intel Device",
        "type_key": "computer",
        "color": "#3b82f6",
        "shape": "round-rectangle",
        "vendor": "Intel",
    },
    # Realtek
    "00:e0:4c": {
        "type": "Realtek Device",
        "type_key": "computer",
        "color": "#3b82f6",
        "shape": "round-rectangle",
        "vendor": "Realtek",
    },
    "b4:2e:99": {
        "type": "Realtek Device",
        "type_key": "computer",
        "color": "#3b82f6",
        "shape": "round-rectangle",
        "vendor": "Realtek",
    },
    # TP-Link (routers, smart home)
    "b0:95:75": {
        "type": "TP-Link Device",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
        "vendor": "TP-Link",
    },
    "ec:17:2f": {
        "type": "TP-Link Device",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
        "vendor": "TP-Link",
    },
    # Netgear
    "a0:21:b7": {
        "type": "Netgear Device",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
        "vendor": "Netgear",
    },
    "c4:04:15": {
        "type": "Netgear Device",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
        "vendor": "Netgear",
    },
    # Cisco
    "00:1b:54": {
        "type": "Cisco Device",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
        "vendor": "Cisco",
    },
    "fc:99:47": {
        "type": "Cisco Device",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
        "vendor": "Cisco",
    },
    # HP (printers)
    "3c:d9:2b": {
        "type": "HP Printer",
        "type_key": "printer",
        "color": "#06b6d4",
        "shape": "round-rectangle",
        "vendor": "HP",
    },
    "28:cf:e9": {
        "type": "HP Printer",
        "type_key": "printer",
        "color": "#06b6d4",
        "shape": "round-rectangle",
        "vendor": "HP",
    },
    # Amazon (Kindle, Echo)
    "40:b4:cd": {
        "type": "Amazon Device",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Amazon",
    },
    "fc:65:de": {
        "type": "Amazon Device",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Amazon",
    },
    # Google (Nest, Chromecast)
    "18:b4:30": {
        "type": "Google/Nest Device",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Google",
    },
    "a4:77:33": {
        "type": "Google/Nest Device",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Google",
    },
    # Xiaomi
    "78:11:dc": {
        "type": "Xiaomi Device",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Xiaomi",
    },
    "8c:11:cf": {
        "type": "Xiaomi Device",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
        "vendor": "Xiaomi",
    },
}

# ---------------------------------------------------------------------------
# Pre-computed sorted OUI prefix list (longest-first for specificity)
# Bug Fix: was re-sorted on every _oui_lookup() call — now computed once.
# ---------------------------------------------------------------------------

_SORTED_OUI_PREFIXES: list[str] = sorted(
    MAC_OUI_MAP.keys(), key=len, reverse=True
)

# ---------------------------------------------------------------------------
# Port-pattern signatures (fallback classification when no MAC OUI matches)
# ---------------------------------------------------------------------------

PORT_PATTERNS: dict[str, dict[str, Any]] = {
    "router": {
        "ports": {53, 80, 443, 8080},
        "type": "Router/Gateway",
        "type_key": "router",
        "color": "#ef4444",
        "shape": "diamond",
    },
    "computer_linux": {
        "ports": {22},
        "type": "Linux Machine",
        "type_key": "computer",
        "color": "#3b82f6",
        "shape": "round-rectangle",
    },
    "computer_windows": {
        "ports": {3389, 135, 445},
        "type": "Windows Machine",
        "type_key": "computer",
        "color": "#3b82f6",
        "shape": "round-rectangle",
    },
    "printer": {
        "ports": {80, 443, 515, 631, 9100},
        "type": "Printer/Scanner",
        "type_key": "printer",
        "color": "#06b6d4",
        "shape": "round-rectangle",
    },
    "docker": {
        "ports": {2375, 2376},
        "type": "Docker Host",
        "type_key": "server",
        "color": "#22c55e",
        "shape": "hexagon",
    },
    "proxmox": {
        "ports": {8006},
        "type": "Proxmox Server",
        "type_key": "server",
        "color": "#ef4444",
        "shape": "diamond",
    },
    "smart_tv": {
        "ports": {8001, 8008, 8060, 9000},
        "type": "Smart TV / Media",
        "type_key": "iot",
        "color": "#eab308",
        "shape": "round-rectangle",
    },
}

# Port → service name mapping for display
PORT_SERVICE_NAMES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP",
    88: "Kerberos", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1900: "UPnP", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8006: "Proxmox", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8530: "WSUS", 9100: "JetDirect", 27017: "MongoDB",
    11211: "Memcached", 8000: "HTTP-Dev", 8888: "HTTP-Alt",
    3000: "Node.js", 5000: "Flask/Dev", 9000: "PHP-FPM",
    8060: "Media", 8001: "Media", 8008: "Media",
}

# ---------------------------------------------------------------------------
# Data-driven vendor keyword → device type mapping
# Each entry: (keywords_list, type_info_dict)
# Checked in order; first match wins.
# ---------------------------------------------------------------------------

_VENDOR_KEYWORD_RULES: list[tuple[list[str], dict[str, str]]] = [
    (["apple", "iphone", "ipad"], {
        "type": "Apple Device", "type_key": "phone_mobile",
        "color": "#f97316", "shape": "triangle",
    }),
    (["samsung", "galaxy"], {
        "type": "Samsung Device", "type_key": "phone_mobile",
        "color": "#f97316", "shape": "triangle",
    }),
    (["xiaomi", "redmi", "poco"], {
        "type": "Xiaomi Device", "type_key": "iot",
        "color": "#eab308", "shape": "round-rectangle",
    }),
    (["huawei", "honor"], {
        "type": "Huawei Device", "type_key": "phone_mobile",
        "color": "#f97316", "shape": "triangle",
    }),
    (["router", "technicolor", "arris", "motorola", "cable", "servercom",
      "zte", "fiberhome", "nokia", "d-link", "dlink", "asus", "tenda",
      "belkin", "zyxel", "mikrotik", "ubiquiti", "ubnt", "sercomm",
      "sagem", "fast", "hitron", "actiontec"], {
        "type": "Router/Gateway", "type_key": "router",
        "color": "#ef4444", "shape": "diamond",
    }),
    (["tp-link", "tplink", "mercury"], {
        "type": "TP-Link Device", "type_key": "router",
        "color": "#ef4444", "shape": "diamond",
    }),
    (["netgear"], {
        "type": "Netgear Device", "type_key": "router",
        "color": "#ef4444", "shape": "diamond",
    }),
    (["cisco", "linksys"], {
        "type": "Cisco Device", "type_key": "router",
        "color": "#ef4444", "shape": "diamond",
    }),
    (["lg electronics", "lg", "lge"], {
        "type": "LG Device", "type_key": "phone_mobile",
        "color": "#f97316", "shape": "triangle",
    }),
    (["realme", "oppo", "vivo", "oneplus"], {
        "type": "Mobile Device", "type_key": "phone_mobile",
        "color": "#f97316", "shape": "triangle",
    }),
    (["philips", "sonos", "roku", "nest", "ring", "wyze", "govee", "tuya", "shenzhen", "google", "amazon"], {
        "type": "Smart/IoT Device", "type_key": "iot",
        "color": "#eab308", "shape": "round-rectangle",
    }),
    (["synology", "qnap", "western digital"], {
        "type": "NAS/Server", "type_key": "server",
        "color": "#a855f7", "shape": "ellipse",
    }),
    (["logitech"], {
        "type": "Accessory/IoT", "type_key": "iot",
        "color": "#eab308", "shape": "round-rectangle",
    }),
    (["lenovo", "dell"], {
        "type": "Computer/Laptop", "type_key": "computer",
        "color": "#3b82f6", "shape": "round-rectangle",
    }),
    (["espressif", "shanghai"], {
        "type": "IoT Device", "type_key": "iot",
        "color": "#eab308", "shape": "round-rectangle",
    }),
    (["intel", "realtek", "broadcom", "qualcomm", "mediatek", "ethernet",
      "network", "corporation", "technology", "semiconductor",
      "communications", "telecom"], {
        "type": "Network Device", "type_key": "computer",
        "color": "#3b82f6", "shape": "round-rectangle",
    }),
    (["printer", "hp inc", "canon", "epson", "brother", "xerox",
      "lexmark", "ricoh"], {
        "type": "Printer/Scanner", "type_key": "printer",
        "color": "#06b6d4", "shape": "round-rectangle",
    }),
]

# ---------------------------------------------------------------------------
# Self-device defaults
# ---------------------------------------------------------------------------

_SELF_TYPE = "This Machine"
_SELF_TYPE_KEY = "self"
_SELF_COLOR = "#f59e0b"
_SELF_SHAPE = "star"

# ---------------------------------------------------------------------------
# Default fallback
# ---------------------------------------------------------------------------

_DEFAULT_TYPE = "Unknown Device"
_DEFAULT_TYPE_KEY = "unknown"
_DEFAULT_COLOR = "#6b7280"
_DEFAULT_SHAPE = "circle"

# ---------------------------------------------------------------------------
# Online MAC lookup — rate-limiting state
# Bug Fix: replaced time.sleep() with a fail-fast threading.Lock approach.
# Under parallel enrichment the old sleep() blocked worker threads for 0.3s
# per unknown device; now unknown prefixes that hit the rate limit are simply
# skipped rather than causing the thread to stall.
# ---------------------------------------------------------------------------

_MAC_VENDOR_CACHE: dict[str, str] = {}
_mac_lookup_lock: _threading.Lock = _threading.Lock()
_last_mac_api_call: float = 0.0
_MIN_MAC_API_INTERVAL: float = 0.35  # seconds between external API calls


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalize_mac(mac: str | None) -> str | None:
    """Normalise a MAC address to lowercase colon-separated form."""
    if not mac:
        return None
    cleaned = mac.strip().lower()

    # Cisco-style dot notation
    if "." in cleaned and "-" not in cleaned and ":" not in cleaned:
        cleaned = cleaned.replace(".", "")
        cleaned = ":".join(cleaned[i: i + 2] for i in range(0, 12, 2))
    else:
        cleaned = cleaned.replace("-", ":").replace(".", ":")

    if cleaned == "00:00:00:00:00:00":
        return None
    return cleaned


def _is_locally_administered(mac: str) -> bool:
    """Return *True* if the MAC's first octet has the locally-administered bit set."""
    if not mac or len(mac) < 2:
        return False
    try:
        return (int(mac[:2], 16) & 0x02) != 0
    except ValueError:
        return False


def _guess_os(open_ports: list[int]) -> str:
    """Derive an OS hint from open ports."""
    port_set = set(open_ports)
    has_ssh = 22 in port_set
    has_rdp = 3389 in port_set
    has_smb = 445 in port_set
    has_netbios = 139 in port_set

    if has_rdp:
        return "Windows"
    if has_ssh and has_smb:
        return "Linux or Windows"
    if has_ssh:
        return "Linux/macOS"
    if has_smb or has_netbios:
        return "Windows (likely)"
    if 5353 in port_set:
        return "macOS/iOS (likely)"
    return ""


def _classify_by_ports(open_ports: list[int]) -> dict[str, str]:
    """Attempt to classify a device solely from its open port list."""
    port_set = set(open_ports)
    if not port_set:
        return {
            "type": _DEFAULT_TYPE,
            "type_key": _DEFAULT_TYPE_KEY,
            "color": _DEFAULT_COLOR,
            "shape": _DEFAULT_SHAPE,
            "vendor": "",
        }

    best_match: dict[str, str] = {
        "type": _DEFAULT_TYPE,
        "type_key": _DEFAULT_TYPE_KEY,
        "color": _DEFAULT_COLOR,
        "shape": _DEFAULT_SHAPE,
        "vendor": "",
    }
    best_score = 0

    for _key, pattern in PORT_PATTERNS.items():
        score = len(port_set & pattern["ports"])
        if score > best_score:
            best_score = score
            best_match = {
                "type": pattern["type"],
                "type_key": pattern["type_key"],
                "color": pattern["color"],
                "shape": pattern["shape"],
                "vendor": "",
            }

    return best_match


def _classify_by_vendor_name(vendor_lower: str) -> dict[str, str] | None:
    """Match a vendor name string against the data-driven keyword rule table.

    Returns a partial classification dict (without ``vendor``) or *None* if
    no rule matched.
    """
    for keywords, info in _VENDOR_KEYWORD_RULES:
        if any(kw in vendor_lower for kw in keywords):
            return dict(info)
    return None


# ---------------------------------------------------------------------------
# Online MAC vendor lookup
# ---------------------------------------------------------------------------


def _lookup_mac_vendor_online(mac_prefix: str, timeout: float = 3.0, wait: bool = False) -> str | None:
    """Try to look up a MAC vendor using the macvendors.com API.

    Parameters
    ----------
    mac_prefix:
        First 3 bytes of the MAC, colon-separated (e.g. ``"ce:49:d1"``).
    timeout:
        HTTP connection timeout in seconds.
    wait:
        If True, block until rate limits allow the API call instead of skipping.

    Returns
    -------
    str | None
        Vendor name string, or *None* on failure / rate-limit / disabled.

    Notes
    -----
    Bug Fix — rate limiting:
        The old implementation called ``time.sleep()`` when the 0.3 s
        inter-request interval had not elapsed.  Under parallel enrichment
        this blocked a worker thread for up to 0.35 s per device.  The new
        implementation acquires a lock and *skips* the lookup if the interval
        has not elapsed, returning None immediately so the thread is not
        stalled.

    Privacy note:
        This function sends the first 3 bytes of each unknown device's MAC
        address to ``api.macvendors.com``.  Set the environment variable
        ``NETGRAPH_ONLINE_MAC_LOOKUP=false`` to disable.
    """
    if not _ONLINE_MAC_LOOKUP_ENABLED:
        return None

    # Cache hit — no lock needed for read (dict reads are GIL-safe in CPython)
    if mac_prefix in _MAC_VENDOR_CACHE:
        return _MAC_VENDOR_CACHE[mac_prefix]

    global _last_mac_api_call

    # Fail-fast or blocking rate limiting
    if not _mac_lookup_lock.acquire(blocking=wait):
        return None  # another thread is in the critical section, skip

    try:
        now = _time.time()
        if now - _last_mac_api_call < _MIN_MAC_API_INTERVAL:
            if wait:
                _time.sleep(_MIN_MAC_API_INTERVAL - (now - _last_mac_api_call))
            else:
                return None  # rate limit — skip this lookup, don't block

        _last_mac_api_call = _time.time()
    finally:
        _mac_lookup_lock.release()

    conn: _http_client.HTTPSConnection | None = None
    try:
        conn = _http_client.HTTPSConnection("api.macvendors.com", timeout=timeout)
        conn.request("GET", f"/{mac_prefix}", headers={"Connection": "close"})
        resp = conn.getresponse()

        if resp.status == 200:
            vendor = resp.read(256).decode("utf-8", errors="replace").strip()
            if vendor and 1 < len(vendor) < 100:
                _MAC_VENDOR_CACHE[mac_prefix] = vendor
                return vendor

        # Rate limited (429) or other error — don't retry
        return None
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# OUI lookup
# ---------------------------------------------------------------------------


def _oui_lookup(norm_mac: str) -> dict[str, str] | None:
    """Look up a normalised MAC against ``MAC_OUI_MAP``.

    Uses the pre-sorted ``_SORTED_OUI_PREFIXES`` list (longer prefixes first)
    so more-specific entries always win.

    Bug Fix: previously sorted the prefix list on every call — now uses the
    module-level constant ``_SORTED_OUI_PREFIXES`` computed once at import.
    """
    for prefix in _SORTED_OUI_PREFIXES:
        if norm_mac.startswith(prefix):
            return MAC_OUI_MAP[prefix]
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def prefetch_mac_vendors(mac_prefixes: set[str], cancel_event: _threading.Event) -> None:
    """Sequentially resolve unknown MAC vendor prefixes into the cache."""
    for prefix in mac_prefixes:
        if cancel_event.is_set():
            break
        
        # Skip if already cached
        if prefix in _MAC_VENDOR_CACHE:
            continue
            
        # Skip if we already know the OUI from static map
        if _oui_lookup(prefix) is not None:
            continue
            
        # Do blocking lookup (respects rate limit)
        _lookup_mac_vendor_online(prefix, wait=True)


def classify_device(
    ip: str,
    mac: str | None,
    open_ports: list[int],
    self_ips: set[str],
    hostname: str = "",
    http_title: str = "",
) -> dict[str, Any]:
    """Classify a network device and return a device information dictionary.

    Parameters
    ----------
    ip:
        IPv4 address string.
    mac:
        Raw MAC address string (any separator style), or *None*.
    open_ports:
        List of open TCP port numbers.
    self_ips:
        Set of IPv4 addresses belonging to the local machine.
    hostname:
        Resolved hostname, or empty string.
    http_title:
        HTTP page title grabbed from an open web port, or empty string.

    Returns
    -------
    dict
        Device information dict suitable for JSON serialisation and
        Cytoscape.js rendering.
    """
    label = hostname if hostname else ip
    is_self = ip in self_ips

    norm_mac = _normalize_mac(mac)

    # Determine type / key / color / shape / vendor
    vendor = ""

    if is_self:
        device_type = _SELF_TYPE
        type_key = _SELF_TYPE_KEY
        color = _SELF_COLOR
        shape = _SELF_SHAPE
        vendor = "This Machine"

    elif norm_mac is not None:
        oui_match = _oui_lookup(norm_mac)
        if oui_match is not None:
            device_type = oui_match["type"]
            type_key = oui_match["type_key"]
            color = oui_match["color"]
            shape = oui_match["shape"]
            vendor = oui_match.get("vendor", "")
        else:
            # Try online MAC vendor lookup for unknown OUIs
            mac_prefix = norm_mac[:8]  # "ce:49:d1"
            online_vendor = _lookup_mac_vendor_online(mac_prefix)
            if online_vendor:
                vendor = online_vendor
                vendor_cls = _classify_by_vendor_name(online_vendor.lower())
                if vendor_cls:
                    device_type = vendor_cls["type"]
                    type_key = vendor_cls["type_key"]
                    color = vendor_cls["color"]
                    shape = vendor_cls["shape"]
                else:
                    # Online vendor found but type unknown from name;
                    # fall back to port pattern classification.
                    port_cls = _classify_by_ports(open_ports)
                    if port_cls["type"] != _DEFAULT_TYPE:
                        device_type = port_cls["type"]
                        type_key = port_cls["type_key"]
                        color = port_cls["color"]
                        shape = port_cls["shape"]
                        # vendor stays from online lookup
                    else:
                        device_type = _DEFAULT_TYPE
                        type_key = _DEFAULT_TYPE_KEY
                        color = _DEFAULT_COLOR
                        shape = _DEFAULT_SHAPE
            else:
                # No online match either — fall back to port patterns
                port_cls = _classify_by_ports(open_ports)
                device_type = port_cls["type"]
                type_key = port_cls["type_key"]
                color = port_cls["color"]
                shape = port_cls["shape"]
                vendor = ""
    else:
        port_cls = _classify_by_ports(open_ports)
        device_type = port_cls["type"]
        type_key = port_cls["type_key"]
        color = port_cls["color"]
        shape = port_cls["shape"]
        vendor = ""

    os_hint = _guess_os(open_ports)

    # Build service names from open ports
    services = [
        PORT_SERVICE_NAMES.get(port, f"Port {port}")
        for port in sorted(open_ports)
    ]

    return {
        "ip": ip,
        "mac": norm_mac,
        "type": device_type,
        "type_key": type_key,
        "color": color,
        "shape": shape,
        "os_hint": os_hint,
        "ports": sorted(open_ports),
        "services": services,
        "hostname": hostname,
        "http_title": http_title,
        "vendor": vendor,
        "label": label,
        "is_self": is_self,
    }
