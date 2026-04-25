"""
NetGraph Backend Server

A FastAPI application that serves the NetGraph network topology visualizer.
Provides API endpoints for interface detection, network scanning, and
device classification, plus static file serving for the frontend.

Run directly::

    python server.py

Or via uvicorn::

    uvicorn server:app --host 0.0.0.0 --port 8080

Environment Variables
---------------------
NETGRAPH_ALLOWED_ORIGINS
    Comma-separated list of allowed CORS origins.
    Default: ``http://localhost:8080,http://127.0.0.1:8080``
    Set to ``*`` for Docker / development use where the origin is unknown.

NETGRAPH_ONLINE_MAC_LOOKUP
    Set to ``false`` to disable external MAC vendor API lookups.
    Default: ``true``.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# Local imports
# ---------------------------------------------------------------------------

import arp_reader
import classifier
import scanner

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("netgraph")

# ---------------------------------------------------------------------------
# Application version
# ---------------------------------------------------------------------------

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_FRONTEND_DIR = _PROJECT_ROOT / "frontend"
_VENDOR_DIR = _FRONTEND_DIR / "vendor"

# ---------------------------------------------------------------------------
# CORS configuration
# Bug Fix: was allow_origins=["*"] which allowed any web page to trigger
# network scans.  Now defaults to localhost only; set
# NETGRAPH_ALLOWED_ORIGINS env var to override (e.g. "*" for Docker).
# ---------------------------------------------------------------------------

_raw_origins = os.environ.get(
    "NETGRAPH_ALLOWED_ORIGINS",
    "http://localhost:8080,http://127.0.0.1:8080,"
    "http://localhost:8081,http://127.0.0.1:8081,"
    "http://localhost:8082,http://127.0.0.1:8082,"
    "http://localhost:8083,http://127.0.0.1:8083,"
    "http://localhost:8084,http://127.0.0.1:8084,"
    "http://localhost:8085,http://127.0.0.1:8085,"
    "http://localhost:8086,http://127.0.0.1:8086,"
    "http://localhost:8087,http://127.0.0.1:8087,"
    "http://localhost:8088,http://127.0.0.1:8088,"
    "http://localhost:8089,http://127.0.0.1:8089,"
    "http://localhost:8090,http://127.0.0.1:8090",
)
_ALLOWED_ORIGINS: list[str] = [o.strip() for o in _raw_origins.split(",") if o.strip()]

# ---------------------------------------------------------------------------
# Startup checks
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Perform startup validation and initialise global state."""
    # 1. Python version check
    if sys.version_info < (3, 9):
        logger.error(
            "NetGraph requires Python 3.9 or later. Current: %s",
            sys.version,
        )
        sys.exit(1)

    # 2. psutil availability check
    try:
        import psutil  # noqa: F401

        logger.info("psutil %s detected", psutil.__version__)
    except ImportError as exc:
        logger.error("psutil is required but not installed: %s", exc)
        sys.exit(1)

    # 3. Detect local IPs
    global _self_ips
    _self_ips = _detect_self_ips()
    logger.info("Local IPs: %s", sorted(_self_ips))

    # 4. Print startup banner
    logger.info("=" * 50)
    logger.info("  NetGraph v%s", __version__)
    logger.info("  Backend ready")
    logger.info("  CORS origins: %s", _ALLOWED_ORIGINS)
    online_lookup = os.environ.get("NETGRAPH_ONLINE_MAC_LOOKUP", "true").lower()
    logger.info("  Online MAC lookup: %s", online_lookup)
    logger.info("=" * 50)

    yield  # application is running


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

app = FastAPI(title="NetGraph", version=__version__, lifespan=_lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=False,   # credentials=True is invalid with non-wildcard origins list
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# ---------------------------------------------------------------------------
# Shared scan state
# Bug Fix: Separated threading primitives (lock, event, thread) from the
# data dict so the data dict is always JSON-serialisation-safe.
# ---------------------------------------------------------------------------

# Threading control objects — never serialised
_scan_ctrl = {
    "lock": threading.Lock(),
    "cancel_event": threading.Event(),
    "scan_thread": threading.Thread(target=lambda: None, daemon=True),
}

# Scan data — always JSON-safe (no threading objects)
scan_data: dict[str, Any] = {
    "status": "idle",       # idle | scanning | complete | cancelled | error
    "devices": [],          # list of classified device dicts
    "scanned": 0,           # hosts TCP-scanned so far
    "total": 0,             # total hosts in subnet
    "enriched": 0,          # devices enriched so far (enrichment phase)
    "enrich_total": 0,      # total devices to enrich
    "error": None,
    "phase": "idle",        # idle | tcp_scan | arp_read | enriching
    "start_time": None,     # epoch seconds when scan started
}

# Local machine IPs — populated at startup
_self_ips: set[str] = set()


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------

class ScanStartRequest(BaseModel):
    """JSON body for POST /api/scan/start."""

    subnet: str


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _detect_self_ips() -> set[str]:
    """Collect all IPv4 addresses of the local machine using psutil."""
    import psutil as _psutil

    ips: set[str] = set()
    try:
        addrs = _psutil.net_if_addrs()
        for _iface_name, iface_addrs in addrs.items():
            for addr in iface_addrs:
                if addr.family == socket.AF_INET and addr.address:
                    ips.add(addr.address)
    except Exception as exc:
        logger.warning("Failed to detect local IPs: %s", exc)
    return ips


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Health-check endpoint.

    Returns
    -------
    dict
        ``{"status": "ok", "version": "1.0.0"}``
    """
    return {"status": "ok", "version": __version__}


@app.get("/api/interfaces")
def get_interfaces() -> Any:
    """Detect and return non-virtual IPv4 interfaces.

    Returns
    -------
    list[dict]
        A list of interface dictionaries (name, ip, subnet, netmask).
    """
    try:
        interfaces = scanner.detect_interfaces()
        return interfaces
    except Exception as exc:
        logger.error("Failed to detect interfaces: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"detail": str(exc)},
        )


@app.post("/api/scan/start")
def start_scan(body: ScanStartRequest) -> Any:
    """Start a new network scan on the given subnet.

    Parameters
    ----------
    body
        JSON body with a ``subnet`` field (CIDR notation).

    Returns
    -------
    dict
        ``{"status": "scanning", "total": <int>}`` on success.
        409 if a scan is already running.
        422 for invalid subnet input.
    """
    # --- Validate subnet --------------------------------------------------
    try:
        network = ipaddress.IPv4Network(body.subnet, strict=False)
    except (ipaddress.AddressValueError, ValueError) as exc:
        return JSONResponse(
            status_code=422,
            content={"detail": f"Invalid subnet: {exc}"},
        )

    if network.prefixlen < scanner.MIN_PREFIX_LEN:
        return JSONResponse(
            status_code=422,
            content={
                "detail": (
                    f"Subnet too large (/{network.prefixlen}). "
                    f"Maximum scan size is /{scanner.MIN_PREFIX_LEN}."
                )
            },
        )

    # Reject loopback subnets (127.x.x.x) — produces false positives
    if network.network_address.is_loopback:
        return JSONResponse(
            status_code=422,
            content={
                "detail": (
                    f"Cannot scan loopback subnet ({body.subnet}). "
                    "Loopback scans produce unreliable results. "
                    "Select a real network interface instead."
                )
            },
        )

    # --- Check for in-progress scan ---------------------------------------
    with _scan_ctrl["lock"]:
        if scan_data["status"] == "scanning":
            return JSONResponse(
                status_code=409,
                content={"detail": "A scan is already in progress"},
            )

        # Reset scan state
        scan_data["devices"] = []
        scan_data["scanned"] = 0
        scan_data["total"] = 0
        scan_data["enriched"] = 0
        scan_data["enrich_total"] = 0
        scan_data["error"] = None
        scan_data["status"] = "scanning"
        scan_data["phase"] = "idle"
        scan_data["start_time"] = None
        _scan_ctrl["cancel_event"].clear()

    # --- Launch background scan thread ------------------------------------
    thread = threading.Thread(
        target=_run_scan,
        args=(body.subnet,),
        daemon=True,
    )
    with _scan_ctrl["lock"]:
        _scan_ctrl["scan_thread"] = thread
    thread.start()

    total_hosts = len(list(network.hosts()))
    return {"status": "scanning", "total": total_hosts}


@app.get("/api/scan/status")
def scan_status() -> dict[str, Any]:
    """Return the current scan progress.

    Returns
    -------
    dict
        ``{"status", "scanned", "total", "enriched", "enrich_total",
           "devices_found", "error", "phase", "start_time"}``
    """
    with _scan_ctrl["lock"]:
        return {
            "status": scan_data["status"],
            "scanned": scan_data["scanned"],
            "total": scan_data["total"],
            "enriched": scan_data["enriched"],
            "enrich_total": scan_data["enrich_total"],
            "devices_found": len(scan_data["devices"]),
            "error": scan_data["error"],
            "phase": scan_data["phase"],
            "start_time": scan_data["start_time"],
        }


@app.get("/api/scan/results")
def scan_results() -> Any:
    """Return the list of discovered devices.

    Returns a list of classified device dicts sorted by IP address.
    Includes a ``Cache-Control: no-store`` header to prevent browser caching.

    Returns
    -------
    list[dict]
    """
    with _scan_ctrl["lock"]:
        devices = list(scan_data["devices"])

    # Safety-net: ensure every device is classified
    for dev in devices:
        if "type" not in dev or not dev.get("type"):
            classified = classifier.classify_device(
                ip=dev.get("ip", ""),
                mac=dev.get("mac"),
                open_ports=dev.get("ports", []),
                self_ips=_self_ips,
            )
            dev.update(classified)

    # Sort by IP numerically
    def _ip_sort_key(d: dict[str, Any]) -> ipaddress.IPv4Address:
        try:
            return ipaddress.IPv4Address(d["ip"])
        except (KeyError, ValueError):
            return ipaddress.IPv4Address("0.0.0.0")

    devices.sort(key=_ip_sort_key)

    response = JSONResponse(content=devices)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/scan/cancel")
def cancel_scan() -> dict[str, str]:
    """Signal the running scan to stop.

    Bug Fix: the endpoint no longer sets ``scan_data["status"]`` directly.
    It only sets the cancel event; the background thread owns the status
    field and will set it to "cancelled" once it finishes its cleanup.
    This eliminates the double-write race between the endpoint and thread.

    Returns
    -------
    dict
        ``{"status": "cancelling"}`` or ``{"status": "nothing to cancel"}``
    """
    with _scan_ctrl["lock"]:
        if scan_data["status"] != "scanning":
            return {"status": "nothing to cancel"}

        _scan_ctrl["cancel_event"].set()
        return {"status": "cancelling"}


# ---------------------------------------------------------------------------
# Background scan worker
# ---------------------------------------------------------------------------


def _enrich_device(ip: str, mac: str | None, open_ports: list[int]) -> dict[str, Any]:
    """Enrich a device with hostname, HTTP title, and classification."""
    # Reverse DNS (non-blocking, fast — uses OS DNS cache)
    hostname = scanner.reverse_dns(ip)

    # HTTP title grab (only on first open HTTP port)
    http_title = ""
    http_port = next((p for p in open_ports if p in scanner.HTTP_PORTS), None)
    if http_port:
        http_title = scanner.grab_http_title(ip, http_port)

    return classifier.classify_device(
        ip=ip,
        mac=mac,
        open_ports=open_ports,
        self_ips=_self_ips,
        hostname=hostname,
        http_title=http_title,
    )


def _enrich_devices(
    tcp_found: dict[str, dict[str, Any]],
    all_ips: set[str] | None = None,
    arp_table: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Enrich and classify a set of discovered devices in parallel.

    Bug Fix: the previous implementation used a plain for-loop which ran
    DNS lookups and HTTP title grabs sequentially.  With 50 live devices
    each timing out on DNS+HTTP, this could stall for 100+ seconds.
    Now uses a ThreadPoolExecutor (up to 20 workers) so all devices are
    enriched concurrently.  Per-device progress is reported back to
    ``scan_data`` so the frontend can show meaningful progress during the
    enrichment phase.

    Parameters
    ----------
    tcp_found
        Mapping of IP → raw scan result (from TCP scan).
    all_ips
        Full set of IPs to enrich (includes ARP-only devices).
        If None, defaults to tcp_found keys only.
    arp_table
        Optional ARP table (IP → MAC) for ARP-only enrichment.

    Returns
    -------
    list[dict]
        Enriched device dictionaries.
    """
    ips = list(all_ips if all_ips is not None else set(tcp_found.keys()))
    arp = arp_table or {}
    devices: list[dict[str, Any]] = []
    cancel_event = _scan_ctrl["cancel_event"]

    # Update total for enrichment progress reporting
    with _scan_ctrl["lock"]:
        scan_data["enrich_total"] = len(ips)
        scan_data["enriched"] = 0

    # Worker function for each IP
    def _worker(ip: str) -> dict[str, Any] | None:
        if cancel_event.is_set():
            return None
        mac = arp.get(ip)
        raw = tcp_found.get(ip, {})
        open_ports = raw.get("ports", [])
        is_arp_only = ip not in tcp_found

        try:
            classified = _enrich_device(ip, mac, open_ports)
            classified["arp_only"] = is_arp_only
            return classified
        except Exception as exc:
            logger.warning("Failed to enrich device %s: %s", ip, exc)
            return None

    # Prefetch MAC vendors sequentially to respect API rate limits
    mac_prefixes = set()
    for ip in ips:
        mac = arp.get(ip)
        if mac:
            norm_mac = classifier._normalize_mac(mac)
            if norm_mac:
                mac_prefixes.add(norm_mac[:8])

    if mac_prefixes:
        logger.info("Prefetching MAC vendors for %d unique prefixes...", len(mac_prefixes))
        classifier.prefetch_mac_vendors(mac_prefixes, cancel_event)

    # Run enrichment in parallel — 20 threads caps DNS + HTTP concurrency
    # without overwhelming the local resolver or the scanned devices.
    _ENRICH_WORKERS = 20

    with ThreadPoolExecutor(max_workers=_ENRICH_WORKERS) as executor:
        future_to_ip = {executor.submit(_worker, ip): ip for ip in ips}

        for future in as_completed(future_to_ip):
            if cancel_event.is_set():
                executor.shutdown(wait=False, cancel_futures=True)
                break

            result = future.result()
            if result is not None:
                devices.append(result)

            # Report per-device enrichment progress
            with _scan_ctrl["lock"]:
                scan_data["enriched"] = scan_data["enriched"] + 1

    return devices


def _run_scan(subnet_str: str) -> None:
    """Execute the scan in a background thread.

    Workflow:
    1. Run TCP connect scan (populates ARP as side-effect).
    2. Read ARP cache — include ARP-only devices not found by TCP.
    3. For every device (in parallel): reverse DNS + HTTP title + classify.
    4. Update shared state.
    """
    cancel_event = _scan_ctrl["cancel_event"]

    try:
        # Parse the subnet to know which IPs are in range
        network = ipaddress.IPv4Network(subnet_str, strict=False)
        subnet_ips: set[str] = {str(h) for h in network.hosts()}

        tcp_found: dict[str, dict[str, Any]] = {}  # ip → raw scan result

        # --- Step 1: TCP scan ------------------------------------------------
        def on_result(device: dict[str, Any]) -> None:
            tcp_found[device["ip"]] = device

        def on_progress(**kwargs: Any) -> None:  # noqa: ANN003
            with _scan_ctrl["lock"]:
                if "total" in kwargs:
                    scan_data["total"] = kwargs["total"]
                if "scanned" in kwargs:
                    scan_data["scanned"] = kwargs["scanned"]
                if "phase" in kwargs:
                    scan_data["phase"] = kwargs["phase"]
                if "start_time" in kwargs:
                    scan_data["start_time"] = kwargs["start_time"]

        with _scan_ctrl["lock"]:
            scan_data["phase"] = "tcp_scan"
            scan_data["start_time"] = time.time()

        logger.info("Starting TCP scan on %s ...", subnet_str)
        scanner.scan_subnet(
            subnet_str=subnet_str,
            results_callback=on_result,
            progress_callback=on_progress,
            cancel_event=cancel_event,
        )

        if cancel_event.is_set():
            logger.info("Scan cancelled. Enriching %d partial results...", len(tcp_found))
            devices = _enrich_devices(tcp_found)
            with _scan_ctrl["lock"]:
                scan_data["devices"] = devices
                scan_data["status"] = "cancelled"
            logger.info("Saved %d partial devices from cancelled scan", len(devices))
            return

        # --- Step 2: Read ARP cache (post-scan) ----------------------------
        with _scan_ctrl["lock"]:
            scan_data["phase"] = "arp_read"
        logger.info("Reading ARP table...")
        arp_table = arp_reader.read_arp_table()
        logger.info("ARP entries: %d (TCP found: %d)", len(arp_table), len(tcp_found))

        # Merge: build unified set of all IPs to include
        all_ips = set(tcp_found.keys())
        for arp_ip in arp_table:
            if arp_ip in subnet_ips:
                all_ips.add(arp_ip)

        # --- Step 3: Parallel enrichment and classification ----------------
        with _scan_ctrl["lock"]:
            scan_data["phase"] = "enriching"
        logger.info("Enriching %d devices in parallel (DNS + HTTP + classify)...", len(all_ips))
        devices = _enrich_devices(tcp_found, all_ips, arp_table)

        # --- Step 4: Update shared state -----------------------------------
        with _scan_ctrl["lock"]:
            scan_data["devices"] = devices
            if scan_data["status"] != "cancelled":
                scan_data["status"] = "complete"

        tcp_count = len(tcp_found)
        arp_only_count = len(all_ips) - tcp_count
        logger.info(
            "Scan complete. %d devices (%d via TCP, %d via ARP-only)",
            len(devices), tcp_count, arp_only_count,
        )

    except Exception as exc:
        logger.error("Scan failed: %s", exc)
        with _scan_ctrl["lock"]:
            scan_data["status"] = "error"
            scan_data["error"] = str(exc)


# ---------------------------------------------------------------------------
# Static file serving (MUST be defined AFTER API routes)
# ---------------------------------------------------------------------------

# Mount the vendor directory (cytoscape.js etc.)
if _VENDOR_DIR.is_dir():
    app.mount(
        "/vendor",
        StaticFiles(directory=str(_VENDOR_DIR)),
        name="vendor",
    )


@app.get("/")
def serve_index() -> FileResponse:
    """Serve the main frontend HTML file."""
    index_path = _FRONTEND_DIR / "index.html"
    if not index_path.is_file():
        return JSONResponse(
            status_code=404,
            content={"detail": "index.html not found"},
        )
    return FileResponse(str(index_path))


@app.get("/style.css")
def serve_css() -> FileResponse:
    """Serve the frontend stylesheet."""
    css_path = _FRONTEND_DIR / "style.css"
    if not css_path.is_file():
        return JSONResponse(
            status_code=404,
            content={"detail": "style.css not found"},
        )
    return FileResponse(str(css_path))


@app.get("/app.js")
def serve_js() -> FileResponse:
    """Serve the frontend JavaScript."""
    js_path = _FRONTEND_DIR / "app.js"
    if not js_path.is_file():
        return JSONResponse(
            status_code=404,
            content={"detail": "app.js not found"},
        )
    return FileResponse(str(js_path))


# ---------------------------------------------------------------------------
# Direct run entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    _bind_host = "0.0.0.0"
    _base_port = 8080

    # Try consecutive ports until one binds successfully
    for port_offset in range(11):  # 8080 through 8090
        try:
            port = _base_port + port_offset
            logger.info(
                "Starting NetGraph on http://%s:%d", _bind_host, port
            )
            uvicorn.run(
                "server:app",
                host=_bind_host,
                port=port,
                log_level="info",
            )
            break
        except KeyboardInterrupt:
            logger.info("NetGraph shutting down.")
            sys.exit(0)
        except OSError as exc:
            if "address already in use" in str(exc).lower() and port_offset < 10:
                logger.warning(
                    "Port %d already in use, trying %d...",
                    port,
                    port + 1,
                )
                continue
            logger.error("Failed to bind port %d: %s", port, exc)
            sys.exit(1)
