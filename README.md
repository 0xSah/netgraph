# NetGraph

NetGraph is a high-performance network topology visualizer. It scans local networks to discover devices, enriches them with OS/vendor identification via MAC OUI and open ports, and renders an interactive, organic graph using Cytoscape.js.

## Features

- **Blazing Fast Scanning:** Uses highly concurrent TCP SYN scanning and ARP cache reading.
- **Smart Device Recognition:** Classifies devices based on open port signatures, static MAC OUI mapping, and online macvendors.com lookups with a fail-fast, rate-limited worker pool.
- **Organic Graph UI:** Powered by Cytoscape.js and the `cose` force-directed physics engine for an interactive, Obsidian-like visualization.
- **Cross-Platform:** The UI is fully responsive and supports dynamic scaling/zooming across devices.

## Requirements

- Python 3.10+
- Dependencies listed in `backend/requirements.txt`

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/netgraph.git
cd netgraph

# Setup a virtual environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install requirements
pip install -r backend/requirements.txt
```

## Running the Server

Start the backend server using the built-in runner or via `uvicorn`:

```bash
python backend/server.py
```
Or:
```bash
cd backend
uvicorn server:app --host 0.0.0.0 --port 8080
```

Then open your browser to `http://localhost:8080`.

## Environment Variables

NetGraph can be configured via environment variables:

- `NETGRAPH_ALLOWED_ORIGINS`: Comma-separated list of allowed CORS origins. (Default: `http://localhost:8080,http://127.0.0.1:8080`)
- `NETGRAPH_ONLINE_MAC_LOOKUP`: Set to `false` to disable external MAC vendor API lookups. Ideal for air-gapped or privacy-conscious deployments. (Default: `true`)

## Future Roadmap

1. **Containerization:** Full Docker and `docker-compose` support for frictionless cross-platform deployments.
2. **CI/CD Pipelines:** GitHub Actions for automated linting (Ruff), type checking (Mypy), and testing.
3. **Data Persistence:** SQLite or LocalStorage integration to save and load previous network scans.
4. **Active Probing Fallbacks:** ICMP (ping) discovery as a fallback for devices blocking TCP scans.
