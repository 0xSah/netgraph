/* ==========================================================================
   NetGraph - app.js
   Network Topology Visualizer - Frontend Application Logic
   ========================================================================== */

(function () {
    'use strict';

    /* ------------------------------------------------------------------
       Constants
       ------------------------------------------------------------------ */

    const POLL_INTERVAL_MS = 1000;
    const HEALTH_INTERVAL_MS = 15000;
    const API_BASE = '';
    const SUBNET_REGEX = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/;
    const TOAST_DURATION_MS = 5000;

    /* ------------------------------------------------------------------
       Application State
       ------------------------------------------------------------------ */

    const state = {
        interfaces: [],
        selectedSubnet: '',
        scanStatus: 'idle',
        devices: [],
        pollInterval: null,
        healthInterval: null,
        cy: null,
        connected: false,
        version: '',
        selectedDeviceIp: null,
    };

    /* ------------------------------------------------------------------
       DOM Element References
       ------------------------------------------------------------------ */

    const dom = {};

    function cacheDom() {
        dom.interfaceSelect = document.getElementById('interface-select');
        dom.customSubnet = document.getElementById('custom-subnet');
        dom.scanBtn = document.getElementById('scan-btn');
        dom.cancelBtn = document.getElementById('cancel-btn');
        dom.progressContainer = document.getElementById('progress-container');
        dom.progressBar = document.getElementById('progress-bar');
        dom.progressText = document.getElementById('progress-text');
        dom.deviceCount = document.getElementById('device-count');
        dom.deviceList = document.getElementById('device-list');
        dom.cy = document.getElementById('cy');
        dom.emptyState = document.getElementById('empty-state');
        dom.toastContainer = document.getElementById('toast-container');
        dom.detailPanel = document.getElementById('detail-panel');
        dom.detailCloseBtn = document.getElementById('detail-close-btn');
        dom.detailTypeBadge = document.getElementById('detail-type-badge');
        dom.detailHostname = document.getElementById('detail-hostname');
        dom.detailIp = document.getElementById('detail-ip');
        dom.detailMac = document.getElementById('detail-mac');
        dom.detailVendor = document.getElementById('detail-vendor');
        dom.detailType = document.getElementById('detail-type');
        dom.detailOs = document.getElementById('detail-os');
        dom.detailServices = document.getElementById('detail-services');
        dom.detailPortsField = document.getElementById('detail-ports-field');
        dom.detailPorts = document.getElementById('detail-ports');
        dom.detailHttpTitle = document.getElementById('detail-http-title');
        dom.detailHttpField = document.getElementById('detail-http-field');
        dom.detailDiscovery = document.getElementById('detail-discovery');
        dom.detailDiscoveryField = document.getElementById('detail-discovery-field');
        dom.detailSelfField = document.getElementById('detail-self-field');
        dom.statusDot = document.getElementById('status-dot');
        dom.statusText = document.getElementById('status-text');
        dom.versionLabel = document.getElementById('version-label');
    }

    /* ------------------------------------------------------------------
       Cytoscape.js Stylesheet
       ------------------------------------------------------------------ */

    const cyStylesheet = [
        {
            selector: 'node',
            style: {
                'label': 'data(label)',
                'text-valign': 'bottom',
                'text-halign': 'center',
                'text-margin-y': 8,
                'font-size': '11px',
                'color': '#e2e8f0',
                'text-outline-width': 0,
                'width': 52,
                'height': 52,
                'background-color': 'data(color)',
                'shape': 'data(shape)',
                'text-wrap': 'ellipsis',
                'text-max-width': '100px',
                'border-width': 2,
                'border-color': 'rgba(255, 255, 255, 0.1)',
                'shadow-blur': 15,
                'shadow-color': 'data(color)',
                'shadow-opacity': 0.5,
                'transition-property': 'background-color, shadow-blur, shadow-opacity',
                'transition-duration': '0.3s',
            },
        },
        {
            selector: 'node:active',
            style: {
                'shadow-blur': 25,
                'shadow-opacity': 0.8,
            }
        },
        {
            selector: 'node[?is_self], node[type_key="router"]',
            style: {
                'width': 68,
                'height': 68,
                'border-width': 3,
                'border-color': 'rgba(255, 255, 255, 0.2)',
            },
        },
        {
            selector: 'node:selected',
            style: {
                'border-width': 2,
                'border-color': '#ffffff',
                'shadow-blur': 20,
                'shadow-opacity': 0.8,
            },
        },
        {
            selector: 'edge',
            style: {
                'width': 'data(width)',
                'line-color': 'data(color)',
                'line-opacity': 0.25,
                'target-arrow-shape': 'none',
                'curve-style': 'bezier',
                'transition-property': 'line-color, width',
                'transition-duration': '0.3s',
            },
        },
        {
            selector: 'edge:active',
            style: {
                'line-opacity': 0.8,
            }
        },
        {
            selector: '.new-node',
            style: {
                'opacity': 0,
                'transition-property': 'opacity',
                'transition-duration': '500ms',
            },
        },
        {
            selector: '.new-node.faded-in',
            style: {
                'opacity': 1,
            },
        },
    ];

    /* ------------------------------------------------------------------
       Initialization
       ------------------------------------------------------------------ */

    document.addEventListener('DOMContentLoaded', function () {
        cacheDom();
        checkHealth();
        loadInterfaces();
        initCytoscape();
        bindEvents();
        startHealthCheck();
    });

    /* ------------------------------------------------------------------
       Event Bindings
       ------------------------------------------------------------------ */

    function bindEvents() {
        dom.scanBtn.addEventListener('click', function () {
            startScan();
        });

        dom.cancelBtn.addEventListener('click', function () {
            cancelScan();
        });

        dom.interfaceSelect.addEventListener('change', function () {
            const iface = state.interfaces.find(function (i) {
                return i.name === dom.interfaceSelect.value;
            });
            if (iface) {
                dom.customSubnet.value = iface.subnet;
                state.selectedSubnet = iface.subnet;
            }
            updateScanButtonState();
        });

        dom.customSubnet.addEventListener('input', function () {
            updateScanButtonState();
        });

        dom.customSubnet.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') {
                e.preventDefault();
                startScan();
            }
        });

        dom.detailCloseBtn.addEventListener('click', function () {
            hideDetailPanel();
        });

        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                hideDetailPanel();
            }
        });
    }

    /* ------------------------------------------------------------------
       Health Check
       ------------------------------------------------------------------ */

    async function checkHealth() {
        try {
            const res = await fetch(API_BASE + '/api/health');
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const data = await res.json();
            state.connected = true;
            state.version = data.version || '';
            updateConnectionStatus(true);
            dom.versionLabel.textContent = 'v' + (state.version || '1.0.0');
            // Remove any stale error toasts
            removeToastsByPrefix('connection');
        } catch (err) {
            state.connected = false;
            updateConnectionStatus(false);
            updateScanButtonState();
            // Show a toast stamped with 'connection' so it clears on reconnect
            if (!dom.toastContainer.querySelector('[data-toast-prefix="connection"]')) {
                showToast('Backend disconnected. Retrying...', 'error', 'connection');
            }
        }
    }

    function startHealthCheck() {
        if (state.healthInterval) clearInterval(state.healthInterval);
        state.healthInterval = setInterval(function () {
            checkHealth();
        }, HEALTH_INTERVAL_MS);
    }

    function updateConnectionStatus(connected) {
        if (connected) {
            dom.statusDot.className = 'status-dot status-dot--connected';
            dom.statusDot.title = 'Connected to backend';
            dom.statusText.textContent = 'Connected';
            dom.statusText.style.color = '#22c55e';
        } else {
            dom.statusDot.className = 'status-dot status-dot--disconnected';
            dom.statusDot.title = 'Disconnected from backend';
            dom.statusText.textContent = 'Disconnected';
            dom.statusText.style.color = '#ef4444';
        }
    }

    /* ------------------------------------------------------------------
       Load Interfaces
       ------------------------------------------------------------------ */

    async function loadInterfaces() {
        try {
            const res = await fetch(API_BASE + '/api/interfaces');
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const data = await res.json();
            state.interfaces = data;

            dom.interfaceSelect.innerHTML = '';

            if (data.length === 0) {
                const opt = document.createElement('option');
                opt.value = '';
                opt.textContent = 'No interfaces found';
                dom.interfaceSelect.appendChild(opt);
                return;
            }

            data.forEach(function (iface) {
                const opt = document.createElement('option');
                opt.value = iface.name;
                opt.textContent = iface.name + '  (' + iface.ip + ')';
                dom.interfaceSelect.appendChild(opt);
            });

            // Auto-select first interface
            if (data.length > 0) {
                dom.interfaceSelect.value = data[0].name;
                dom.customSubnet.value = data[0].subnet;
                state.selectedSubnet = data[0].subnet;
            }

            updateScanButtonState();
        } catch (err) {
            dom.interfaceSelect.innerHTML = '<option value="">Failed to load</option>';
            showToast('Failed to load network interfaces. Is the backend running?', 'error', 'connection');
        }
    }

    /* ------------------------------------------------------------------
       Scan Controls
       ------------------------------------------------------------------ */

    function getSubnet() {
        // Prefer custom subnet input if it has a value
        const customVal = dom.customSubnet.value.trim();
        if (customVal && SUBNET_REGEX.test(customVal)) {
            return customVal;
        }
        // Fall back to selected interface subnet
        const iface = state.interfaces.find(function (i) {
            return i.name === dom.interfaceSelect.value;
        });
        return iface ? iface.subnet : '';
    }

    function updateScanButtonState() {
        const subnet = getSubnet();
        const hasValidSubnet = SUBNET_REGEX.test(subnet);
        dom.scanBtn.disabled = !hasValidSubnet || state.scanStatus === 'scanning';
    }

    async function startScan() {
        const subnet = getSubnet();
        if (!SUBNET_REGEX.test(subnet)) {
            showError('Invalid subnet format. Use CIDR notation, e.g. 192.168.1.0/24', 'warning');
            return;
        }

        if (state.scanStatus === 'scanning') {
            showError('A scan is already in progress.', 'warning');
            return;
        }

        // Update UI
        setScanUI('scanning');
        dom.scanBtn.disabled = true;
        dom.scanBtn.classList.add('btn--scanning');
        setScanButtonText('Starting scan...');

        try {
            const res = await fetch(API_BASE + '/api/scan/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ subnet: subnet }),
            });

            if (res.status === 409) {
                showError('A scan is already in progress.', 'warning');
                setScanUI('idle');
                dom.scanBtn.disabled = false;
                dom.scanBtn.classList.remove('btn--scanning');
                setScanButtonText('Scan Network');
                return;
            }

            if (res.status === 422) {
                showError('Invalid subnet format. The backend rejected the provided subnet.', 'error');
                setScanUI('idle');
                dom.scanBtn.disabled = false;
                dom.scanBtn.classList.remove('btn--scanning');
                setScanButtonText('Scan Network');
                return;
            }

            if (!res.ok) {
                throw new Error('HTTP ' + res.status);
            }

            const data = await res.json();
            state.scanStatus = 'scanning';
            startPolling();

        } catch (err) {
            showError('Failed to start scan: ' + err.message, 'error');
            setScanUI('idle');
            dom.scanBtn.disabled = false;
            dom.scanBtn.classList.remove('btn--scanning');
            setScanButtonText('Scan Network');
        }
    }

    async function cancelScan() {
        try {
            await fetch(API_BASE + '/api/scan/cancel', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
            });
            stopPolling();
            state.scanStatus = 'cancelled';
            setScanUI('idle');
            dom.scanBtn.classList.remove('btn--scanning');
            setScanButtonText('Scan Network');
            updateScanButtonState();
            showToast('Scan cancelled.', 'info');
        } catch (err) {
            showError('Failed to cancel scan: ' + err.message, 'error');
        }
    }

    /* ------------------------------------------------------------------
       Scan UI State
       ------------------------------------------------------------------ */

    function setScanUI(status) {
        if (status === 'scanning') {
            dom.cancelBtn.classList.remove('btn--hidden');
            dom.progressContainer.classList.remove('progress-container--hidden');
        } else {
            dom.cancelBtn.classList.add('btn--hidden');
            dom.progressContainer.classList.add('progress-container--hidden');
        }
    }

    function setScanButtonText(text) {
        var btnTextEl = dom.scanBtn.querySelector('.btn-text');
        if (btnTextEl) {
            btnTextEl.textContent = text;
        }
    }

    /* ------------------------------------------------------------------
       Polling
       ------------------------------------------------------------------ */

    function startPolling() {
        stopPolling();
        state.pollInterval = setInterval(function () {
            pollStatus();
        }, POLL_INTERVAL_MS);
        // Immediate first poll
        pollStatus();
    }

    function stopPolling() {
        if (state.pollInterval) {
            clearInterval(state.pollInterval);
            state.pollInterval = null;
        }
    }

    async function pollStatus() {
        try {
            const res = await fetch(API_BASE + '/api/scan/status');
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const data = await res.json();

            state.scanStatus = data.status;

            // Update progress bar and label based on current phase
            var phase = data.phase || '';
            var phaseLabels = {
                'tcp_scan':  'Scanning hosts',
                'arp_read':  'Reading ARP cache',
                'enriching': 'Identifying devices'
            };
            var phaseLabel = phaseLabels[phase] || '';

            if (phase === 'tcp_scan' && data.total > 0) {
                // TCP scan: progress = hosts scanned / total hosts
                var pct = Math.min((data.scanned / data.total) * 100, 100);
                dom.progressBar.style.width = pct + '%';
            } else if (phase === 'enriching' && data.enrich_total > 0) {
                // Enrichment phase: now has its own counter thanks to parallel fix
                var enrichPct = Math.min((data.enriched / data.enrich_total) * 100, 100);
                dom.progressBar.style.width = enrichPct + '%';
            } else if (phase === 'arp_read') {
                // ARP read is fast, show indeterminate at 95%
                dom.progressBar.style.width = '95%';
            }

            // Build progress text: phase label + counts + ETA
            var progressParts = [];
            if (phaseLabel) {
                progressParts.push(phaseLabel);
            }
            if (phase === 'tcp_scan' && data.total > 0 && data.scanned > 0) {
                progressParts.push(data.scanned + ' / ' + data.total);
                // ETA estimate
                if (data.start_time && data.scanned > 0) {
                    var elapsed = (Date.now() / 1000) - data.start_time;
                    var rate = data.scanned / elapsed;
                    var remaining = (data.total - data.scanned) / rate;
                    if (remaining > 0 && remaining < 600) {
                        var secs = Math.ceil(remaining);
                        progressParts.push(secs < 60 ? ('~' + secs + 's left') : ('~' + Math.ceil(secs / 60) + 'm left'));
                    }
                }
            } else if (phase === 'enriching' && data.enrich_total > 0) {
                progressParts.push(data.enriched + ' / ' + data.enrich_total);
            }
            dom.progressText.textContent = progressParts.join(' \u00b7 ') || 'Preparing...';

            // Button label
            if (phase === 'tcp_scan') {
                setScanButtonText('Scanning... (' + data.scanned + '/' + data.total + ')');
            } else if (phase === 'enriching') {
                setScanButtonText('Identifying... (' + data.enriched + '/' + data.enrich_total + ')');
            } else {
                setScanButtonText('Scanning...');
            }

            // Update device count live
            updateDeviceCountText(data.devices_found);

            // 'cancelling' = cancel signal sent, thread still cleaning up; keep polling
            if (data.status === 'cancelling') {
                dom.progressText.textContent = 'Cancelling...';
                return;
            }

            // Terminal states: complete | cancelled | error
            if (data.status === 'complete' || data.status === 'cancelled' || data.status === 'error') {
                stopPolling();
                dom.progressBar.style.width = '100%';

                if (data.status === 'complete') {
                    dom.progressText.textContent = 'Complete';
                } else if (data.status === 'cancelled') {
                    dom.progressText.textContent = 'Cancelled';
                }

                // Fetch final results
                await fetchResults();

                // Reset UI
                setScanUI('idle');
                dom.scanBtn.classList.remove('btn--scanning');
                setScanButtonText('Scan Network');
                updateScanButtonState();

                if (data.status === 'complete') {
                    showToast(
                        'Scan complete. ' + state.devices.length + ' device' +
                        (state.devices.length !== 1 ? 's' : '') + ' found.',
                        'success'
                    );
                } else if (data.status === 'cancelled') {
                    showToast(
                        'Scan cancelled. ' + state.devices.length + ' device' +
                        (state.devices.length !== 1 ? 's' : '') + ' found so far.',
                        'info'
                    );
                } else if (data.status === 'error') {
                    showError('Scan error: ' + (data.error || 'An unknown error occurred.'), 'error');
                }
            }
        } catch (err) {
            console.error('Poll error:', err);
        }
    }

    /* ------------------------------------------------------------------
       Fetch & Merge Results
       ------------------------------------------------------------------ */

    async function fetchResults() {
        try {
            const res = await fetch(API_BASE + '/api/scan/results');
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const newDevices = await res.json();

            const oldIps = new Set(state.devices.map(function (d) { return d.ip; }));
            const newIps = new Set(newDevices.map(function (d) { return d.ip; }));

            // Remove nodes that are no longer present
            oldIps.forEach(function (ip) {
                if (!newIps.has(ip)) {
                    removeNodeFromGraph(ip);
                }
            });

            // Add new nodes
            newDevices.forEach(function (device) {
                if (!oldIps.has(device.ip)) {
                    addNodeToGraph(device);
                }
            });

            state.devices = newDevices;
            updateDeviceList(state.devices);
            updateEmptyState();
            rebuildEdges();

            // Fit graph after new additions
            if (state.cy) {
                setTimeout(function () {
                    state.cy.fit(undefined, 40);
                }, 100);
            }
        } catch (err) {
            console.error('Fetch results error:', err);
            showError('Failed to fetch scan results: ' + err.message, 'error');
        }
    }

    /* ------------------------------------------------------------------
       Cytoscape.js Initialization
       ------------------------------------------------------------------ */

    function initCytoscape() {
        // Error boundary: show a visible message if cytoscape.js failed to load
        if (typeof cytoscape === 'undefined') {
            console.error('Cytoscape.js is not loaded.');
            dom.emptyState.querySelector('.empty-state-text').textContent = 'Graph library failed to load.';
            dom.emptyState.querySelector('.empty-state-subtext').textContent =
                'Reload the page. If the problem persists, check that /vendor/cytoscape.min.js is present.';
            return;
        }

        try {
            state.cy = cytoscape({
                container: dom.cy,
                elements: [],
                style: cyStylesheet,
                layout: { name: 'preset' },
                minZoom: 0.3,
                maxZoom: 3,
                zoomingEnabled: true,
                panningEnabled: true,
                boxSelectionEnabled: false,
                autoungrabify: false, // Allow dragging for organic feel
                wheelSensitivity: 0.3,
            });
        } catch (err) {
            console.error('Cytoscape init failed:', err);
            dom.emptyState.querySelector('.empty-state-text').textContent = 'Graph failed to initialise.';
            dom.emptyState.querySelector('.empty-state-subtext').textContent = err.message || 'Unknown error.';
            return;
        }

        // Node click: show detail panel
        state.cy.on('tap', 'node', function (evt) {
            var node = evt.target;
            var ip = node.data('ip');
            var device = state.devices.find(function (d) { return d.ip === ip; });
            if (device) {
                showDetailPanel(device);
                highlightDeviceInList(ip);
            }
        });

        // Background click: hide detail panel
        state.cy.on('tap', function (evt) {
            if (evt.target === state.cy) {
                hideDetailPanel();
                clearDeviceListHighlight();
            }
        });

        // ResizeObserver: notify Cytoscape when the graph container changes size
        // (happens on browser zoom, window resize, detail panel open/close).
        // Without this, Cytoscape uses stale canvas dimensions after a resize.
        if (typeof ResizeObserver !== 'undefined') {
            var _resizeObserver = new ResizeObserver(function () {
                if (state.cy) {
                    state.cy.resize();
                    // Re-fit only if no node is selected (avoid jarring jumps)
                    if (state.cy.$(':selected').length === 0 && state.cy.nodes().length > 0) {
                        state.cy.fit(undefined, 40);
                    }
                }
            });
            _resizeObserver.observe(dom.cy);
        }
    }

    /* ------------------------------------------------------------------
       Graph Manipulation
       ------------------------------------------------------------------ */

    function addNodeToGraph(device) {
        if (!state.cy) return;

        var nodeId = 'node-' + device.ip.replace(/\./g, '-');

        state.cy.add({
            data: {
                id: nodeId,
                label: (device.hostname && device.hostname !== device.ip) 
                    ? device.hostname : (device.label || device.ip),
                ip: device.ip,
                color: device.color || '#6b7280',
                shape: device.shape || 'circle',
                mac: device.mac || '',
                type: device.type || 'Unknown',
                type_key: device.type_key || 'unknown',
                os_hint: device.os_hint || 'Unknown',
                ports: device.ports || [],
                is_self: !!device.is_self,
            },
            classes: 'new-node',
        });

        // Trigger fade-in animation
        var addedNode = state.cy.$('#' + nodeId);
        addedNode.addClass('new-node');
        requestAnimationFrame(function () {
            addedNode.addClass('faded-in');
        });
    }

    function removeNodeFromGraph(ip) {
        if (!state.cy) return;
        var nodeId = 'node-' + ip.replace(/\./g, '-');
        var node = state.cy.$('#' + nodeId);
        if (node.length > 0) {
            node.connectedEdges().remove();
            node.remove();
        }
    }

    function rebuildEdges() {
        if (!state.cy) return;

        // Remove all existing edges
        state.cy.edges().remove();

        // Find self node
        var selfNode = null;
        var gatewayNode = null;
        var nodes = state.cy.nodes();

        nodes.each(function (n) {
            if (n.data('is_self')) {
                selfNode = n;
            }
            if (n.data('type_key') === 'router') {
                gatewayNode = n;
            }
        });

        // Determine center node for edges
        var centerNode = selfNode || gatewayNode;

        // If no center, pick the first node
        if (!centerNode && nodes.length > 0) {
            centerNode = nodes[0];
        }

        if (!centerNode) return;

        // Connect all other nodes to center
        var edgeIdCounter = 0;
        nodes.each(function (n) {
            if (n.id() !== centerNode.id()) {
                var hasPorts = n.data('ports') && n.data('ports').length > 0;
                var edgeColor = n.data('color') || 'rgba(255, 255, 255, 0.5)';
                state.cy.add({
                    data: {
                        id: 'edge-' + (edgeIdCounter++),
                        source: centerNode.id(),
                        target: n.id(),
                        color: edgeColor,
                        width: hasPorts ? 1.5 : 1,
                    },
                });
            }
        });

        // If we have both self and gateway, connect them
        if (selfNode && gatewayNode && selfNode.id() !== gatewayNode.id()) {
            var existingEdge = state.cy.edges().filter(function (e) {
                return e.data('source') === selfNode.id() && e.data('target') === gatewayNode.id();
            });
            if (existingEdge.length === 0) {
                state.cy.add({
                    data: {
                        id: 'edge-self-gw',
                        source: selfNode.id(),
                        target: gatewayNode.id(),
                        color: selfNode.data('color') || 'rgba(255, 255, 255, 0.5)',
                        width: 2,
                    },
                });
            }
        }

        // Apply organic force-directed layout
        if (nodes.length > 1) {
            state.cy.layout({
                name: 'cose',
                animate: true,
                animationDuration: 600,
                nodeRepulsion: function( node ){ return 400000; },
                idealEdgeLength: function( edge ){ return 100; },
                edgeElasticity: function( edge ){ return 100; },
                gravity: 0.2,
                numIter: 1000,
                fit: true,
                padding: 50,
            }).run();
        }
    }

    function focusNode(ip) {
        if (!state.cy) return;
        var nodeId = 'node-' + ip.replace(/\./g, '-');
        var node = state.cy.$('#' + nodeId);
        if (node.length > 0) {
            state.cy.animate({
                center: { eles: node },
                zoom: 1.5,
                duration: 400,
                easing: 'ease-in-out-cubic',
            });
            state.cy.elements().unselect();
            node.select();
        }
    }

    /* ------------------------------------------------------------------
       Device List
       ------------------------------------------------------------------ */

    function updateDeviceList(devices) {
        dom.deviceList.innerHTML = '';

        devices.forEach(function (device) {
            var li = document.createElement('li');
            li.className = 'device-list-item';
            if (device.is_self) {
                li.classList.add('device-list-item--self');
            }
            li.dataset.ip = device.ip;

            var dot = document.createElement('span');
            dot.className = 'device-dot';
            dot.style.background = device.color || '#6b7280';

            var info = document.createElement('div');
            info.className = 'device-list-info';

            var ipSpan = document.createElement('span');
            ipSpan.className = 'device-list-ip';
            ipSpan.textContent = device.hostname || device.ip;

            var typeSpan = document.createElement('span');
            typeSpan.className = 'device-list-type';
            var typeLabel = device.type || 'Unknown';
            if (device.vendor) typeLabel = device.vendor;
            if (device.is_self) {
                typeLabel += ' (This Device)';
            }
            if (device.arp_only) {
                typeLabel += ' [ARP]';
            }
            typeSpan.textContent = typeLabel;

            info.appendChild(ipSpan);
            info.appendChild(typeSpan);
            li.appendChild(dot);
            li.appendChild(info);

            li.addEventListener('click', function () {
                focusNode(device.ip);
                showDetailPanel(device);
                highlightDeviceInList(device.ip);
            });

            dom.deviceList.appendChild(li);
        });
    }

    function highlightDeviceInList(ip) {
        var items = dom.deviceList.querySelectorAll('.device-list-item');
        items.forEach(function (item) {
            item.classList.remove('device-list-item--active');
            if (item.dataset.ip === ip) {
                item.classList.add('device-list-item--active');
                item.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
        });
    }

    function clearDeviceListHighlight() {
        var items = dom.deviceList.querySelectorAll('.device-list-item');
        items.forEach(function (item) {
            item.classList.remove('device-list-item--active');
        });
    }

    function updateDeviceCountText(count) {
        if (typeof count === 'number') {
            dom.deviceCount.textContent = count + ' device' + (count !== 1 ? 's' : '') + ' found';
        }
    }

    /* ------------------------------------------------------------------
       Detail Panel
       ------------------------------------------------------------------ */

    function showDetailPanel(device) {
        state.selectedDeviceIp = device.ip;

        // Hostname
        if (device.hostname && device.hostname !== device.ip) {
            dom.detailHostname.textContent = device.hostname;
            dom.detailHostname.className = 'detail-value';
        } else {
            dom.detailHostname.textContent = 'Not resolved';
            dom.detailHostname.className = 'detail-value detail-value--none';
        }

        // IP
        dom.detailIp.textContent = device.ip || '-';
        dom.detailIp.className = 'detail-value';

        // MAC
        if (device.mac) {
            dom.detailMac.textContent = device.mac.toUpperCase();
            dom.detailMac.className = 'detail-value';
        } else {
            dom.detailMac.textContent = 'Not detected';
            dom.detailMac.className = 'detail-value detail-value--none';
        }

        // Vendor
        if (device.vendor) {
            dom.detailVendor.textContent = device.vendor;
            dom.detailVendor.className = 'detail-value';
        } else {
            dom.detailVendor.textContent = 'Unknown';
            dom.detailVendor.className = 'detail-value detail-value--none';
        }

        // Type
        dom.detailType.textContent = device.type || 'Unknown';
        dom.detailType.className = 'detail-value';

        // OS Hint
        if (device.os_hint) {
            dom.detailOs.textContent = device.os_hint;
            dom.detailOs.className = 'detail-value';
        } else {
            dom.detailOs.textContent = 'Unknown';
            dom.detailOs.className = 'detail-value detail-value--none';
        }

        // Services (human-readable names instead of raw port numbers)
        if (device.services && device.services.length > 0) {
            dom.detailServices.textContent = device.services.join(', ');
            dom.detailServices.className = 'detail-value';
        } else {
            dom.detailServices.textContent = 'None detected';
            dom.detailServices.className = 'detail-value detail-value--none';
        }

        // Open Ports
        if (device.ports && device.ports.length > 0) {
            dom.detailPorts.textContent = device.ports.join(', ');
            dom.detailPortsField.style.display = 'flex';
        } else {
            dom.detailPortsField.style.display = 'none';
        }

        // HTTP Title
        if (device.http_title) {
            dom.detailHttpTitle.textContent = device.http_title;
            dom.detailHttpField.style.display = 'flex';
        } else {
            dom.detailHttpField.style.display = 'none';
        }

        // Discovery method
        if (device.arp_only) {
            dom.detailDiscovery.textContent = 'ARP only (no open ports detected)';
            dom.detailDiscovery.className = 'detail-value detail-value--arp';
            dom.detailDiscoveryField.style.display = 'flex';
        } else {
            dom.detailDiscovery.textContent = 'TCP scan (' + (device.ports || []).length + ' ports open)';
            dom.detailDiscovery.className = 'detail-value';
            dom.detailDiscoveryField.style.display = 'flex';
        }

        // Type badge
        var typeKey = device.type_key || 'unknown';
        dom.detailTypeBadge.textContent = device.type || 'Unknown';
        dom.detailTypeBadge.style.background = (device.color || '#6b7280') + '22';
        dom.detailTypeBadge.style.color = device.color || '#6b7280';
        dom.detailTypeBadge.style.border = '1px solid ' + (device.color || '#6b7280') + '33';

        // Self indicator
        if (device.is_self) {
            dom.detailSelfField.style.display = 'flex';
        } else {
            dom.detailSelfField.style.display = 'none';
        }

        // Show panel
        dom.detailPanel.classList.remove('detail-panel--hidden');
        dom.detailPanel.classList.add('detail-panel--visible');
    }

    function hideDetailPanel() {
        dom.detailPanel.classList.remove('detail-panel--visible');
        dom.detailPanel.classList.add('detail-panel--hidden');
        state.selectedDeviceIp = null;
        clearDeviceListHighlight();
        if (state.cy) {
            state.cy.elements().unselect();
        }
    }

    /* ------------------------------------------------------------------
       Empty State
       ------------------------------------------------------------------ */

    function updateEmptyState() {
        if (state.devices.length > 0) {
            dom.emptyState.classList.add('empty-state--hidden');
        } else {
            dom.emptyState.classList.remove('empty-state--hidden');
        }
    }

    /* ------------------------------------------------------------------
       Toast / Error Notifications
       ------------------------------------------------------------------ */

    function showToast(message, type, prefix) {
        type = type || 'info';
        var toast = document.createElement('div');
        toast.className = 'toast toast--' + type;
        // Bug Fix: stamp a data-prefix so removeToastsByPrefix can target them
        if (prefix) {
            toast.dataset.toastPrefix = prefix;
        }

        var iconMap = {
            error: '\u2717',
            warning: '\u26A0',
            success: '\u2713',
            info: '\u2139',
        };

        var icon = document.createElement('span');
        icon.className = 'toast-icon';
        icon.textContent = iconMap[type] || iconMap.info;

        var text = document.createElement('span');
        text.textContent = message;

        toast.appendChild(icon);
        toast.appendChild(text);
        dom.toastContainer.appendChild(toast);

        // Auto-dismiss
        setTimeout(function () {
            removeToast(toast);
        }, TOAST_DURATION_MS);
    }

    function showError(message, type) {
        type = type || 'error';
        showToast(message, type);
    }

    function removeToast(toast) {
        if (!toast || !toast.parentNode) return;
        toast.classList.add('toast--removing');
        setTimeout(function () {
            if (toast.parentNode) {
                toast.parentNode.removeChild(toast);
            }
        }, 300);
    }

    function removeToastsByPrefix(prefix) {
        // Bug Fix: was a no-op. Now finds toasts by data-toast-prefix and removes them.
        var toasts = dom.toastContainer.querySelectorAll('[data-toast-prefix="' + prefix + '"]');
        toasts.forEach(function (t) { removeToast(t); });
    }

})();
