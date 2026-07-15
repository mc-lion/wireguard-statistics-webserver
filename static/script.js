/**
 * ============================================================================
 * WireGuard Statistics - Frontend Application
 * All JavaScript logic for fetching data and rendering the UI
 * ============================================================================
 */

// ----------------------------------------------------------------------------
// Global state
// ----------------------------------------------------------------------------

/** @type {Chart|null} - Chart.js instance for traffic graph */
let chart = null;

/** @type {string|null} - Currently selected peer public key */
let currentPeer = null;

/** @type {string} - Selected time range (e.g., "1h", "24h", "7d", "30d", "90d") */
let currentRange = "7d";

// ----------------------------------------------------------------------------
// Helper Functions
// ----------------------------------------------------------------------------

/**
 * Format bytes to human-readable string (e.g., "1.5 MB")
 * @param {number} bytes - Number of bytes to format
 * @returns {string} Human-readable formatted string
 */
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    const val = (bytes / Math.pow(k, i)).toFixed(i > 0 ? 1 : 0);
    return val + ' ' + units[i];
}

/**
 * Truncate a public key for display purposes
 * @param {string} key - Full public key
 * @param {number} prefixLen - Number of characters to show at start
 * @param {number} suffixLen - Number of characters to show at end
 * @returns {string} Truncated key with ellipsis
 */
function truncateKey(key, prefixLen = 12, suffixLen = 4) {
    if (!key) return '';
    if (key.length <= prefixLen + suffixLen + 3) return key;
    return key.substring(0, prefixLen) + '…' + key.substring(key.length - suffixLen);
}

/**
 * Escape HTML special characters to prevent XSS
 * @param {string} str - String to escape
 * @returns {string} Escaped string
 */
function escapeHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

// ----------------------------------------------------------------------------
// Peer Loading Functions
// ----------------------------------------------------------------------------

/**
 * Load the list of all peers with their latest connection status
 * Fetches from /api/peers and renders the peer list
 */
async function loadPeers() {
    try {
        const res = await fetch('/api/peers');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const peers = await res.json();

        // Update peer count
        document.getElementById('peerCount').textContent = `(${peers.length})`;

        const container = document.getElementById('peerList');
        container.innerHTML = '';

        peers.forEach(p => {
            const div = document.createElement('div');
            div.className = 'peer-item';
            if (currentPeer === p.publicKey) {
                div.classList.add('active');
            }

            // Status dot (green/red)
            const dot = document.createElement('span');
            dot.className = 'status-dot ' + (p.isConnected ? 'status-online' : 'status-offline');

            // User name (bold)
            const nameSpan = document.createElement('span');
            nameSpan.className = 'user-name';
            nameSpan.textContent = p.userName || truncateKey(p.publicKey);

            // Department badge (if available)
            let deptSpan = null;
            if (p.department) {
                deptSpan = document.createElement('span');
                deptSpan.className = 'user-dept';
                deptSpan.textContent = escapeHtml(p.department);
            }

            // Interface name (small, subtle)
            const ifaceSpan = document.createElement('span');
            ifaceSpan.className = 'interface-name';
            ifaceSpan.textContent = p.interface;

            // Assemble the peer item
            div.appendChild(dot);
            div.appendChild(nameSpan);
            if (deptSpan) div.appendChild(deptSpan);
            div.appendChild(ifaceSpan);

            // Store public key as data attribute for click handler
            div.dataset.pubkey = p.publicKey;

            // Click handler
            div.addEventListener('click', () => selectPeer(p.publicKey));

            container.appendChild(div);
        });

        // If no peer is selected yet, auto-select the first one
        if (peers.length > 0 && !currentPeer) {
            selectPeer(peers[0].publicKey);
        }
    } catch (err) {
        console.error('Failed to load peers:', err);
        const container = document.getElementById('peerList');
        container.innerHTML = '<p class="error-message">⚠️ Could not load peer list. Check server.</p>';
    }
}

// ----------------------------------------------------------------------------
// Peer Selection
// ----------------------------------------------------------------------------

/**
 * Select a peer and load its traffic chart
 * @param {string} pubkey - Public key of the peer to select
 */
function selectPeer(pubkey) {
    currentPeer = pubkey;

    // Find the user name from the DOM
    const items = document.querySelectorAll('.peer-item');
    let userName = truncateKey(pubkey);
    items.forEach(el => {
        el.classList.toggle('active', el.dataset.pubkey === pubkey);
        if (el.dataset.pubkey === pubkey) {
            const nameEl = el.querySelector('.user-name');
            if (nameEl) userName = nameEl.textContent;
        }
    });

    // Update the selected peer label
    document.getElementById('selectedPeer').textContent = userName;

    // Load the chart data with current range
    loadStats(pubkey, currentRange);
}

// ----------------------------------------------------------------------------
// Traffic Chart Functions
// ----------------------------------------------------------------------------

/**
 * Fetch traffic data and render the chart
 * @param {string} pubkey - Public key of the peer
 * @param {string} range - Time range (e.g., "1h", "24h", "7d", "30d", "90d")
 */
async function loadStats(pubkey, range) {
    try {
        const res = await fetch(`/api/peer/${pubkey}/stats?range=${range}`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        // Prepare data for Chart.js
        const labels = data.map(d => new Date(d.time).toLocaleString('en-US', {
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        }));
        const rx = data.map(d => d.rx);
        const tx = data.map(d => d.tx);

        // Destroy previous chart if exists
        if (chart) {
            chart.destroy();
        }

        const ctx = document.getElementById('trafficChart').getContext('2d');
        chart = new Chart(ctx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [
                    {
                        label: 'RX (bytes)',
                        data: rx,
                        borderColor: '#1e88e5',
                        backgroundColor: 'rgba(30, 136, 229, 0.05)',
                        fill: true,
                        tension: 0.2,
                        pointRadius: 1.5
                    },
                    {
                        label: 'TX (bytes)',
                        data: tx,
                        borderColor: '#fb8c00',
                        backgroundColor: 'rgba(251, 140, 0, 0.05)',
                        fill: true,
                        tension: 0.2,
                        pointRadius: 1.5
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { intersect: false, mode: 'index' },
                plugins: {
                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                return context.dataset.label + ': ' + formatBytes(context.parsed.y);
                            }
                        }
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            callback: function(value) {
                                return formatBytes(value);
                            }
                        }
                    }
                }
            }
        });

    } catch (err) {
        console.error('Failed to load stats:', err);
        const container = document.getElementById('trafficChart');
        container.innerHTML = '<p class="error-message">⚠️ Could not load traffic data.</p>';
    }
}

// ----------------------------------------------------------------------------
// Top Peers Functions
// ----------------------------------------------------------------------------

/**
 * Load the top 10 peers by traffic for today
 * Fetches from /api/top and renders the table
 */
async function loadTopPeers() {
    try {
        const res = await fetch('/api/top');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const top = await res.json();

        let html = '';
        if (top.length === 0) {
            html = '<p class="info-message">No traffic recorded today.</p>';
        } else {
            html = `
                <table>
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>User / Peer</th>
                            <th>Traffic Today</th>
                        </tr>
                    </thead>
                    <tbody>
            `;
            top.forEach((p, i) => {
                const displayName = escapeHtml(p.userName || truncateKey(p.publicKey));
                const shortKey = truncateKey(p.publicKey, 20, 0);
                html += `
                    <tr>
                        <td>${i + 1}</td>
                        <td>
                            <strong>${displayName}</strong>
                            <span class="key-code" style="margin-left:8px;">${shortKey}</span>
                        </td>
                        <td><strong>${formatBytes(p.totalTraffic)}</strong></td>
                    </tr>
                `;
            });
            html += `
                    </tbody>
                </table>
            `;
        }
        document.getElementById('topPeers').innerHTML = html;
    } catch (err) {
        console.error('Failed to load top peers:', err);
        document.getElementById('topPeers').innerHTML = '<p class="error-message">⚠️ Could not load top peers.</p>';
    }
}

// ----------------------------------------------------------------------------
// Time Range Selection
// ----------------------------------------------------------------------------

/**
 * Change the time range for the traffic chart
 * @param {string} range - New range (e.g., "1h", "24h", "7d", "30d", "90d")
 */
function changeRange(range) {
    currentRange = range;

    // Update button active state
    document.querySelectorAll('.btn-group button').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.range === range);
    });

    // Reload chart if a peer is selected
    if (currentPeer) {
        loadStats(currentPeer, range);
    }
}

// ----------------------------------------------------------------------------
// Initialization
// ----------------------------------------------------------------------------

/**
 * Initialize the application:
 * - Attach event listeners
 * - Load initial data
 * - Start auto-refresh
 */
function init() {
    // Attach click listeners to the time-range buttons
    document.querySelectorAll('.btn-group button').forEach(btn => {
        btn.addEventListener('click', () => {
            changeRange(btn.dataset.range);
        });
    });

    // Load all data
    loadPeers();
    loadTopPeers();

    // Auto-refresh status every 30 seconds (only updates peer list)
    setInterval(loadPeers, 30000);
}

// ----------------------------------------------------------------------------
// Run when the DOM is fully loaded
// ----------------------------------------------------------------------------

document.addEventListener('DOMContentLoaded', init);