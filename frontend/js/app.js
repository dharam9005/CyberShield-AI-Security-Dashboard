/**
 * CyberShield — Main Application Controller
 * Handles navigation, API calls, clock, notifications, and initialization.
 */

const API_BASE = '';  // Same origin

const App = {
    currentPanel: 'ids',

    init() {
        this.setupNavigation();
        this.startClock();
        this.checkHealth();
        
        // Auto-train IDS model
        IDS.loadStats();
        BC.refreshChain();
        BC.loadStats();
        RW.loadStats();
        NET.loadTopology();
        NET.loadFirewallRules();
    },

    // === Navigation ===
    setupNavigation() {
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', () => {
                const panel = item.dataset.panel;
                this.switchPanel(panel);
            });
        });
    },

    switchPanel(panelId) {
        // Update nav active state
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        const navItem = document.querySelector(`[data-panel="${panelId}"]`);
        if (navItem) navItem.classList.add('active');

        // Update panels
        document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
        const panel = document.getElementById(`panel-${panelId}`);
        if (panel) panel.classList.add('active');

        // Update header
        const titles = {
            ids: ['AI Intrusion Detection', 'CyberShield / IDS'],
            blockchain: ['Blockchain Integrity', 'CyberShield / Blockchain'],
            ransomware: ['Ransomware Detection', 'CyberShield / Ransomware'],
            network: ['Network Simulator', 'CyberShield / Network']
        };
        const [title, breadcrumb] = titles[panelId] || ['Dashboard', 'CyberShield'];
        document.getElementById('header-title').textContent = title;
        document.getElementById('header-breadcrumb').textContent = breadcrumb;

        this.currentPanel = panelId;

        // Refresh data for the panel
        if (panelId === 'network') NET.drawNetwork();
    },

    // === Clock ===
    startClock() {
        const update = () => {
            const now = new Date();
            document.getElementById('header-clock').textContent = 
                now.toLocaleTimeString('en-US', { hour12: false });
        };
        update();
        setInterval(update, 1000);
    },

    // === API Helper ===
    async api(endpoint, options = {}) {
        try {
            const url = `${API_BASE}${endpoint}`;
            const config = {
                headers: { 'Content-Type': 'application/json' },
                ...options
            };
            if (config.body && typeof config.body === 'object') {
                config.body = JSON.stringify(config.body);
            }
            const response = await fetch(url, config);
            return await response.json();
        } catch (error) {
            console.error(`API Error (${endpoint}):`, error);
            return { success: false, error: error.message };
        }
    },

    // === Toast Notifications ===
    toast(message, type = 'info') {
        const container = document.getElementById('toastContainer');
        const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
        
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.innerHTML = `
            <span class="toast-icon">${icons[type] || 'ℹ️'}</span>
            <span>${message}</span>
        `;
        container.appendChild(toast);
        
        setTimeout(() => {
            if (toast.parentNode) toast.remove();
        }, 4000);
    },

    // === Threat Level ===
    updateThreatLevel(level) {
        const indicator = document.getElementById('threat-indicator');
        const text = document.getElementById('threat-text');
        
        indicator.className = 'threat-indicator';
        if (level === 'safe') {
            indicator.classList.add('safe');
            text.textContent = 'SECURE';
        } else if (level === 'warning') {
            indicator.classList.add('warning');
            text.textContent = 'WARNING';
        } else if (level === 'danger') {
            indicator.classList.add('danger');
            text.textContent = 'THREAT DETECTED';
        }
    },

    // === Health Check ===
    async checkHealth() {
        const res = await this.api('/health');
        if (res.status === 'running') {
            console.log('🛡️ CyberShield backend is running');
        }
    },

    // === Utility ===
    formatTime(timestamp) {
        if (!timestamp) return '--:--:--';
        const d = new Date(timestamp * 1000);
        return d.toLocaleTimeString('en-US', { hour12: false });
    },

    truncateHash(hash, len = 12) {
        if (!hash) return '';
        return hash.substring(0, len) + '...';
    }
};
