/**
 * CyberShield — Intrusion Detection System Module
 * Handles IDS model training, live traffic monitoring, and visualization.
 */

const IDS = {
    chart: null,
    liveInterval: null,
    isLive: false,
    trafficData: [],

    // === Train Model ===
    async trainModel() {
        const btn = document.getElementById('btn-train-ids');
        btn.innerHTML = '<span class="spinner"></span> Training...';
        btn.disabled = true;

        const res = await App.api('/api/ids/train', { method: 'POST' });
        
        btn.innerHTML = '🤖 Train Model';
        btn.disabled = false;

        if (res.success) {
            const m = res.metrics;
            App.toast(`Model trained! Accuracy: ${m.accuracy}%`, 'success');
            document.getElementById('ids-accuracy').textContent = m.accuracy + '%';
            document.getElementById('model-status').textContent = 'Trained';
            
            // Update metric bars
            this.updateMetricBar('precision', m.precision);
            this.updateMetricBar('recall', m.recall);
            this.updateMetricBar('f1', m.f1_score);
            this.updateMetricBar('accuracy', m.accuracy);
        } else {
            App.toast('Training failed: ' + (res.error || 'Unknown error'), 'error');
        }
    },

    updateMetricBar(name, value) {
        const bar = document.getElementById(`metric-${name}`);
        const val = document.getElementById(`metric-${name}-val`);
        if (bar) bar.style.width = value + '%';
        if (val) val.textContent = value + '%';
    },

    // === Live Traffic ===
    async startLiveTraffic() {
        if (this.isLive) return;
        this.isLive = true;
        
        document.getElementById('btn-live-traffic').style.display = 'none';
        document.getElementById('btn-stop-traffic').style.display = 'inline-flex';
        
        App.toast('Live traffic monitoring started', 'info');
        
        this.liveInterval = setInterval(() => this.fetchLiveTraffic(), 2000);
        this.fetchLiveTraffic();
    },

    stopLiveTraffic() {
        this.isLive = false;
        clearInterval(this.liveInterval);
        
        document.getElementById('btn-live-traffic').style.display = 'inline-flex';
        document.getElementById('btn-stop-traffic').style.display = 'none';
        
        App.toast('Live traffic monitoring stopped', 'warning');
    },

    async fetchLiveTraffic() {
        const res = await App.api('/api/ids/live?count=3');
        if (!res.success) return;

        res.traffic.forEach(t => {
            this.trafficData.push(t);
            if (this.trafficData.length > 100) this.trafficData.shift();
            this.addLogEntry(t);
        });

        this.updateStats();
        this.updateChart();

        // Check for threats
        const hasThreats = res.traffic.some(t => t.prediction !== 'normal');
        if (hasThreats) {
            App.updateThreatLevel('warning');
        }
    },

    addLogEntry(traffic) {
        const log = document.getElementById('ids-log');
        
        // Remove empty state
        const empty = log.querySelector('.empty-state');
        if (empty) empty.remove();

        const severityClass = {
            normal: 'safe', dos: 'critical', probe: 'probe',
            r2l: 'danger', u2r: 'critical'
        };

        const entry = document.createElement('div');
        entry.className = 'event-item';
        entry.innerHTML = `
            <span class="event-time">${App.formatTime(traffic.timestamp)}</span>
            <span class="event-severity"><span class="badge ${severityClass[traffic.prediction] || 'info'}">${traffic.prediction.toUpperCase()}</span></span>
            <span class="event-description">${traffic.src_ip} → ${traffic.dst_ip} | ${traffic.protocol}/${traffic.service} | ${traffic.confidence}%</span>
        `;

        log.insertBefore(entry, log.firstChild);

        // Keep max 50 visible entries
        while (log.children.length > 50) {
            log.removeChild(log.lastChild);
        }

        document.getElementById('ids-log-count').textContent = `${this.trafficData.length} entries`;
    },

    updateStats() {
        const total = this.trafficData.length;
        const normal = this.trafficData.filter(t => t.prediction === 'normal').length;
        const threats = total - normal;

        document.getElementById('ids-total').textContent = total;
        document.getElementById('ids-normal').textContent = normal;
        document.getElementById('ids-threats').textContent = threats;
        document.getElementById('ids-badge').textContent = threats > 0 ? threats : 'IDS';

        if (threats > 0) {
            document.getElementById('ids-badge').className = 'nav-badge red';
        }
    },

    // === Chart ===
    updateChart() {
        const breakdown = {};
        this.trafficData.forEach(t => {
            breakdown[t.prediction] = (breakdown[t.prediction] || 0) + 1;
        });

        const labels = Object.keys(breakdown);
        const data = Object.values(breakdown);
        const colors = {
            normal: '#00ff88',
            dos: '#ff3366',
            probe: '#a855f7',
            r2l: '#ff8c00',
            u2r: '#ffd700'
        };

        if (this.chart) {
            this.chart.data.labels = labels.map(l => l.toUpperCase());
            this.chart.data.datasets[0].data = data;
            this.chart.data.datasets[0].backgroundColor = labels.map(l => colors[l] || '#00d4ff');
            this.chart.update('none');
        } else {
            const ctx = document.getElementById('ids-chart').getContext('2d');
            this.chart = new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: labels.map(l => l.toUpperCase()),
                    datasets: [{
                        data: data,
                        backgroundColor: labels.map(l => colors[l] || '#00d4ff'),
                        borderWidth: 0,
                        hoverOffset: 8
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                color: '#9ca3af',
                                font: { family: "'JetBrains Mono', monospace", size: 11 },
                                padding: 15,
                                usePointStyle: true,
                                pointStyleWidth: 10
                            }
                        }
                    },
                    cutout: '65%'
                }
            });
        }
    },

    // === Load Stats ===
    async loadStats() {
        const res = await App.api('/api/ids/stats');
        if (!res.success) return;

        const stats = res.stats;
        if (stats.metrics && stats.metrics.accuracy) {
            document.getElementById('ids-accuracy').textContent = stats.metrics.accuracy + '%';
            this.updateMetricBar('precision', stats.metrics.precision);
            this.updateMetricBar('recall', stats.metrics.recall);
            this.updateMetricBar('f1', stats.metrics.f1_score);
            this.updateMetricBar('accuracy', stats.metrics.accuracy);
            document.getElementById('model-status').textContent = 'Trained';
        }
    },

    // === Reset ===
    async resetLog() {
        await App.api('/api/ids/reset', { method: 'POST' });
        this.trafficData = [];
        this.updateStats();
        if (this.chart) {
            this.chart.data.labels = [];
            this.chart.data.datasets[0].data = [];
            this.chart.update();
        }
        document.getElementById('ids-log').innerHTML = `
            <div class="empty-state">
                <div class="empty-icon">📡</div>
                <p>Click "Start Live Traffic" to begin monitoring</p>
            </div>
        `;
        App.updateThreatLevel('safe');
        App.toast('Detection log reset', 'info');
    }
};
