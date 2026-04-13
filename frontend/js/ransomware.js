/**
 * CyberShield — Ransomware Detection Module
 * Handles file scanning, entropy analysis, and attack simulation visualization.
 */

const RW = {
    entropyChart: null,
    scanResults: [],

    // === Scan File ===
    async scanFile() {
        const filename = document.getElementById('rw-filename').value.trim();
        const content = document.getElementById('rw-content').value;

        if (!content) {
            App.toast('Please enter file content to scan', 'warning');
            return;
        }

        const res = await App.api('/api/ransomware/scan', {
            method: 'POST',
            body: { filename: filename || 'unknown_file', content }
        });

        if (res.success) {
            this.scanResults.unshift(res.result);
            this.renderResults();
            this.updateEntropyChart();
            this.loadStats();

            const r = res.result;
            const type = r.risk_level === 'CRITICAL' ? 'error' : 
                         r.risk_level === 'HIGH' ? 'error' :
                         r.risk_level === 'MEDIUM' ? 'warning' : 'success';
            App.toast(`${r.risk_info.label}: ${r.filename} (Risk: ${r.risk_score}%)`, type);

            if (r.risk_level === 'CRITICAL' || r.risk_level === 'HIGH') {
                App.updateThreatLevel('danger');
            }
        }
    },

    // === Scan Sample Files ===
    async scanSamples() {
        App.toast('Scanning sample files...', 'info');
        
        const res = await App.api('/api/ransomware/scan-samples');
        if (res.success && res.results) {
            res.results.forEach(r => this.scanResults.unshift(r));
            this.renderResults();
            this.updateEntropyChart();
            this.loadStats();
            App.toast(`Scanned ${res.count} sample files`, 'success');
        }
    },

    // === Render Results ===
    renderResults() {
        const container = document.getElementById('rw-results');
        
        if (this.scanResults.length === 0) {
            container.innerHTML = '<div class="empty-state"><div class="empty-icon">📄</div><p>No scans yet</p></div>';
            return;
        }

        let html = '';
        this.scanResults.slice(0, 20).forEach(r => {
            html += `
                <div class="scan-result ${r.risk_level.toLowerCase()}">
                    <div class="scan-header">
                        <span class="scan-filename">${r.filename}</span>
                        <span class="badge ${r.risk_level.toLowerCase()}">${r.risk_level} (${r.risk_score}%)</span>
                    </div>
                    <div class="entropy-meter">
                        <div class="entropy-fill" style="width:${r.entropy_percentage}%;background:linear-gradient(90deg, 
                            ${r.risk_score < 25 ? '#00cc66, #00ff88' : 
                              r.risk_score < 50 ? '#cc9900, #ffd700' : 
                              r.risk_score < 75 ? '#cc6600, #ff8c00' : 
                              '#cc0033, #ff3366'})"></div>
                    </div>
                    <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-muted);margin-bottom:10px">
                        <span>Entropy: ${r.entropy}/${r.entropy_max}</span>
                        <span>${r.entropy_percentage}%</span>
                    </div>
                    <ul class="scan-findings">
                        ${r.findings.map(f => `<li>${f}</li>`).join('')}
                    </ul>
                    <div style="margin-top:10px;font-size:12px;color:var(--text-secondary)">
                        💡 ${r.recommendation}
                    </div>
                </div>
            `;
        });

        container.innerHTML = html;
    },

    // === Entropy Chart ===
    updateEntropyChart() {
        const recent = this.scanResults.slice(0, 10).reverse();
        
        if (recent.length === 0) return;

        const labels = recent.map(r => r.filename.substring(0, 15));
        const entropies = recent.map(r => r.entropy);
        const riskScores = recent.map(r => r.risk_score);

        if (this.entropyChart) {
            this.entropyChart.data.labels = labels;
            this.entropyChart.data.datasets[0].data = entropies;
            this.entropyChart.data.datasets[1].data = riskScores;
            this.entropyChart.update('none');
        } else {
            const ctx = document.getElementById('rw-entropy-chart').getContext('2d');
            this.entropyChart = new Chart(ctx, {
                type: 'bar',
                data: {
                    labels,
                    datasets: [
                        {
                            label: 'Entropy',
                            data: entropies,
                            backgroundColor: entropies.map(e => 
                                e > 7 ? 'rgba(255,51,102,0.6)' :
                                e > 6 ? 'rgba(255,140,0,0.6)' :
                                e > 5 ? 'rgba(255,215,0,0.6)' :
                                'rgba(0,255,136,0.6)'
                            ),
                            borderRadius: 6,
                            maxBarThickness: 30
                        },
                        {
                            label: 'Risk Score',
                            data: riskScores,
                            type: 'line',
                            borderColor: '#ff3366',
                            backgroundColor: 'rgba(255,51,102,0.1)',
                            pointBackgroundColor: '#ff3366',
                            pointRadius: 4,
                            tension: 0.3,
                            yAxisID: 'y1'
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            labels: {
                                color: '#9ca3af',
                                font: { family: "'JetBrains Mono', monospace", size: 11 }
                            }
                        }
                    },
                    scales: {
                        x: {
                            ticks: { color: '#6b7280', font: { size: 10 } },
                            grid: { color: 'rgba(255,255,255,0.04)' }
                        },
                        y: {
                            title: { display: true, text: 'Entropy', color: '#6b7280' },
                            max: 8,
                            ticks: { color: '#6b7280' },
                            grid: { color: 'rgba(255,255,255,0.04)' }
                        },
                        y1: {
                            position: 'right',
                            title: { display: true, text: 'Risk %', color: '#6b7280' },
                            max: 100,
                            ticks: { color: '#6b7280' },
                            grid: { display: false }
                        }
                    }
                }
            });
        }
    },

    // === Demo Attack ===
    async runDemo() {
        const container = document.getElementById('rw-demo-timeline');
        container.innerHTML = '<div style="text-align:center;padding:20px"><span class="spinner"></span> Simulating attack...</div>';

        const res = await App.api('/api/ransomware/demo');
        if (!res.success) return;

        const attack = res.result;
        container.innerHTML = '';

        // Add events one by one with animation
        for (let i = 0; i < attack.events.length; i++) {
            await new Promise(resolve => setTimeout(resolve, 600));
            
            const event = attack.events[i];
            const severityClass = event.severity.toLowerCase();

            const el = document.createElement('div');
            el.className = `attack-event ${severityClass}`;
            el.innerHTML = `
                <div class="event-phase">${event.phase} — T+${event.time_offset}s</div>
                <div class="event-text">${event.event}</div>
                <div class="event-detail">${event.details}</div>
            `;
            container.appendChild(el);
            container.scrollTop = container.scrollHeight;
        }

        // Summary
        const summary = document.createElement('div');
        summary.style.cssText = 'margin-top:16px;padding:14px;background:var(--red-dim);border:1px solid rgba(255,51,102,0.2);border-radius:var(--radius-md);font-size:12px';
        summary.innerHTML = `
            <strong style="color:var(--red)">Attack Summary</strong><br>
            Family: ${attack.ransomware_family}<br>
            Files Affected: ${attack.files_affected}<br>
            Ransom: ${attack.ransom_amount}<br>
            Detection Time: ${attack.detection_time}<br>
            <em style="color:var(--text-muted)">${attack.message}</em>
        `;
        container.appendChild(summary);

        App.toast('⚠️ Ransomware attack simulation complete', 'warning');
        App.updateThreatLevel('danger');
    },

    // === Load Stats ===
    async loadStats() {
        const res = await App.api('/api/ransomware/stats');
        if (!res.success) return;

        const s = res.stats;
        document.getElementById('rw-total-scans').textContent = s.total_scans;
        document.getElementById('rw-threats').textContent = s.threats_found;
        document.getElementById('rw-safe').textContent = s.total_scans - s.threats_found;
        document.getElementById('rw-rate').textContent = s.detection_rate + '%';
        document.getElementById('rw-badge').textContent = s.threats_found;
    }
};
