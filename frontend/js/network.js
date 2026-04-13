/**
 * CyberShield — Network Security Simulator Module
 * Canvas-based network topology visualization with attack simulation.
 */

const NET = {
    canvas: null,
    ctx: null,
    topology: null,
    animationFrame: null,
    packets: [],
    attackEffects: [],

    // Node type icons/colors
    nodeStyles: {
        cloud:    { color: '#00d4ff', icon: '🌐', radius: 22 },
        firewall: { color: '#ff8c00', icon: '🛡️', radius: 20 },
        router:   { color: '#a855f7', icon: '📡', radius: 18 },
        switch:   { color: '#ffd700', icon: '🔀', radius: 16 },
        server:   { color: '#00ff88', icon: '🖥️', radius: 18 },
        endpoint: { color: '#6b7280', icon: '💻', radius: 14 }
    },

    statusColors: {
        online: '#00ff88',
        offline: '#6b7280',
        compromised: '#ff3366',
        under_attack: '#ff3366'
    },

    // === Load Topology ===
    async loadTopology() {
        const res = await App.api('/api/network/topology');
        if (res.success) {
            this.topology = res.topology;
            document.getElementById('net-nodes').textContent = res.topology.nodes.length;
            document.getElementById('net-connections').textContent = res.topology.connections.length;
        }
    },

    // === Draw Network ===
    drawNetwork() {
        if (!this.canvas) {
            this.canvas = document.getElementById('networkCanvas');
            this.ctx = this.canvas.getContext('2d');
        }

        if (!this.topology) {
            setTimeout(() => this.drawNetwork(), 500);
            return;
        }

        // Set canvas size
        const container = this.canvas.parentElement;
        this.canvas.width = container.clientWidth;
        this.canvas.height = 550;

        // Scale positions to fit canvas
        const scaleX = this.canvas.width / 900;
        const scaleY = this.canvas.height / 600;

        // Scale node positions
        this.topology.nodes.forEach(node => {
            node.renderX = node.x * scaleX;
            node.renderY = node.y * scaleY;
        });

        this.startAnimation();
    },

    startAnimation() {
        const animate = () => {
            this.render();
            this.animationFrame = requestAnimationFrame(animate);
        };
        if (this.animationFrame) cancelAnimationFrame(this.animationFrame);
        animate();
    },

    render() {
        const ctx = this.ctx;
        const w = this.canvas.width;
        const h = this.canvas.height;

        // Clear
        ctx.clearRect(0, 0, w, h);

        // Background grid
        ctx.strokeStyle = 'rgba(255,255,255,0.02)';
        ctx.lineWidth = 1;
        for (let x = 0; x < w; x += 30) {
            ctx.beginPath();
            ctx.moveTo(x, 0);
            ctx.lineTo(x, h);
            ctx.stroke();
        }
        for (let y = 0; y < h; y += 30) {
            ctx.beginPath();
            ctx.moveTo(0, y);
            ctx.lineTo(w, y);
            ctx.stroke();
        }

        if (!this.topology) return;

        const nodeMap = {};
        this.topology.nodes.forEach(n => nodeMap[n.id] = n);

        // Draw connections
        this.topology.connections.forEach(conn => {
            const src = nodeMap[conn.source];
            const dst = nodeMap[conn.target];
            if (!src || !dst) return;

            ctx.beginPath();
            ctx.moveTo(src.renderX, src.renderY);
            ctx.lineTo(dst.renderX, dst.renderY);
            ctx.strokeStyle = 'rgba(0, 212, 255, 0.15)';
            ctx.lineWidth = 1.5;
            ctx.stroke();
        });

        // Draw animated packets
        this.packets = this.packets.filter(p => p.progress <= 1);
        this.packets.forEach(p => {
            p.progress += 0.015;
            const src = nodeMap[p.source];
            const dst = nodeMap[p.target];
            if (!src || !dst) return;

            const x = src.renderX + (dst.renderX - src.renderX) * p.progress;
            const y = src.renderY + (dst.renderY - src.renderY) * p.progress;

            ctx.beginPath();
            ctx.arc(x, y, 3, 0, Math.PI * 2);
            ctx.fillStyle = p.type === 'attack' ? '#ff3366' : '#00d4ff';
            ctx.fill();

            // Trail
            ctx.beginPath();
            const trailProgress = Math.max(0, p.progress - 0.05);
            const tx = src.renderX + (dst.renderX - src.renderX) * trailProgress;
            const ty = src.renderY + (dst.renderY - src.renderY) * trailProgress;
            ctx.moveTo(tx, ty);
            ctx.lineTo(x, y);
            ctx.strokeStyle = p.type === 'attack' ? 'rgba(255,51,102,0.4)' : 'rgba(0,212,255,0.3)';
            ctx.lineWidth = 2;
            ctx.stroke();
        });

        // Draw attack effects
        this.attackEffects = this.attackEffects.filter(e => e.life > 0);
        this.attackEffects.forEach(e => {
            e.life -= 0.5;
            e.radius += 1;
            ctx.beginPath();
            ctx.arc(e.x, e.y, e.radius, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(255, 51, 102, ${e.life / 100})`;
            ctx.lineWidth = 2;
            ctx.stroke();
        });

        // Draw nodes
        this.topology.nodes.forEach(node => {
            const style = this.nodeStyles[node.type] || this.nodeStyles.endpoint;
            const statusColor = this.statusColors[node.status] || '#6b7280';
            const r = style.radius;

            // Glow effect for attacked nodes
            if (node.status === 'under_attack') {
                const glowSize = 30 + Math.sin(Date.now() / 200) * 8;
                const gradient = ctx.createRadialGradient(node.renderX, node.renderY, r, node.renderX, node.renderY, glowSize);
                gradient.addColorStop(0, 'rgba(255, 51, 102, 0.3)');
                gradient.addColorStop(1, 'rgba(255, 51, 102, 0)');
                ctx.beginPath();
                ctx.arc(node.renderX, node.renderY, glowSize, 0, Math.PI * 2);
                ctx.fillStyle = gradient;
                ctx.fill();
            }

            // Node circle
            ctx.beginPath();
            ctx.arc(node.renderX, node.renderY, r, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(15, 22, 41, 0.9)';
            ctx.fill();
            ctx.strokeStyle = statusColor;
            ctx.lineWidth = 2;
            ctx.stroke();

            // Icon
            ctx.font = `${r * 0.9}px serif`;
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(style.icon, node.renderX, node.renderY);

            // Label
            ctx.font = "10px 'Inter', sans-serif";
            ctx.fillStyle = '#9ca3af';
            ctx.textAlign = 'center';
            ctx.fillText(node.name, node.renderX, node.renderY + r + 14);

            // Traffic load bar
            if (node.traffic_load > 0) {
                const barWidth = 30;
                const barHeight = 3;
                const barX = node.renderX - barWidth / 2;
                const barY = node.renderY + r + 22;

                ctx.fillStyle = 'rgba(255,255,255,0.05)';
                ctx.fillRect(barX, barY, barWidth, barHeight);

                const loadColor = node.traffic_load > 70 ? '#ff3366' :
                                  node.traffic_load > 40 ? '#ffd700' : '#00ff88';
                ctx.fillStyle = loadColor;
                ctx.fillRect(barX, barY, barWidth * (node.traffic_load / 100), barHeight);
            }
        });

        // Randomly add ambient packets
        if (Math.random() < 0.03 && this.topology.connections.length > 0) {
            const conn = this.topology.connections[Math.floor(Math.random() * this.topology.connections.length)];
            this.packets.push({
                source: conn.source,
                target: conn.target,
                type: 'normal',
                progress: 0
            });
        }
    },

    // === Launch Attack ===
    async launchAttack() {
        const type = document.getElementById('net-attack-type').value;
        const target = document.getElementById('net-target').value;

        const res = await App.api('/api/network/attack', {
            method: 'POST',
            body: { type, target: target || undefined }
        });

        if (res.success) {
            const attack = res.result;
            App.toast(`${attack.icon} ${attack.name} launched against ${attack.target}!`, 
                      attack.blocked ? 'info' : 'error');

            // Update topology for status changes
            await this.loadTopology();
            
            // Add attack packets
            const nodeMap = {};
            this.topology.nodes.forEach(n => nodeMap[n.id] = n);

            // Animate packets from internet to target
            for (let i = 0; i < 15; i++) {
                setTimeout(() => {
                    this.packets.push({
                        source: 'internet',
                        target: 'fw_main',
                        type: 'attack',
                        progress: 0
                    });
                    setTimeout(() => {
                        this.packets.push({
                            source: 'fw_main',
                            target: 'router_core',
                            type: 'attack',
                            progress: 0
                        });
                    }, 300);
                }, i * 150);
            }

            // Add attack effect on target
            const targetNode = nodeMap[attack.target_id];
            if (targetNode) {
                for (let i = 0; i < 3; i++) {
                    setTimeout(() => {
                        this.attackEffects.push({
                            x: targetNode.renderX,
                            y: targetNode.renderY,
                            radius: 10,
                            life: 60
                        });
                    }, i * 500);
                }
            }

            // Log events
            this.addAttackEvents(attack.events);
            this.updateNetStats();

            if (!attack.blocked) {
                App.updateThreatLevel('danger');
            }
        }
    },

    addAttackEvents(events) {
        const log = document.getElementById('net-event-log');
        const empty = log.querySelector('.empty-state');
        if (empty) empty.remove();

        events.forEach((event, i) => {
            setTimeout(() => {
                const severityClass = {
                    'CRITICAL': 'critical', 'HIGH': 'danger', 'MEDIUM': 'warning', 'INFO': 'info'
                };

                const el = document.createElement('div');
                el.className = 'event-item';
                el.innerHTML = `
                    <span class="event-time">${App.formatTime(event.timestamp)}</span>
                    <span class="event-severity"><span class="badge ${severityClass[event.severity] || 'info'}">${event.severity}</span></span>
                    <span class="event-description">${event.description}</span>
                `;
                log.insertBefore(el, log.firstChild);

                while (log.children.length > 50) {
                    log.removeChild(log.lastChild);
                }
            }, i * 400);
        });

        document.getElementById('net-log-count').textContent = `${events.length} events`;
    },

    // === Firewall ===
    async loadFirewallRules() {
        const res = await App.api('/api/network/firewall');
        if (!res.success) return;

        this.renderFirewallRules(res.rules);
        document.getElementById('net-rules').textContent = res.rules.length;
    },

    renderFirewallRules(rules) {
        const container = document.getElementById('net-firewall-rules');
        
        if (!rules || rules.length === 0) {
            container.innerHTML = '<div style="color:var(--text-muted);font-size:12px">No rules configured</div>';
            return;
        }

        container.innerHTML = rules.map(r => `
            <div class="firewall-rule">
                <span class="rule-action ${r.action.toLowerCase()}">${r.action}</span>
                <span>${r.protocol}:${r.port}</span>
                <span style="color:var(--text-muted);flex:1">${r.description}</span>
                <button class="rule-delete" onclick="NET.deleteRule(${r.id})" title="Delete rule">✕</button>
            </div>
        `).join('');
    },

    showAddRule() {
        const form = document.getElementById('net-add-rule-form');
        form.style.display = form.style.display === 'none' ? 'block' : 'none';
    },

    async addFirewallRule() {
        const action = document.getElementById('rule-action').value;
        const port = document.getElementById('rule-port').value;
        const desc = document.getElementById('rule-desc').value;

        if (!port) {
            App.toast('Please enter a port number', 'warning');
            return;
        }

        const res = await App.api('/api/network/firewall', {
            method: 'POST',
            body: { action, protocol: 'TCP', port: parseInt(port), source: 'any', dest: 'any', description: desc }
        });

        if (res.success) {
            App.toast(`Firewall rule added: ${desc || action + ' port ' + port}`, 'success');
            document.getElementById('rule-port').value = '';
            document.getElementById('rule-desc').value = '';
            document.getElementById('net-add-rule-form').style.display = 'none';
            this.loadFirewallRules();
        }
    },

    async deleteRule(ruleId) {
        const res = await App.api(`/api/network/firewall/${ruleId}`, { method: 'DELETE' });
        if (res.success) {
            App.toast('Firewall rule removed', 'warning');
            this.loadFirewallRules();
        }
    },

    // === Reset ===
    async resetNetwork() {
        const res = await App.api('/api/network/reset', { method: 'POST' });
        if (res.success) {
            await this.loadTopology();
            this.packets = [];
            this.attackEffects = [];
            document.getElementById('net-event-log').innerHTML = `
                <div class="empty-state">
                    <div class="empty-icon">📡</div>
                    <p>Launch an attack to see events here</p>
                </div>
            `;
            App.toast('Network reset to normal', 'success');
            App.updateThreatLevel('safe');
        }
    },

    async updateNetStats() {
        const res = await App.api('/api/network/stats');
        if (res.success) {
            document.getElementById('net-attacks').textContent = res.stats.active_attacks;
        }
    }
};
