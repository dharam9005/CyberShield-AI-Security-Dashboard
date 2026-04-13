/**
 * CyberShield — Blockchain Data Integrity Module
 * Handles blockchain visualization, file integrity verification, and tampering demo.
 */

const BC = {
    chainData: [],

    // === Add File ===
    async addFile() {
        const filename = document.getElementById('bc-filename').value.trim();
        const content = document.getElementById('bc-content').value;

        if (!filename) {
            App.toast('Please enter a filename', 'warning');
            return;
        }

        const res = await App.api('/api/blockchain/add', {
            method: 'POST',
            body: { filename, content: content }
        });

        if (res.success) {
            App.toast(res.result.message, 'success');
            document.getElementById('bc-filename').value = '';
            document.getElementById('bc-content').value = '';
            this.refreshChain();
            this.loadStats();
        } else {
            App.toast('Failed to add file: ' + (res.error || 'Unknown'), 'error');
        }
    },

    // === Verify File ===
    async verifyFile() {
        const filename = document.getElementById('bc-verify-filename').value.trim();
        const content = document.getElementById('bc-verify-content').value;

        if (!filename) {
            App.toast('Please enter a filename to verify', 'warning');
            return;
        }

        const res = await App.api('/api/blockchain/verify', {
            method: 'POST',
            body: { filename, content }
        });

        if (res.success) {
            const r = res.result;
            if (r.status === 'INTACT') {
                App.toast(`✅ ${r.message}`, 'success');
            } else if (r.status === 'TAMPERED') {
                App.toast(`🚨 ${r.message}`, 'error');
                App.updateThreatLevel('danger');
            } else {
                App.toast(`ℹ️ ${r.message}`, 'warning');
            }
            this.loadStats();
        }
    },

    // === Tamper Demo ===
    async tamperDemo() {
        if (this.chainData.length < 2) {
            App.toast('Add at least one file first to demo tampering', 'warning');
            return;
        }

        const blockIndex = this.chainData.length - 1;
        const res = await App.api(`/api/blockchain/tamper/${blockIndex}`, {
            method: 'POST'
        });

        if (res.success) {
            App.toast('💀 Block has been tampered! Validate chain to detect.', 'warning');
            this.refreshChain();
        }
    },

    // === Validate Chain ===
    async validateChain() {
        const res = await App.api('/api/blockchain/validate');
        const container = document.getElementById('bc-validation-result');

        if (res.success) {
            const r = res.result;
            if (r.valid) {
                container.innerHTML = `
                    <div style="display:flex;align-items:center;gap:10px;padding:14px;background:var(--green-dim);border:1px solid rgba(0,255,136,0.2);border-radius:var(--radius-md)">
                        <span style="font-size:24px">✅</span>
                        <div>
                            <div style="font-weight:600;color:var(--green)">${r.message}</div>
                            <div style="font-size:12px;color:var(--text-secondary)">${r.blocks_checked} blocks verified</div>
                        </div>
                    </div>
                `;
                App.toast('Blockchain is valid!', 'success');
            } else {
                container.innerHTML = `
                    <div style="display:flex;align-items:center;gap:10px;padding:14px;background:var(--red-dim);border:1px solid rgba(255,51,102,0.2);border-radius:var(--radius-md)">
                        <span style="font-size:24px">🚨</span>
                        <div>
                            <div style="font-weight:600;color:var(--red)">${r.message}</div>
                            <div style="font-size:12px;color:var(--text-secondary)">
                                ${r.errors.map(e => `Block #${e.block}: ${e.error}`).join('<br>')}
                            </div>
                        </div>
                    </div>
                `;
                App.toast('Blockchain integrity COMPROMISED!', 'error');
                App.updateThreatLevel('danger');
            }
        }
    },

    // === Refresh Chain ===
    async refreshChain() {
        const res = await App.api('/api/blockchain/chain');
        if (!res.success) return;

        this.chainData = res.chain;
        this.renderChain();
        document.getElementById('bc-badge').textContent = res.length;
    },

    renderChain() {
        const container = document.getElementById('bc-chain-visual');
        
        if (this.chainData.length === 0) {
            container.innerHTML = '<div class="empty-state"><div class="empty-icon">⛓️</div><p>No blocks yet</p></div>';
            return;
        }

        let html = '';
        this.chainData.forEach((block, i) => {
            const isGenesis = i === 0;
            const isTampered = block.data && block.data.TAMPERED;
            const className = isGenesis ? 'genesis' : (isTampered ? 'tampered' : '');
            
            if (i > 0) {
                const linkClass = isTampered ? 'broken' : '';
                html += `<span class="chain-link ${linkClass}">${isTampered ? '✕' : '→'}</span>`;
            }

            const dataDisplay = block.data && block.data.filename 
                ? block.data.filename 
                : (isGenesis ? 'Genesis Block' : 'Data');
            
            html += `
                <div class="block-visual ${className}">
                    <div class="block-index">Block #${block.index}</div>
                    <div class="block-hash" title="${block.hash}">${App.truncateHash(block.hash, 16)}</div>
                    <div class="block-data">📄 ${dataDisplay}</div>
                    ${isTampered ? '<div style="color:var(--red);font-size:10px;margin-top:4px">⚠️ TAMPERED</div>' : ''}
                </div>
            `;
        });

        container.innerHTML = html;
    },

    // === Load Stats ===
    async loadStats() {
        const res = await App.api('/api/blockchain/stats');
        if (!res.success) return;

        const s = res.stats;
        document.getElementById('bc-blocks').textContent = s.total_blocks;
        document.getElementById('bc-files').textContent = s.total_files;
        document.getElementById('bc-checks').textContent = s.integrity_checks;
        document.getElementById('bc-tampers').textContent = s.tampering_detected;
    }
};
