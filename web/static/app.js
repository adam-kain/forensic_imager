/* ═══════════════════════════════════════════════════════════════
   Forensic Imager Web – Frontend Logic
   Handles API calls, SSE, and all UI updates
   ═══════════════════════════════════════════════════════════════ */

const API = '';
let eventSource = null;
let allLogMessages = [];
let selectedDrive = null;
let drives = [];
let chapPasswordTargetIqn = null;
let chapPasswordManuallyEdited = false;
let jobRefreshInFlight = false;
let hasActiveJobs = false;
let lastJobRefreshAt = 0;
let connectedIscsiRefreshInFlight = false;
let directoryBrowserPath = '';
let selectedBitLockerSource = null;
let bitLockerSources = [];

// ── Init ──────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    setupTabs();
    setupChapCredentials();
    connectSSE();
    refreshDrives();
    refreshJobs();
    refreshIscsiTargets();
    refreshConnectedIscsiTargets();
    refreshBitLockerSources();
    setupJobAutoRefresh();
    setupConnectedIscsiAutoRefresh();
});

// ── Tabs ───────────────────────────────────────────────────────────────

function setupTabs() {
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
            btn.classList.add('active');
            document.getElementById(btn.dataset.tab).classList.add('active');
            if (btn.dataset.tab === 'tab-jobs') {
                requestAnimationFrame(scrollUninitializedJobLogsToBottom);
            }
        });
    });
}

function setupJobAutoRefresh() {
    // Progress SSE events update cards immediately. This periodic state
    // reconciliation also runs while this browser has no active job, so a
    // job started by another user appears even if one SSE broadcast was lost.
    const IDLE_RECONCILE_INTERVAL_MS = 3000;
    setInterval(() => {
        if (document.visibilityState !== 'visible') return;
        const due = Date.now() - lastJobRefreshAt;
        if (hasActiveJobs || due >= IDLE_RECONCILE_INTERVAL_MS) {
            refreshJobs();
        }
    }, 1000);
}

function setupConnectedIscsiAutoRefresh() {
    // Keep every visible browser aligned with the actual server sessions even
    // if a transient SSE connection misses a login or logout broadcast.
    setInterval(() => {
        if (document.visibilityState === 'visible') {
            refreshConnectedIscsiTargets();
        }
    }, 5000);
}

// ── SSE ────────────────────────────────────────────────────────────────

function connectSSE() {
    const statusEl = document.getElementById('sse-status');
    if (eventSource) eventSource.close();

    eventSource = new EventSource(API + '/api/events');
    eventSource.onopen = () => {
        statusEl.textContent = 'Connected';
        statusEl.style.color = '#2ecc71';
        // A reconnect may have missed one or more broadcasts. Reconcile the
        // complete shared state immediately instead of relying on replay.
        refreshJobs();
        refreshIscsiTargets();
        refreshConnectedIscsiTargets();
        refreshBitLockerSources();
    };
    eventSource.onerror = () => {
        statusEl.textContent = 'Disconnected – retrying…';
        statusEl.style.color = '#e74c3c';
    };

    eventSource.addEventListener('job_started', e => {
        const d = JSON.parse(e.data);
        appendLog(`Job ${d.job_id} started`, 'info');
        refreshJobs();
    });

    eventSource.addEventListener('jobs_changed', () => {
        // A different browser created, started, finished, or removed a job.
        refreshJobs();
    });

    eventSource.addEventListener('job_progress', e => {
        const d = JSON.parse(e.data);
        updateJobProgress(d.job_id, d.progress);
    });

    eventSource.addEventListener('job_log', e => {
        const d = JSON.parse(e.data);
        appendLog(`[${d.job_id}] ${d.message}`);
        appendJobLog(d.job_id, d.message);
    });

    eventSource.addEventListener('job_finished', e => {
        const d = JSON.parse(e.data);
        appendLog(`Job ${d.job_id} finished`, 'info');
        refreshJobs();
        refreshDrives();
    });

    eventSource.addEventListener('bitlocker_sources_changed', e => {
        const d = JSON.parse(e.data);
        if (Array.isArray(d.sources)) renderBitLockerSources(d.sources);
    });

    eventSource.addEventListener('iscsi_targets_changed', e => {
        const d = JSON.parse(e.data);
        if (Array.isArray(d.targets)) renderIscsiTargets(d.targets);
    });

    eventSource.addEventListener('iscsi_connected_targets_changed', e => {
        const d = JSON.parse(e.data);
        if (Array.isArray(d.devices)) {
            renderConnectedIscsiTargets(d.devices);
            syncDiscoveryTargetsWithConnected(d.devices);
        }
    });

    eventSource.addEventListener('iscsi_discovery_complete', e => {
        const d = JSON.parse(e.data);
        if (d.error) {
            toast('iSCSI Discovery failed: ' + d.error, 'error');
            appendLog('iSCSI Discovery error: ' + d.error, 'error');
        } else {
            renderIscsiTargets(d.targets);
            toast(`Discovery complete: ${d.targets.length} target(s) found`, 'success');
            appendLog(`iSCSI Discovery: ${d.targets.length} target(s) found`, 'info');
        }
        document.getElementById('btn-discover').disabled = false;
    });

    eventSource.addEventListener('iscsi_login_complete', e => {
        const d = JSON.parse(e.data);
        if (d.success) {
            toast(`Logged in: ${d.iqn}`, 'success');
            appendLog(`iSCSI Login OK: ${d.iqn} – ${d.message}`, 'success');
        } else {
            toast(`Login failed: ${d.message}`, 'error');
            appendLog(`iSCSI Login FAIL: ${d.message}`, 'error');
        }
        refreshDrives();
        if (d.success) {
            updateIscsiTargetStatus(d.iqn, true);
            // Device enumeration can lag behind the iSCSI login by a moment.
            setTimeout(refreshConnectedIscsiTargets, 1500);
        }
    });

    eventSource.addEventListener('iscsi_logout_complete', e => {
        const d = JSON.parse(e.data);
        if (d.success) {
            toast(`Logged out: ${d.iqn}`, 'success');
            appendLog(`iSCSI Logout OK: ${d.iqn}`, 'success');
        } else {
            toast(`Logout failed: ${d.message}`, 'error');
            appendLog(`iSCSI Logout FAIL: ${d.message}`, 'error');
        }
        refreshDrives();
        if (d.success) {
            updateIscsiTargetStatus(d.iqn, false);
            refreshConnectedIscsiTargets();
        }
    });

    eventSource.addEventListener('iscsi_cleanup_complete', e => {
        const d = JSON.parse(e.data);
        toast('iSCSI Cleanup: ' + d.message, d.success ? 'success' : 'error');
        appendLog('iSCSI Cleanup: ' + d.message, d.success ? 'success' : 'error');
        refreshDrives();
        refreshConnectedIscsiTargets();
    });

    // Auto-refresh: server pushes drive list whenever the background
    // detector notices a change (hot-plug, iSCSI login, etc.)
    eventSource.addEventListener('drives_updated', e => {
        const d = JSON.parse(e.data);
        if (d.drives) {
            drives = d.drives;
            renderDriveTable(drives);
            // Update selected-drive-info if the previously selected drive still exists
            if (selectedDrive) {
                const still = drives.some(dr =>
                    dr.device_path === selectedDrive ||
                    (Array.isArray(dr.partitions) && dr.partitions.some(partition => partition.device_path === selectedDrive))
                ) || bitLockerSources.some(source => source.mapper_path === selectedDrive);
                if (!still) {
                    selectedDrive = null;
                    document.getElementById('source-device').value = '';
                    document.getElementById('selected-drive-info').textContent =
                        'Previously selected drive removed';
                    renderDriveTable(drives);
                }
            }
        }
    });

    // Viewer count: shows how many browsers are connected & synced
    eventSource.addEventListener('viewer_count', e => {
        const d = JSON.parse(e.data);
        const el = document.getElementById('viewer-count');
        if (el) el.textContent = d.count + ' viewer' + (d.count !== 1 ? 's' : '');
    });
}

// ── API Helpers ────────────────────────────────────────────────────────

async function api(path, options = {}) {
    try {
        const res = await fetch(API + path, {
            headers: { 'Content-Type': 'application/json' },
            ...options
        });
        return await res.json();
    } catch (err) {
        toast('Network error: ' + err.message, 'error');
        return { ok: false, error: err.message };
    }
}

// ── Drives ─────────────────────────────────────────────────────────────

async function refreshDrives() {
    const data = await api('/api/drives');
    if (!data.ok) return;
    drives = data.drives;
    renderDriveTable(drives);
}

function renderDriveTable(driveList) {
    const tbody = document.querySelector('#drive-table tbody');
    if (driveList.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#999;padding:40px">No drives detected</td></tr>';
        return;
    }

    const sources = [];
    driveList.forEach((drive, driveIndex) => {
        sources.push({ drive, driveIndex, partition: null });
        (Array.isArray(drive.partitions) ? drive.partitions : []).forEach((partition, partitionIndex) => {
            sources.push({ drive, driveIndex, partition, partitionIndex });
        });
    });

    tbody.innerHTML = sources.map((source, sourceIndex) => {
        const { drive, partition } = source;
        const path = partition ? partition.device_path : drive.device_path;
        const isBitLocker = Boolean(partition ? partition.is_bitlocker : drive.is_bitlocker);
        const model = partition
            ? `${partition.label ? `${partition.label} — ` : ''}${partition.filesystem || 'Partition'}`
            : drive.model;
        const vendor = partition ? (partition.partition_type || '—') : drive.vendor;
        const connection = partition ? 'Partition' : drive.connection_type;
        const serial = partition ? '—' : drive.serial;
        return `
            <tr data-source-idx="${sourceIndex}" class="${partition ? 'partition-row' : ''} ${selectedDrive === path ? 'row-selected' : ''}">
                <td>${partition ? '<span class="partition-marker">↳</span>' : ''}${esc(path)}</td>
                <td>${esc(model)}${isBitLocker ? ' <span class="bitlocker-badge">BitLocker</span>' : ''}</td>
                <td>${esc(vendor)}</td>
                <td>${esc(partition ? partition.size_human : drive.size_human)}</td>
                <td>${esc(connection)}</td>
                <td>${esc(serial)}</td>
                <td>${drive.iscsi_portal_ip ? esc(drive.iscsi_portal_ip) : '—'}</td>
            </tr>
        `;
    }).join('');

    tbody.querySelectorAll('tr[data-source-idx]').forEach(tr => {
        tr.addEventListener('click', () => {
            const source = sources[parseInt(tr.dataset.sourceIdx, 10)];
            const path = source.partition ? source.partition.device_path : source.drive.device_path;
            const isBitLocker = Boolean(source.partition ? source.partition.is_bitlocker : source.drive.is_bitlocker);
            selectedDrive = path;
            document.getElementById('source-device').value = path;
            document.getElementById('selected-drive-info').textContent = source.partition
                ? `Selected partition: ${path} — ${source.partition.filesystem || 'Unknown filesystem'} (${source.partition.size_human}) on ${source.drive.device_path}`
                : `Selected device: ${path} — ${source.drive.model} (${source.drive.size_human})`;
            if (isBitLocker) {
                showBitLockerUnlockPanel(path, source.partition ? source.partition.label : source.drive.model);
            } else {
                hideBitLockerUnlockPanel();
            }
            renderDriveTable(driveList);
        });
    });
}

// ── BitLocker ──────────────────────────────────────────────────────────

function showBitLockerUnlockPanel(devicePath, label = '') {
    selectedBitLockerSource = { device_path: devicePath, label: label || '' };
    document.getElementById('bitlocker-unlock-panel').hidden = false;
    document.getElementById('bitlocker-selected-source').textContent =
        `Selected encrypted source: ${devicePath}${label ? ` — ${label}` : ''}`;
    document.getElementById('bitlocker-secret').value = '';
    updateBitLockerCredentialInput();
}

function hideBitLockerUnlockPanel() {
    selectedBitLockerSource = null;
    const panel = document.getElementById('bitlocker-unlock-panel');
    if (panel) panel.hidden = true;
    const secret = document.getElementById('bitlocker-secret');
    if (secret) secret.value = '';
}

function updateBitLockerCredentialInput() {
    const kind = document.getElementById('bitlocker-secret-kind').value;
    const label = document.getElementById('bitlocker-secret-label');
    const input = document.getElementById('bitlocker-secret');
    if (kind === 'recovery_key') {
        label.textContent = '48-Digit Recovery Key';
        input.type = 'text';
        input.placeholder = '123456-123456-123456-123456-123456-123456-123456-123456';
        input.autocomplete = 'off';
    } else {
        label.textContent = 'BitLocker Password';
        input.type = 'password';
        input.placeholder = 'Enter authorized BitLocker password';
        input.autocomplete = 'new-password';
    }
}

async function unlockSelectedBitLocker() {
    if (!selectedBitLockerSource) {
        toast('Select a BitLocker device or partition first', 'error');
        return;
    }
    const secretInput = document.getElementById('bitlocker-secret');
    const secret = secretInput.value;
    const secretKind = document.getElementById('bitlocker-secret-kind').value;
    if (!secret) {
        toast('Enter a BitLocker password or recovery key', 'error');
        return;
    }
    // Remove the secret from the DOM immediately. It is sent only in the
    // in-memory request body and is never added to the activity log.
    secretInput.value = '';
    const data = await api('/api/bitlocker/unlock', {
        method: 'POST',
        body: JSON.stringify({
            source_device: selectedBitLockerSource.device_path,
            source_label: selectedBitLockerSource.label,
            secret_kind: secretKind,
            secret
        })
    });
    if (!data.ok) {
        toast(data.error || 'BitLocker could not be unlocked', 'error');
        return;
    }
    toast('BitLocker source unlocked read-only', 'success');
    appendLog(`BitLocker source unlocked: ${selectedBitLockerSource.device_path}`, 'success');
    hideBitLockerUnlockPanel();
    await refreshBitLockerSources();
    const unlockedSource = bitLockerSources.find(source => source.mapper_path === data.source?.mapper_path) || data.source;
    if (unlockedSource) selectBitLockerSource(unlockedSource);
}

async function refreshBitLockerSources() {
    const data = await api('/api/bitlocker/sources');
    if (data.ok && Array.isArray(data.sources)) renderBitLockerSources(data.sources);
}

function renderBitLockerSources(sources) {
    bitLockerSources = sources;
    const tbody = document.querySelector('#bitlocker-sources-table tbody');
    if (sources.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:#999;padding:20px">No BitLocker sources unlocked</td></tr>';
        if (selectedDrive && selectedDrive.startsWith('/dev/mapper/forensic_bitlk_')) {
            selectedDrive = null;
            document.getElementById('source-device').value = '';
            document.getElementById('selected-drive-info').textContent = 'Previously selected decrypted source was locked';
            renderDriveTable(drives);
        }
        return;
    }
    tbody.innerHTML = sources.map((source, index) => `
        <tr class="${selectedDrive === source.mapper_path ? 'row-selected' : ''}">
            <td>${esc(source.source_device)}${source.source_label ? ` — ${esc(source.source_label)}` : ''}</td>
            <td>${esc(source.mapper_path)}</td>
            <td>${formatBytes(source.size_bytes)}</td>
            <td>${esc(String(source.unlocked_at || '').replace('T', ' ').replace(/\+00:00$/, ' UTC') || '—')}</td>
            <td class="bitlocker-actions">
                <button class="btn btn-sm" onclick="selectBitLockerSource(bitLockerSources[${index}])">Use Decrypted Source</button>
                <button class="btn btn-sm btn-danger" onclick="lockBitLockerSource(bitLockerSources[${index}])">Lock</button>
            </td>
        </tr>
    `).join('');
}

function selectBitLockerSource(source) {
    if (!source || !source.mapper_path) return;
    selectedDrive = source.mapper_path;
    document.getElementById('source-device').value = source.mapper_path;
    document.getElementById('selected-drive-info').textContent =
        `Selected decrypted BitLocker source: ${source.mapper_path} (${formatBytes(source.size_bytes)})`;
    hideBitLockerUnlockPanel();
    renderDriveTable(drives);
    renderBitLockerSources(bitLockerSources);
}

async function lockBitLockerSource(source) {
    if (!source || !source.mapper_path) return;
    if (!window.confirm(`Lock decrypted BitLocker source ${source.mapper_path}? It cannot be used for imaging until unlocked again.`)) return;
    const data = await api('/api/bitlocker/lock', {
        method: 'POST',
        body: JSON.stringify({ mapper_path: source.mapper_path })
    });
    if (!data.ok) {
        toast(data.error || 'BitLocker source could not be locked', 'error');
        return;
    }
    toast('BitLocker source locked', 'success');
    appendLog(`BitLocker source locked: ${source.mapper_path}`, 'info');
    await refreshBitLockerSources();
}

// ── iSCSI ──────────────────────────────────────────────────────────────

async function refreshIscsiTargets() {
    const data = await api('/api/iscsi/targets');
    if (data.ok && Array.isArray(data.targets) && data.targets.length > 0) {
        renderIscsiTargets(data.targets);
    }
}

async function refreshConnectedIscsiTargets() {
    if (connectedIscsiRefreshInFlight) return;
    connectedIscsiRefreshInFlight = true;
    try {
        const data = await api('/api/iscsi/connected');
        if (!data.ok || !Array.isArray(data.devices)) return;
        renderConnectedIscsiTargets(data.devices);
        syncDiscoveryTargetsWithConnected(data.devices);
    } finally {
        connectedIscsiRefreshInFlight = false;
    }
}

function syncDiscoveryTargetsWithConnected(devices) {
    if (!Array.isArray(window._iscsiTargets)) return;
    const connected = new Map(devices.map(device => [device.iqn, device]));
    window._iscsiTargets = window._iscsiTargets.map(target => {
        const device = connected.get(target.iqn);
        return {
            ...target,
            is_logged_in: Boolean(device),
            block_device: device ? (device.block_device || '') : ''
        };
    });
    renderIscsiTargets(window._iscsiTargets);
}

function renderConnectedIscsiTargets(devices) {
    const tbody = document.querySelector('#iscsi-connected-table tbody');
    if (devices.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:#999;padding:30px">No iSCSI targets connected</td></tr>';
        window._connectedIscsiTargets = [];
        return;
    }
    tbody.innerHTML = devices.map((device, index) => `
        <tr>
            <td title="${esc(device.iqn)}" style="max-width:310px;overflow:hidden;text-overflow:ellipsis">${esc(device.iqn)}</td>
            <td>${esc(device.portal || device.portal_ip || '—')}</td>
            <td>${device.block_device ? esc(device.block_device) : '<span style="color:var(--text-muted)">Enumerating…</span>'}</td>
            <td><span class="badge badge-completed">Connected</span></td>
            <td><button class="btn btn-sm btn-danger" onclick="disconnectConnectedTarget(${index})">Disconnect</button></td>
        </tr>
    `).join('');
    window._connectedIscsiTargets = devices;
}

async function disconnectConnectedTarget(index) {
    const device = window._connectedIscsiTargets?.[index];
    if (!device) return;
    if (!window.confirm(`Disconnect iSCSI target "${device.iqn}"?`)) return;
    toast(`Disconnecting ${device.iqn}…`);
    const data = await api('/api/iscsi/logout', {
        method: 'POST',
        body: JSON.stringify({
            iqn: device.iqn,
            portal: device.portal || '',
            portal_ip: device.portal_ip || ''
        })
    });
    if (!data.ok) toast(data.error || 'Could not disconnect iSCSI target', 'error');
}

function caesarEncode(value, shift = 4) {
    // Keep this in sync with core.iscsi_manager.caesar_encode().
    return [...value].filter(ch => /[A-Za-z]/.test(ch)).map(ch => {
        const base = ch >= 'a' && ch <= 'z' ? 97 : 65;
        return String.fromCharCode((ch.charCodeAt(0) - base + shift) % 26 + base);
    }).join('');
}

function setupChapCredentials() {
    const username = document.getElementById('chap-username');
    const password = document.getElementById('chap-password');
    if (!username || !password) return;

    // Use the web default and avoid accidentally disabling CHAP.
    if (!username.value) username.value = 'logicube';
    password.addEventListener('input', () => {
        chapPasswordManuallyEdited = true;
    });
}

function syncChapPasswordForTarget(target) {
    const username = document.getElementById('chap-username');
    const password = document.getElementById('chap-password');
    if (!username || !password || !username.value.trim()) return;

    const derived = caesarEncode(target.iqn);
    // A value belonging to another target must never be reused. A value that
    // the user explicitly edited remains an intentional manual override.
    if (chapPasswordTargetIqn !== target.iqn || !chapPasswordManuallyEdited) {
        password.value = derived;
        chapPasswordManuallyEdited = false;
    }
    chapPasswordTargetIqn = target.iqn;
}

async function discoverTargets() {
    const btn = document.getElementById('btn-discover');
    btn.disabled = true;
    const portalIp = document.getElementById('iscsi-portal').value.trim();
    await api('/api/iscsi/discover', {
        method: 'POST',
        body: JSON.stringify({ portal_ip: portalIp })
    });
    appendLog('iSCSI Discovery started…' + (portalIp ? ` (portal: ${portalIp})` : ' (auto-scan local subnets)'));
}

function updateIscsiTargetStatus(iqn, isLoggedIn, blockDevice = '') {
    if (!Array.isArray(window._iscsiTargets)) return;
    window._iscsiTargets = window._iscsiTargets.map(target => {
        if (target.iqn !== iqn) return target;
        return {
            ...target,
            is_logged_in: isLoggedIn,
            block_device: blockDevice || (isLoggedIn ? target.block_device : '')
        };
    });
    renderIscsiTargets(window._iscsiTargets);
}

async function refreshIscsiSessionStatus() {
    // Compatibility wrapper for existing callers; the shared overview is now
    // the single source used to synchronize both iSCSI tables.
    await refreshConnectedIscsiTargets();
}

function renderIscsiTargets(targets) {
    const tbody = document.querySelector('#iscsi-table tbody');
    if (targets.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:#999;padding:30px">No iSCSI targets found</td></tr>';
        return;
    }
    tbody.innerHTML = targets.map((t, i) => `
        <tr>
            <td title="${esc(t.iqn)}" style="max-width:250px;overflow:hidden;text-overflow:ellipsis">${esc(t.iqn)}</td>
            <td>${esc(t.portal_ip)}</td>
            <td>${esc(t.size_human)}</td>
            <td>${t.is_logged_in ? '<span class="badge badge-completed">Logged In</span>' : '<span class="badge badge-pending">Available</span>'}</td>
            <td class="iscsi-actions">
                ${!t.is_logged_in ? `
                    <button class="btn btn-sm" onclick="loginTarget(${i})">Login</button>
                ` : `
                    <button class="btn btn-sm btn-danger" onclick="logoutTarget(${i})">Logout</button>
                `}
            </td>
        </tr>
    `).join('');
    // Store for button handlers
    window._iscsiTargets = targets;
}

async function loginTarget(idx) {
    const t = window._iscsiTargets[idx];
    syncChapPasswordForTarget(t);
    const chapUser = document.getElementById('chap-username').value.trim();
    const chapPass = document.getElementById('chap-password').value.trim();
    toast(`Logging in to ${t.iqn}…`);
    await api('/api/iscsi/login', {
        method: 'POST',
        body: JSON.stringify({
            iqn: t.iqn, portal: t.portal, portal_ip: t.portal_ip,
            chap_username: chapUser, chap_password: chapPass
        })
    });
}

async function logoutTarget(idx) {
    const t = window._iscsiTargets[idx];
    toast(`Logging out from ${t.iqn}…`);
    await api('/api/iscsi/logout', {
        method: 'POST',
        body: JSON.stringify({ iqn: t.iqn, portal: t.portal, portal_ip: t.portal_ip })
    });
}

async function iscsiCleanup() {
    if (!confirm('This will logout all iSCSI sessions, purge the node database, and restart iscsid. Continue?')) return;
    await api('/api/iscsi/cleanup', { method: 'POST' });
}

// ── Jobs ───────────────────────────────────────────────────────────────

async function refreshJobs() {
    if (jobRefreshInFlight) return;
    jobRefreshInFlight = true;
    try {
        const data = await api('/api/jobs');
        if (!data.ok) return;
        renderJobs(data.jobs);
        lastJobRefreshAt = Date.now();
    } finally {
        jobRefreshInFlight = false;
    }
}

function renderJobs(jobs) {
    hasActiveJobs = jobs.some(job => job.is_active);
    const container = document.getElementById('jobs-container');
    const logScrollState = new Map([...container.querySelectorAll('.job-card-log')].map(log => [
        log.dataset.jobId,
        {
            scrollTop: log.scrollTop,
            followTail: log.scrollTop + log.clientHeight >= log.scrollHeight - 8,
        },
    ]));
    if (jobs.length === 0) {
        container.innerHTML = '<div class="empty-state"><p>No imaging jobs yet</p></div>';
        return;
    }
    container.innerHTML = jobs.map(j => jobCardHTML(j)).join('');
    container.querySelectorAll('.job-card-log').forEach(log => {
        const state = logScrollState.get(log.dataset.jobId);
        if (!state) {
            // The log was first rendered while the tab may still be hidden.
            // Mark it for positioning as soon as it becomes visible.
            log.dataset.initialized = 'false';
            return;
        }
        log.scrollTop = state.followTail ? log.scrollHeight : state.scrollTop;
        log.dataset.initialized = 'true';
    });
    if (document.getElementById('tab-jobs').classList.contains('active')) {
        requestAnimationFrame(scrollUninitializedJobLogsToBottom);
    }
}

function scrollUninitializedJobLogsToBottom() {
    document.querySelectorAll('.job-card-log[data-initialized="false"]').forEach(log => {
        log.scrollTop = log.scrollHeight;
        log.dataset.initialized = 'true';
    });
}

function jobCardHTML(j) {
    const p = j.progress;
    const pct = Math.min(p.percentage, 100).toFixed(1);
    const speed = p.average_speed_mbps ? p.average_speed_mbps.toFixed(1) + ' MB/s' : '—';
    const eta = p.estimated_remaining_seconds > 0 ? formatSeconds(p.estimated_remaining_seconds) : '';
    const statusClass = j.status.toLowerCase();

    return `
    <div class="job-card" id="job-${j.job_id}">
        <div class="job-card-header">
            <span class="job-card-title">${esc(j.job_id)}</span>
            <div style="display:flex;gap:8px;align-items:center">
                <span class="badge badge-${statusClass}">${esc(j.status)}</span>
                ${j.status === 'Pending' ? `<button class="btn btn-sm" onclick="startJob('${j.job_id}')">Start</button>` : ''}
                ${j.status === 'Running' ? `<button class="btn btn-sm btn-danger" onclick="cancelJob('${j.job_id}')">Cancel</button>` : ''}
                ${!j.is_active ? `<button class="btn btn-sm btn-outline" onclick="deleteJob('${j.job_id}')">Remove</button>` : ''}
            </div>
        </div>
        <div style="font-size:9pt;margin-bottom:6px;color:var(--text-muted)">
            ${esc(j.source)} &rarr; ${esc(j.destination)} &nbsp;|&nbsp; ${esc(j.format)}
        </div>
        ${j.status === 'Running' || j.status === 'Completed' || j.status === 'Failed' ? `
        <div class="progress-bar">
            <div class="progress-bar-fill" style="width:${pct}%"></div>
            <span class="progress-bar-text">${pct}%</span>
        </div>
        <div class="job-card-meta">
            <span>Speed: ${speed}</span>
            <span>Written: ${formatBytes(p.bytes_written)}</span>
            <span>Elapsed: ${formatSeconds(p.elapsed_seconds)}</span>
            ${eta ? `<span>ETA: ${eta}</span>` : ''}
        </div>
        ` : ''}
        ${p.md5_hash ? `<div class="job-card-meta"><span>MD5: ${p.md5_hash}</span></div>` : ''}
        ${p.sha256_hash ? `<div class="job-card-meta"><span>SHA256: ${p.sha256_hash}</span></div>` : ''}
        ${j.log_messages.length > 0 ? `
        <div class="job-card-log" data-job-id="${esc(j.job_id)}">${j.log_messages.map(line => `<div class="job-log-entry">${esc(line)}</div>`).join('')}</div>
        ` : ''}
    </div>
    `;
}

function appendJobLog(jobId, message) {
    const log = document.querySelector(`.job-card-log[data-job-id="${CSS.escape(jobId)}"]`);
    if (!log) {
        // The card may not exist yet (for example after a new remote job).
        // The next state refresh renders the full server-side log history.
        return;
    }
    const followTail = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
    const entry = document.createElement('div');
    entry.className = 'job-log-entry';
    entry.textContent = message;
    log.appendChild(entry);
    if (followTail) log.scrollTop = log.scrollHeight;
}

function updateJobProgress(jobId, progress) {
    const card = document.getElementById('job-' + jobId);
    if (!card) {
        // Card not rendered yet, do a full refresh
        refreshJobs();
        return;
    }
    // Update only the specific card inline instead of full re-render
    const p = progress;
    const pct = Math.min(p.percentage, 100).toFixed(1);
    const speed = p.average_speed_mbps ? p.average_speed_mbps.toFixed(1) + ' MB/s' : '\u2014';
    const eta = p.estimated_remaining_seconds > 0 ? formatSeconds(p.estimated_remaining_seconds) : '';

    // Update progress bar
    const fill = card.querySelector('.progress-bar-fill');
    const text = card.querySelector('.progress-bar-text');
    if (fill) fill.style.width = pct + '%';
    if (text) text.textContent = pct + '%';

    // Update meta row
    const meta = card.querySelector('.job-card-meta');
    if (meta) {
        const spans = meta.querySelectorAll('span');
        if (spans.length >= 3) {
            spans[0].textContent = 'Speed: ' + speed;
            spans[1].textContent = 'Written: ' + formatBytes(p.bytes_written);
            spans[2].textContent = 'Elapsed: ' + formatSeconds(p.elapsed_seconds);
            if (spans.length >= 4 && eta) spans[3].textContent = 'ETA: ' + eta;
        }
    }
}

async function validateDestination() {
    const input = document.getElementById('dest-dir');
    const status = document.getElementById('destination-validation');
    const path = input.value.trim();
    if (!path) {
        status.className = 'validation-status invalid';
        status.textContent = 'Please enter a destination directory.';
        return;
    }

    status.className = 'validation-status pending';
    status.textContent = 'Validating destination directory…';
    const data = await api('/api/validate-destination', {
        method: 'POST',
        body: JSON.stringify({ path })
    });

    if (data.valid) {
        const info = data.info || {};
        const details = [
            info.free_space_human ? `Free: ${info.free_space_human}` : '',
            info.filesystem_type && info.filesystem_type !== 'unknown' ? `Filesystem: ${info.filesystem_type}` : '',
            info.is_network_share ? 'Network share' : ''
        ].filter(Boolean).join(' · ');
        status.className = 'validation-status valid';
        status.textContent = `✓ ${data.message}${details ? ` (${details})` : ''}`;
        appendLog(`Destination validation passed: ${path}${details ? ` – ${details}` : ''}`, 'success');
    } else {
        status.className = 'validation-status invalid';
        status.textContent = `✗ ${data.message || data.error || 'Destination validation failed'}`;
        appendLog(`Destination validation failed: ${path} – ${data.message || data.error || 'unknown error'}`, 'error');
    }
}

async function browseDestinationDirectory() {
    const input = document.getElementById('dest-dir');
    const modal = document.getElementById('directory-browser-modal');
    modal.hidden = false;
    await loadDirectoryBrowser(input.value.trim());
}

async function loadDirectoryBrowser(path = '') {
    const list = document.getElementById('directory-browser-list');
    const pathLabel = document.getElementById('directory-browser-path');
    const parentButton = document.getElementById('directory-browser-parent');
    const roots = document.getElementById('directory-browser-roots');
    list.textContent = 'Loading directories…';

    const data = await api('/api/browse-directories', {
        method: 'POST',
        body: JSON.stringify({ path })
    });
    if (!data.ok) {
        list.textContent = data.error || 'Unable to load directories.';
        return;
    }

    directoryBrowserPath = data.path;
    pathLabel.textContent = data.path;
    parentButton.disabled = !data.parent;
    parentButton.onclick = () => loadDirectoryBrowser(data.parent);
    roots.innerHTML = '';
    data.roots.forEach(root => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm btn-outline';
        button.textContent = root;
        button.addEventListener('click', () => loadDirectoryBrowser(root));
        roots.appendChild(button);
    });

    list.innerHTML = '';
    if (data.directories.length === 0) {
        list.textContent = 'No subdirectories in this location.';
        return;
    }
    data.directories.forEach(directory => {
        const entry = document.createElement('div');
        entry.className = 'directory-browser-entry';

        const open = document.createElement('button');
        open.type = 'button';
        open.className = 'directory-browser-open';
        open.textContent = directory.name;
        open.addEventListener('click', () => loadDirectoryBrowser(directory.path));

        const controls = document.createElement('span');
        controls.className = 'directory-browser-entry-controls';
        const rename = document.createElement('button');
        rename.type = 'button';
        rename.className = 'btn btn-sm btn-outline';
        rename.textContent = 'Rename';
        rename.addEventListener('click', () => renameBrowserDirectory(directory.path, directory.name));
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'btn btn-sm btn-danger';
        remove.textContent = 'Delete';
        remove.addEventListener('click', () => deleteBrowserDirectory(directory.path, directory.name));
        controls.append(rename, remove);
        entry.append(open, controls);
        list.appendChild(entry);
    });
}

async function createBrowserDirectory() {
    if (!directoryBrowserPath) return;
    const name = window.prompt('Name of the new folder:');
    if (name === null) return;
    const data = await api('/api/browse-directories/create', {
        method: 'POST',
        body: JSON.stringify({ parent_path: directoryBrowserPath, name })
    });
    if (!data.ok) return toast(data.error || 'Could not create folder', 'error');
    toast(data.message || 'Folder created', 'success');
    await loadDirectoryBrowser(directoryBrowserPath);
}

async function renameBrowserDirectory(path, currentName) {
    const name = window.prompt('New folder name:', currentName);
    if (name === null || name === currentName) return;
    const data = await api('/api/browse-directories/rename', {
        method: 'POST',
        body: JSON.stringify({ path, name })
    });
    if (!data.ok) return toast(data.error || 'Could not rename folder', 'error');
    toast(data.message || 'Folder renamed', 'success');
    await loadDirectoryBrowser(directoryBrowserPath);
}

async function deleteBrowserDirectory(path, name) {
    const confirmed = window.confirm(
        `Delete the empty folder "${name}"? This cannot be undone. Non-empty folders are protected.`
    );
    if (!confirmed) return;
    const data = await api('/api/browse-directories/delete', {
        method: 'POST',
        body: JSON.stringify({ path, confirm: true })
    });
    if (!data.ok) return toast(data.error || 'Could not delete folder', 'error');
    toast(data.message || 'Folder deleted', 'success');
    await loadDirectoryBrowser(directoryBrowserPath);
}

function selectBrowserDirectory() {
    if (!directoryBrowserPath) return;
    document.getElementById('dest-dir').value = directoryBrowserPath;
    appendLog(`Destination directory selected: ${directoryBrowserPath}`, 'info');
    closeDirectoryBrowser();
}

function closeDirectoryBrowser() {
    document.getElementById('directory-browser-modal').hidden = true;
}

async function createJob() {
    const source = document.getElementById('source-device').value.trim();
    const destDir = document.getElementById('dest-dir').value.trim();
    const imageName = document.getElementById('image-name').value.trim();
    const fmt = document.getElementById('format-select').value;
    const compression = document.getElementById('compression-select').value;
    const splitSize = document.getElementById('split-size').value;
    const blockSize = document.getElementById('block-size').value;
    const autoStart = document.getElementById('auto-start').checked;

    if (!source) return toast('Please select a source drive', 'error');
    if (!destDir) return toast('Please enter a destination directory', 'error');

    const data = await api('/api/jobs', {
        method: 'POST',
        body: JSON.stringify({
            source_device: source, destination_dir: destDir, image_name: imageName,
            format: fmt, compression, split_size_mb: splitSize, block_size: blockSize,
            auto_start: autoStart
        })
    });

    if (data.ok) {
        const finalImageName = data.image_name || imageName;
        if (!imageName && finalImageName) {
            document.getElementById('image-name').value = finalImageName;
        }
        toast(`Job ${data.job_id} created${autoStart ? ' and started' : ''}`, 'success');
        appendLog(`Job ${data.job_id} created: ${source} -> ${data.destination_path || `${destDir}/${finalImageName}`}`, 'info');
        await refreshJobs();
        // Switch to jobs tab
        document.querySelector('.tab-btn[data-tab="tab-jobs"]').click();
        // Auto-start may begin before the create response reaches the browser.
        // Refresh once more after the worker has emitted its running state.
        if (autoStart) setTimeout(refreshJobs, 500);
    } else {
        toast(data.error || 'Failed to create job', 'error');
    }
}

async function startJob(jobId) {
    const data = await api(`/api/jobs/${jobId}/start`, { method: 'POST' });
    if (!data.ok) {
        toast(data.error || 'Failed to start job', 'error');
        return;
    }
    toast(`Job ${jobId} started`, 'success');
    appendLog(`Job ${jobId} started`, 'info');
    // Do not rely solely on SSE: the start event can arrive before the
    // browser finishes the POST request or while the card is being rendered.
    await refreshJobs();
    setTimeout(refreshJobs, 500);
}

async function cancelJob(jobId) {
    if (!confirm(`Cancel job ${jobId}?`)) return;
    const data = await api(`/api/jobs/${jobId}/cancel`, { method: 'POST' });
    if (!data.ok) toast(data.error || 'Failed to cancel job', 'error');
}

async function deleteJob(jobId) {
    const data = await api(`/api/jobs/${jobId}`, { method: 'DELETE' });
    if (data.ok) refreshJobs();
}

// ── Activity Log ───────────────────────────────────────────────────────

function appendLog(message, cls = '') {
    const now = new Date().toTimeString().slice(0, 8);
    allLogMessages.push({ time: now, message, cls });
    if (allLogMessages.length > 2000) allLogMessages = allLogMessages.slice(-1500);

    const container = document.getElementById('activity-log');
    const div = document.createElement('div');
    div.className = 'log-entry ' + cls;
    div.innerHTML = `<span class="time">${now}</span>${esc(message)}`;
    container.appendChild(div);

    // Auto-scroll
    if (container.scrollHeight - container.scrollTop - container.clientHeight < 150) {
        container.scrollTop = container.scrollHeight;
    }
}

function clearLog() {
    allLogMessages = [];
    document.getElementById('activity-log').innerHTML = '';
}

// ── Toast Notifications ────────────────────────────────────────────────

function toast(message, type = '') {
    const container = document.getElementById('toast-container');
    const div = document.createElement('div');
    div.className = 'toast ' + type;
    div.textContent = message;
    container.appendChild(div);
    setTimeout(() => div.remove(), 5000);
}

// ── Format Helpers ─────────────────────────────────────────────────────

// Uses binary units (KiB=1024) to match the Python backend
function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let size = bytes;
    while (size >= 1024 && i < units.length - 1) { size /= 1024; i++; }
    return size.toFixed(2) + ' ' + units[i];
}

function formatSeconds(secs) {
    if (!secs || secs <= 0) return '';
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = Math.floor(secs % 60);
    if (h > 0) return `${h}h ${m}m ${s}s`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
}

function esc(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}
