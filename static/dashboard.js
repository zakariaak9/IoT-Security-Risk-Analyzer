let authToken = localStorage.getItem('iot_admin_token');
let authChartInstance = null;
let riskChartInstance = null;
let currentView = 'dashboard';
let pollInterval = null;

// Settings State
let globalSettings = {
    apiKey: localStorage.getItem('iot_apiKey') || 'secret-iot-key',
    threshold: localStorage.getItem('iot_threshold') || 'High'
};

// Enforce Authentication
if (!authToken) {
    window.location.href = '/dashboard/login.html';
}

function getHeaders() {
    return {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${authToken}`
    };
}

function handleApiError(response) {
    if (response.status === 401) {
        localStorage.removeItem('iot_admin_token');
        window.location.href = '/dashboard/login.html';
    }
}

// Initialize Dashboard & Realtime Systems
document.addEventListener('DOMContentLoaded', () => {
    switchView('dashboard');
    startPolling();
    initWebSocket();
    loadSettingsUI();
});

// Real-Time Polling Engine
function startPolling() {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(() => {
        if (currentView === 'dashboard') loadDashboardStats();
        if (currentView === 'history') refreshHistory();
        if (currentView === 'logs') refreshLogs();
        if (currentView === 'devices') refreshDevices();
        if (currentView === 'alerts') refreshAlerts();
    }, 5000); // 5 second polling
}

// Real-Time WebSocket Alerts
function initWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/api/v1/ws/alerts`;
    
    let ws = new WebSocket(wsUrl);
    
    ws.onmessage = function(event) {
        try {
            const alertData = JSON.parse(event.data);
            console.log("LIVE ALERT:", alertData);
            
            // Pop-up Notification
            if (Notification.permission === "granted") {
                new Notification(`Threat Detected: ${alertData.risk_level}`, {
                    body: alertData.description
                });
            } else if (Notification.permission !== "denied") {
                Notification.requestPermission();
            }
            
            // Force quick refresh if on alerts/dashboard
            if (currentView === 'alerts') refreshAlerts();
            if (currentView === 'dashboard') loadDashboardStats();
            if (currentView === 'logs') refreshLogs();
        } catch (e) {
            console.error(e);
        }
    };
    
    ws.onclose = function() {
        console.warn("WebSocket Closed. Reconnecting in 5s...");
        setTimeout(initWebSocket, 5000);
    };
}

// View Switcher logic
function switchView(viewName) {
    currentView = viewName;
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.querySelectorAll('nav.main-nav li').forEach(li => li.classList.remove('active'));
    
    const targetView = document.getElementById('view-' + viewName);
    if (targetView) targetView.classList.add('active');
    
    const targetNav = document.getElementById('nav-' + viewName);
    if (targetNav) targetNav.classList.add('active');

    // Initial Trigger
    if (viewName === 'history') refreshHistory();
    if (viewName === 'dashboard') loadDashboardStats();
    if (viewName === 'logs') refreshLogs();
    if (viewName === 'devices') refreshDevices();
    if (viewName === 'alerts') refreshAlerts();
    if (viewName === 'settings') loadSettingsUI();
}

async function loadDashboardStats() {
    try {
        const response = await fetch('/api/v1/stats', { headers: getHeaders() });
        handleApiError(response);
        if (!response.ok) return;
        
        const data = await response.json();
        
        // Update 4 Stats Cards
        const statBoxes = document.querySelectorAll('#view-dashboard .stat-number');
        if (statBoxes.length >= 4) {
            statBoxes[0].innerText = data.total_requests.toLocaleString();
            statBoxes[1].innerText = data.suspicious_attempts.toLocaleString();
            statBoxes[2].innerText = data.safe_requests.toLocaleString();
            statBoxes[3].innerText = data.active_devices.toLocaleString();
        }

        initCharts(data);
    } catch (e) {
        console.error("Failed to load stats:", e);
    }
}

async function runAnalysis() {
    const btn = document.querySelector('button[onclick="runAnalysis()"]');
    const originalText = btn.innerHTML;
    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Analyzing...';
    btn.disabled = true;

    const logData = {
        device_id: document.getElementById('analyzeDeviceId').value,
        ip_address: document.getElementById('analyzeIp').value || "192.168.1.1",
        mac_address: "00:1A:2B:3C:4D:5E",
        port: parseInt(document.getElementById('analyzePort').value) || 80,
        protocol: "TCP",
        bytes_sent: 500,
        bytes_received: 1000,
        failed_attempts: parseInt(document.getElementById('analyzeAttempts').value) || 0,
        location: "US"
    };

    try {
        const response = await fetch('/api/v1/analyze', {
            method: 'POST',
            headers: getHeaders(),
            body: JSON.stringify(logData)
        });
        handleApiError(response);

        const result = await response.json();
        displayResultPanel(result);
    } catch (error) {
        console.error("API Error:", error);
    } finally {
        setTimeout(() => {
            btn.innerHTML = originalText;
            btn.disabled = false;
        }, 500);
    }
}

function displayResultPanel(result) {
    const panel = document.getElementById('analysisResult');
    const isHighRisk = ['HIGH', 'CRITICAL'].includes(result.risk_level);
    
    panel.className = `glass-card result-panel active ${isHighRisk ? 'high-risk' : 'low-risk'}`;
    
    const iconClass = isHighRisk ? 'fa-triangle-exclamation' : 'fa-shield-check';
    const confidencePct = (result.confidence * 100).toFixed(1) + '%';
    
    panel.innerHTML = `
        <i class="fa-solid ${iconClass} result-icon"></i>
        <div class="result-title">${result.risk_level} RISK</div>
        <div class="result-score">Confidence Score: <strong>${confidencePct}</strong></div>
        <div class="result-explanation">
            ${isHighRisk 
                ? 'Device has shown severe anomalous behaviors indicating a potential breach attempt.' 
                : 'Device behavior maps to standard baseline models. No immediate threats detected.'}
            <br><br>
            <strong>Detected Anomalies:</strong> ${result.anomalies_detected.length > 0 ? result.anomalies_detected.join(', ') : 'None'}
        </div>
    `;
}

// -------------------- Table Refreshers --------------------

async function refreshHistory() {
    const tbody = document.querySelector('#historyTable tbody');
    if(tbody.innerHTML.trim() === '') tbody.innerHTML = '<tr><td colspan="6" style="text-align: center;"><i class="fa-solid fa-spinner fa-spin"></i> Loading...</td></tr>';

    try {
        const response = await fetch('/api/v1/history', { headers: getHeaders() });
        handleApiError(response);
        const historyData = await response.json();
        
        tbody.innerHTML = '';
        if (historyData.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">No analysis history available yet.</td></tr>`;
            return;
        }

        historyData.slice(0, 50).forEach(res => { // Show last 50
            const row = tbody.insertRow();
            const badgeClass = `badge-${res.risk_level.toLowerCase()}`;
            
            let icon = 'fa-check';
            if (['HIGH','CRITICAL'].includes(res.risk_level)) icon = 'fa-triangle-exclamation';
            if (res.risk_level === 'MEDIUM') icon = 'fa-circle-exclamation';

            row.innerHTML = `
                <td>${new Date(res.timestamp).toLocaleTimeString()}</td>
                <td><strong>${res.device_id}</strong></td>
                <td>${res.ip_address || "Unknown"}</td>
                <td><span class="badge ${badgeClass}"><i class="fa-solid ${icon}"></i> ${res.risk_level}</span></td>
                <td>${(res.confidence * 100).toFixed(1)}%</td>
                <td style="color: var(--text-muted); font-size: 0.85rem">${res.anomalies_detected.join(', ') || 'N/A'}</td>
            `;
        });
    } catch (e) {
        console.error(e);
        tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--danger);">Failed to load history</td></tr>`;
    }
}

async function refreshDevices() {
    const tbody = document.querySelector('#devicesTable tbody');
    if(tbody.innerHTML.trim() === '') tbody.innerHTML = '<tr><td colspan="4" style="text-align: center;"><i class="fa-solid fa-spinner fa-spin"></i> Loading...</td></tr>';

    try {
        const response = await fetch('/api/v1/devices', { headers: getHeaders() });
        handleApiError(response);
        const devices = await response.json();
        
        tbody.innerHTML = '';
        if (devices.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--text-muted);">No devices registered yet.</td></tr>`;
            return;
        }

        devices.forEach(d => {
            const row = tbody.insertRow();
            const badgeClass = `badge-${d.risk_level.toLowerCase()}`;
            let icon = 'fa-check';
            if (['HIGH','CRITICAL'].includes(d.risk_level)) icon = 'fa-triangle-exclamation';
            if (d.risk_level === 'MEDIUM') icon = 'fa-circle-exclamation';

            row.innerHTML = `
                <td><strong>${d.device_id}</strong></td>
                <td>${d.type}</td>
                <td><span class="badge ${badgeClass}"><i class="fa-solid ${icon}"></i> ${d.risk_level}</span></td>
                <td>${new Date(d.last_activity).toLocaleString()}</td>
            `;
        });
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--danger);">Failed to load devices</td></tr>`;
    }
}

async function refreshAlerts() {
    const tbody = document.querySelector('#alertsTable tbody');
    if(tbody.innerHTML.trim() === '') tbody.innerHTML = '<tr><td colspan="4" style="text-align: center;"><i class="fa-solid fa-spinner fa-spin"></i> Loading...</td></tr>';

    try {
        const response = await fetch('/api/v1/alerts', { headers: getHeaders() });
        handleApiError(response);
        const data = await response.json();
        
        tbody.innerHTML = '';
        const sortedAlerts = data.alerts.sort((a,b) => new Date(b.timestamp) - new Date(a.timestamp));
        if (sortedAlerts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--text-muted);">No critical alerts detected yet.</td></tr>`;
            return;
        }

        sortedAlerts.forEach(a => {
            const row = tbody.insertRow();
            const badgeClass = `badge-${a.risk_level.toLowerCase()}`;
            
            row.innerHTML = `
                <td>${new Date(a.timestamp).toLocaleTimeString()}</td>
                <td><strong>${a.device_id}</strong></td>
                <td><span class="badge ${badgeClass}"><i class="fa-solid fa-triangle-exclamation"></i> ${a.risk_level}</span></td>
                <td style="color: var(--danger); font-size: 0.85rem">${a.description}</td>
            `;
        });
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--danger);">Failed to load alerts</td></tr>`;
    }
}

async function refreshLogs() {
    const terminal = document.getElementById('terminalLogs');
    if (!terminal) return;
    
    // Remember scroll position to prevent jumping
    const isScrolledToBottom = terminal.scrollHeight - terminal.clientHeight <= terminal.scrollTop + 1;

    try {
        const response = await fetch('/api/v1/system-logs', { headers: getHeaders() });
        handleApiError(response);
        if (!response.ok) return;

        const logs = await response.json();
        terminal.innerHTML = '';
        
        logs.forEach(log => {
            let typeClass = 'log-msg';
            if(log.level === 'INFO') typeClass = 'log-info';
            if(log.level === 'WARN') typeClass = 'log-warn';
            if(log.level === 'ERROR') typeClass = 'log-error';

            const timeStr = new Date(log.timestamp).toLocaleTimeString();
            terminal.innerHTML += `<div class="log-entry">
                <span class="log-time">[${timeStr}]</span> 
                <span class="${typeClass}">${log.level}</span> 
                <span class="log-msg">${log.message}</span>
            </div>`;
        });
        
        if (isScrolledToBottom) {
            terminal.scrollTop = terminal.scrollHeight;
        }
    } catch(e) {}
}

// -------------------- Charts & Settings --------------------

function initCharts(data) {
    if (typeof Chart === 'undefined') return;

    Chart.defaults.color = '#94a3b8';
    Chart.defaults.font.family = 'Inter';

    // 1. Auth Bar Chart
    const ctxAuth = document.getElementById('authChart');
    if (ctxAuth) {
        if (authChartInstance) authChartInstance.destroy();
        authChartInstance = new Chart(ctxAuth, {
            type: 'bar',
            data: {
                labels: ['Day 1', 'Day 2', 'Day 3', 'Day 4', 'Day 5', 'Day 6', 'Today'],
                datasets: [
                    {
                        label: 'Safe Requests',
                        data: data.trends.safe_requests,
                        backgroundColor: '#22c55e',
                        borderRadius: 4
                    },
                    {
                        label: 'Suspicious Attempts',
                        data: data.trends.suspicious_requests,
                        backgroundColor: '#ef4444',
                        borderRadius: 4
                    }
                ]
            },
            options: {
                animation: false, // Prevents annoying flashes during polling
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { stacked: true, grid: { display: false } },
                    y: { stacked: true, grid: { color: 'rgba(255, 255, 255, 0.05)' } }
                },
                plugins: { legend: { position: 'bottom' } }
            }
        });
    }

    // 2. Risk Distribution Donut Chart
    const ctxRisk = document.getElementById('riskChart');
    if (ctxRisk) {
        if (riskChartInstance) riskChartInstance.destroy();
        riskChartInstance = new Chart(ctxRisk, {
            type: 'doughnut',
            data: {
                labels: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                datasets: [{
                    data: [
                        data.distribution.LOW || 0, 
                        data.distribution.MEDIUM || 0, 
                        data.distribution.HIGH || 0, 
                        data.distribution.CRITICAL || 0
                    ],
                    backgroundColor: ['#22c55e', '#f59e0b', '#f97316', '#ef4444'],
                    borderWidth: 0
                }]
            },
            options: {
                animation: false, // Prevents annoying flashes during polling
                responsive: true,
                maintainAspectRatio: false,
                cutout: '75%',
                plugins: { legend: { position: 'right' } }
            }
        });
    }
}

function loadSettingsUI() {
    const keyInput = document.getElementById('apiKeySetting');
    const thresholdInput = document.querySelector('#view-settings select');
    if (keyInput) keyInput.value = globalSettings.apiKey;
    if (thresholdInput) thresholdInput.value = globalSettings.threshold;
}

// Override the global save button logic via HTML binding or event listener
function saveSettings() {
    const keyInput = document.getElementById('apiKeySetting').value;
    const thresholdInput = document.querySelector('#view-settings select').value;
    
    globalSettings.apiKey = keyInput;
    globalSettings.threshold = thresholdInput;
    
    localStorage.setItem('iot_apiKey', keyInput);
    localStorage.setItem('iot_threshold', thresholdInput);
    
    alert('Settings Saved Successfully and applied to your current session!');
}
