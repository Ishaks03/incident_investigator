/**
 * AI-Assisted Incident Investigation & Attack Story Generator
 * Frontend JavaScript - Dashboard Logic
 */

// ============================================
// Global State
// ============================================
let currentReport = null;
let severityChart = null;

// ============================================
// DOM Elements
// ============================================
const elements = {
    // Input Panel
    alertsInput: document.getElementById('alerts-input'),
    alertCount: document.getElementById('alert-count'),
    charCount: document.getElementById('char-count'),
    loadSampleBtn: document.getElementById('load-sample-btn'),
    clearBtn: document.getElementById('clear-btn'),
    investigateBtn: document.getElementById('investigate-btn'),
    btnText: document.querySelector('.btn-text'),
    btnSpinner: document.querySelector('.btn-spinner'),
    processingStatus: document.getElementById('processing-status'),
    
    // Report Panel
    welcomeScreen: document.getElementById('welcome-screen'),
    reportContent: document.getElementById('report-content'),
    errorDisplay: document.getElementById('error-display'),
    errorMessage: document.getElementById('error-message'),
    errorDismiss: document.getElementById('error-dismiss'),
    reportId: document.getElementById('report-id'),
    reportSeverity: document.getElementById('report-severity'),
    reportTimestamp: document.getElementById('report-timestamp'),
    reportAlerts: document.getElementById('report-alerts'),
    mitreTechniques: document.getElementById('mitre-techniques'),
    affectedAssets: document.getElementById('affected-assets'),
    attackStory: document.getElementById('attack-story'),
    responseActions: document.getElementById('response-actions'),
    
    // History Panel
    historyList: document.getElementById('history-list'),
    refreshHistoryBtn: document.getElementById('refresh-history-btn'),
    
    // Header
    apiStatus: document.getElementById('api-status')
};

// ============================================
// Initialization
// ============================================
document.addEventListener('DOMContentLoaded', () => {
    initEventListeners();
    checkApiHealth();
    loadReportHistory();
    updateInputStats();
});

function initEventListeners() {
    // Input panel events
    elements.alertsInput.addEventListener('input', updateInputStats);
    elements.loadSampleBtn.addEventListener('click', loadSampleAlerts);
    elements.clearBtn.addEventListener('click', clearInput);
    elements.investigateBtn.addEventListener('click', runInvestigation);
    
    // Error dismiss
    elements.errorDismiss.addEventListener('click', hideError);
    
    // History refresh
    elements.refreshHistoryBtn.addEventListener('click', loadReportHistory);
}

// ============================================
// API Functions
// ============================================
async function checkApiHealth() {
    try {
        const response = await fetch('/api/health');
        const data = await response.json();
        
        if (data.status === 'healthy') {
            if (data.gemini_api === 'configured') {
                elements.apiStatus.textContent = 'AI Ready';
                elements.apiStatus.className = 'status-badge status-ready';
            } else {
                elements.apiStatus.textContent = 'AI Not Configured';
                elements.apiStatus.className = 'status-badge status-warning';
                elements.apiStatus.title = 'Get free API key at aistudio.google.com';
            }
        }
    } catch (error) {
        elements.apiStatus.textContent = 'API Error';
        elements.apiStatus.className = 'status-badge status-warning';
        console.error('Health check failed:', error);
    }
}

async function loadSampleAlerts() {
    elements.loadSampleBtn.disabled = true;
    elements.loadSampleBtn.textContent = '⏳ Loading...';
    
    try {
        const response = await fetch('/api/sample');
        
        if (!response.ok) {
            throw new Error('Failed to load sample alerts');
        }
        
        const alerts = await response.json();
        elements.alertsInput.value = JSON.stringify(alerts, null, 2);
        updateInputStats();
        
    } catch (error) {
        showError('Failed to load sample alerts: ' + error.message);
    } finally {
        elements.loadSampleBtn.disabled = false;
        elements.loadSampleBtn.textContent = '📂 Load Sample Alerts';
    }
}

async function runInvestigation() {
    // Validate input
    const inputValue = elements.alertsInput.value.trim();
    if (!inputValue) {
        showError('Please enter some alerts or load sample alerts first.');
        return;
    }
    
    let alerts;
    try {
        alerts = JSON.parse(inputValue);
    } catch (e) {
        showError('Invalid JSON format. Please check your input.');
        return;
    }
    
    if (!Array.isArray(alerts) || alerts.length === 0) {
        showError('Please provide an array of at least one alert.');
        return;
    }
    
    // Show processing state
    setProcessingState(true);
    hideError();
    
    // Animate processing steps
    const steps = ['ingest', 'correlate', 'mitre', 'story', 'report'];
    let currentStep = 0;
    
    const stepInterval = setInterval(() => {
        if (currentStep > 0) {
            markStepComplete(steps[currentStep - 1]);
        }
        if (currentStep < steps.length) {
            markStepActive(steps[currentStep]);
            currentStep++;
        } else {
            clearInterval(stepInterval);
        }
    }, 800);
    
    try {
        const response = await fetch('/api/investigate', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ alerts })
        });
        
        clearInterval(stepInterval);
        
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.message || 'Investigation failed');
        }
        
        const report = await response.json();
        currentReport = report;
        
        // Complete all steps
        steps.forEach(step => markStepComplete(step));
        
        // Display report after brief delay
        setTimeout(() => {
            displayReport(report);
            loadReportHistory();
            setProcessingState(false);
        }, 500);
        
    } catch (error) {
        clearInterval(stepInterval);
        setProcessingState(false);
        showError('Investigation failed: ' + error.message);
    }
}

async function loadReportHistory() {
    try {
        const response = await fetch('/api/reports');
        const reports = await response.json();
        
        if (reports.length === 0) {
            elements.historyList.innerHTML = `
                <div class="history-empty">
                    <p>No reports yet</p>
                    <p class="hint">Run an investigation to create a report</p>
                </div>
            `;
            return;
        }
        
        elements.historyList.innerHTML = reports.map(report => `
            <div class="history-item" data-report-id="${report.report_id}" onclick="loadReport('${report.report_id}')">
                <div class="history-item-header">
                    <span class="history-item-id">${report.report_id}</span>
                    <span class="history-item-severity ${getSeverityClass(report.severity)}">${report.severity}</span>
                </div>
                <div class="history-item-meta">
                    <span>${formatDate(report.generated_at)}</span>
                    <span>${report.total_alerts} alerts</span>
                </div>
            </div>
        `).join('');
        
    } catch (error) {
        console.error('Failed to load report history:', error);
    }
}

async function loadReport(reportId) {
    try {
        // Update active state in history
        document.querySelectorAll('.history-item').forEach(item => {
            item.classList.remove('active');
            if (item.dataset.reportId === reportId) {
                item.classList.add('active');
            }
        });
        
        const response = await fetch(`/api/reports/${reportId}`);
        
        if (!response.ok) {
            throw new Error('Report not found');
        }
        
        const report = await response.json();
        currentReport = report;
        displayReport(report);
        
    } catch (error) {
        showError('Failed to load report: ' + error.message);
    }
}

// ============================================
// Display Functions
// ============================================
function displayReport(report) {
    // Hide welcome screen, show report
    elements.welcomeScreen.classList.add('hidden');
    elements.errorDisplay.classList.add('hidden');
    elements.reportContent.classList.remove('hidden');
    
    // Update header
    elements.reportId.textContent = report.report_id;
    elements.reportSeverity.textContent = report.severity;
    elements.reportSeverity.className = `severity-badge ${getSeverityClass(report.severity)}`;
    elements.reportTimestamp.textContent = `Generated: ${formatDate(report.generated_at)}`;
    elements.reportAlerts.textContent = `${report.total_alerts} alerts analyzed`;
    
    // Render severity chart
    renderSeverityChart(report.alert_summary?.severity_distribution || {});
    
    // Render MITRE techniques
    renderMitreTechniques(report.mitre_techniques || []);
    
    // Render affected assets
    renderAffectedAssets(report.affected_assets || {});
    
    // Render attack story (markdown to HTML)
    renderAttackStory(report.attack_story || '');
    
    // Render response actions
    renderResponseActions(report.response_actions || []);
}

function renderSeverityChart(distribution) {
    const ctx = document.getElementById('severity-chart');
    
    if (severityChart) {
        severityChart.destroy();
    }
    
    const labels = Object.keys(distribution);
    const data = Object.values(distribution);
    
    const colors = {
        'Critical': '#f85149',
        'High': '#f0883e',
        'Medium': '#d29922',
        'Low': '#3fb950',
        'Info': '#58a6ff'
    };
    
    severityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Alert Count',
                data: data,
                backgroundColor: labels.map(l => colors[l] || '#6e7681'),
                borderRadius: 4,
                borderSkipped: false
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                },
                title: {
                    display: true,
                    text: 'Alert Severity Distribution',
                    color: '#8b949e',
                    font: {
                        size: 14,
                        weight: 'normal'
                    }
                }
            },
            scales: {
                x: {
                    grid: {
                        display: false
                    },
                    ticks: {
                        color: '#8b949e'
                    }
                },
                y: {
                    beginAtZero: true,
                    grid: {
                        color: '#21262d'
                    },
                    ticks: {
                        color: '#8b949e',
                        stepSize: 1
                    }
                }
            }
        }
    });
}

function renderMitreTechniques(techniques) {
    if (!techniques.length) {
        elements.mitreTechniques.innerHTML = '<p style="color: var(--text-muted)">No techniques identified</p>';
        return;
    }
    
    elements.mitreTechniques.innerHTML = techniques.map(tech => {
        const tacticClass = getTacticColorClass(tech.tactic_name);
        return `
            <a href="${tech.url}" target="_blank" class="technique-badge" title="${tech.evidence || ''}">
                <span class="badge-id">${tech.technique_id}</span>
                <span class="badge-name">${tech.technique_name}</span>
                <span class="badge-tactic ${tacticClass}">${tech.tactic_name}</span>
            </a>
        `;
    }).join('');
}

function renderAffectedAssets(assets) {
    let html = '';
    
    if (assets.hostnames?.length) {
        html += assets.hostnames.map(h => `<span class="asset-tag hostname">🖥️ ${h}</span>`).join('');
    }
    
    if (assets.users?.length) {
        html += assets.users.map(u => `<span class="asset-tag user">👤 ${u}</span>`).join('');
    }
    
    if (assets.source_ips?.length) {
        html += assets.source_ips.map(ip => `<span class="asset-tag ip">🌐 ${ip}</span>`).join('');
    }
    
    if (!html) {
        html = '<p style="color: var(--text-muted)">No assets identified</p>';
    }
    
    elements.affectedAssets.innerHTML = html;
}

function renderAttackStory(markdown) {
    // Simple markdown to HTML conversion
    let html = markdown
        // Headers
        .replace(/^## (.*$)/gm, '<h2>$1</h2>')
        .replace(/^### (.*$)/gm, '<h3>$1</h3>')
        // Bold
        .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
        // Italic
        .replace(/\*(.*?)\*/g, '<em>$1</em>')
        // Code
        .replace(/`(.*?)`/g, '<code>$1</code>')
        // Unordered lists
        .replace(/^- (.*$)/gm, '<li>$1</li>')
        .replace(/(<li>.*<\/li>\n?)+/g, '<ul>$&</ul>')
        // Ordered lists (numbered)
        .replace(/^\d+\. (.*$)/gm, '<li>$1</li>')
        // Tables
        .replace(/\|(.+)\|/g, (match) => {
            const cells = match.split('|').filter(c => c.trim());
            if (cells.every(c => c.trim().match(/^-+$/))) {
                return ''; // Skip separator row
            }
            const isHeader = !match.includes('<td>');
            const tag = isHeader ? 'th' : 'td';
            return '<tr>' + cells.map(c => `<${tag}>${c.trim()}</${tag}>`).join('') + '</tr>';
        })
        // Paragraphs
        .replace(/\n\n/g, '</p><p>')
        // Line breaks
        .replace(/\n/g, '<br>');
    
    // Wrap tables
    html = html.replace(/(<tr>.*?<\/tr>(\s*<tr>.*?<\/tr>)*)/gs, '<table>$1</table>');
    
    // Wrap in paragraphs if not already
    if (!html.startsWith('<')) {
        html = '<p>' + html + '</p>';
    }
    
    elements.attackStory.innerHTML = html;
}

function renderResponseActions(actions) {
    if (!actions.length) {
        elements.responseActions.innerHTML = '<p style="color: var(--text-muted)">No actions specified</p>';
        return;
    }
    
    elements.responseActions.innerHTML = actions.map((action, index) => `
        <div class="action-item">
            <input type="checkbox" id="action-${index}">
            <label for="action-${index}">${action}</label>
        </div>
    `).join('');
}

// ============================================
// UI State Functions
// ============================================
function updateInputStats() {
    const value = elements.alertsInput.value;
    elements.charCount.textContent = `${value.length} chars`;
    
    try {
        const alerts = JSON.parse(value);
        if (Array.isArray(alerts)) {
            elements.alertCount.textContent = `${alerts.length} alerts`;
        } else {
            elements.alertCount.textContent = '1 alert';
        }
    } catch {
        elements.alertCount.textContent = '0 alerts';
    }
}

function clearInput() {
    elements.alertsInput.value = '';
    updateInputStats();
}

function setProcessingState(processing) {
    elements.investigateBtn.disabled = processing;
    elements.loadSampleBtn.disabled = processing;
    elements.clearBtn.disabled = processing;
    
    if (processing) {
        elements.btnText.classList.add('hidden');
        elements.btnSpinner.classList.remove('hidden');
        elements.processingStatus.classList.remove('hidden');
        
        // Reset all steps
        document.querySelectorAll('.status-step').forEach(step => {
            step.classList.remove('active', 'complete');
        });
    } else {
        elements.btnText.classList.remove('hidden');
        elements.btnSpinner.classList.add('hidden');
        elements.processingStatus.classList.add('hidden');
    }
}

function markStepActive(stepName) {
    const step = document.querySelector(`.status-step[data-step="${stepName}"]`);
    if (step) {
        step.classList.add('active');
        step.classList.remove('complete');
    }
}

function markStepComplete(stepName) {
    const step = document.querySelector(`.status-step[data-step="${stepName}"]`);
    if (step) {
        step.classList.remove('active');
        step.classList.add('complete');
    }
}

function showError(message) {
    elements.welcomeScreen.classList.add('hidden');
    elements.reportContent.classList.add('hidden');
    elements.errorDisplay.classList.remove('hidden');
    elements.errorMessage.textContent = message;
}

function hideError() {
    elements.errorDisplay.classList.add('hidden');
    if (currentReport) {
        elements.reportContent.classList.remove('hidden');
    } else {
        elements.welcomeScreen.classList.remove('hidden');
    }
}

// ============================================
// Utility Functions
// ============================================
function getSeverityClass(severity) {
    const classes = {
        'Critical': 'severity-critical',
        'High': 'severity-high',
        'Medium': 'severity-medium',
        'Low': 'severity-low',
        'Info': 'severity-low'
    };
    return classes[severity] || 'severity-medium';
}

function getTacticColorClass(tactic) {
    const tacticColors = {
        'Reconnaissance': 'tactic-purple',
        'Resource Development': 'tactic-purple',
        'Initial Access': 'tactic-red',
        'Execution': 'tactic-red',
        'Persistence': 'tactic-red',
        'Privilege Escalation': 'tactic-orange',
        'Defense Evasion': 'tactic-orange',
        'Credential Access': 'tactic-orange',
        'Discovery': 'tactic-yellow',
        'Lateral Movement': 'tactic-yellow',
        'Collection': 'tactic-blue',
        'Command and Control': 'tactic-blue',
        'Exfiltration': 'tactic-blue',
        'Impact': 'tactic-red'
    };
    return tacticColors[tactic] || 'tactic-gray';
}

function formatDate(isoString) {
    if (!isoString) return 'Unknown';
    
    try {
        const date = new Date(isoString);
        return date.toLocaleString('en-US', {
            year: 'numeric',
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        });
    } catch {
        return isoString;
    }
}

// Make loadReport available globally for onclick handlers
window.loadReport = loadReport;
