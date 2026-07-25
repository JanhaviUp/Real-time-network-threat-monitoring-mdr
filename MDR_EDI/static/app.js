let currentFilter = "all";
let allAlerts = [];
let lastRenderSignature = "";
let lastNetworkSignature = "";
let lastVulnerabilitySignature = "";
let lastAttackGraphSignature = "";
let lastIsolationSignature = "";
let lastProcessSignature = "";
let lastProcessGroupSignature = "";
const DISPLAY_LIMIT = 30;

const totalAlertsElement = document.getElementById("total-alerts");
const threatCountElement = document.getElementById("threat-count");
const highCountElement = document.getElementById("high-count");
const mediumCountElement = document.getElementById("medium-count");
const lowCountElement = document.getElementById("low-count");
const topAttackerElement = document.getElementById("top-attacker");
const messageTextElement = document.getElementById("message-text");
const sourceFileElement = document.getElementById("source-file");
const tableBodyElement = document.getElementById("alerts-table-body");
const networkTableBodyElement = document.getElementById("network-table-body");
const networkMessageTextElement = document.getElementById("network-message-text");
const networkCountElement = document.getElementById("network-count");
const vulnerabilityTableBodyElement = document.getElementById("vulnerability-table-body");
const vulnerabilityMessageTextElement = document.getElementById("vulnerability-message-text");
const vulnerabilityCountElement = document.getElementById("vulnerability-count");
const attackGraphMessageElement = document.getElementById("attack-graph-message");
const attackClusterCountElement = document.getElementById("attack-cluster-count");
const attackClusterListElement = document.getElementById("attack-cluster-list");
const attackGraphCanvas = document.getElementById("attack-graph-canvas");
const attackFrequencyCanvas = document.getElementById("attack-frequency-canvas");
const severityDistributionCanvas = document.getElementById("severity-distribution-canvas");
const isolationMessageTextElement = document.getElementById("isolation-message-text");
const isolationCountElement = document.getElementById("isolation-count");
const isolationAnalysisListElement = document.getElementById("isolation-analysis-list");
const processMessageTextElement = document.getElementById("process-message-text");
const processCountElement = document.getElementById("process-count");
const processHighCountElement = document.getElementById("process-high-count");
const processMediumCountElement = document.getElementById("process-medium-count");
const processLowCountElement = document.getElementById("process-low-count");
const processTableBodyElement = document.getElementById("process-table-body");
const processGroupMessageTextElement = document.getElementById("process-group-message-text");
const processGroupCountElement = document.getElementById("process-group-count");
const processGroupListElement = document.getElementById("process-group-list");
const processGroupCanvas = document.getElementById("process-group-canvas");
const filterButtons = document.querySelectorAll(".filter-button");

function updateSummary(summary) {
    totalAlertsElement.textContent = summary.total_alerts || 0;
    threatCountElement.textContent = summary.total_threats_detected || 0;
    highCountElement.textContent = summary.high_count || 0;
    mediumCountElement.textContent = summary.medium_count || 0;
    lowCountElement.textContent = summary.low_count || 0;
    topAttackerElement.textContent = summary.most_frequent_attacker_ip || "N/A";
}

function createSeverityBadge(severityLabel) {
    return `<span class="severity-badge severity-${severityLabel}">${severityLabel}</span>`;
}

function createThreatBadge(isThreat) {
    const label = isThreat ? "Yes" : "No";
    const className = isThreat ? "threat-yes" : "threat-no";
    return `<span class="threat-badge ${className}">${label}</span>`;
}

function escapeHtml(value) {
    return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll("\"", "&quot;")
        .replaceAll("'", "&#39;");
}

function isUnknownValue(value) {
    const normalized = String(value ?? "").trim().toLowerCase();
    return !normalized || normalized === "unknown" || normalized === "n/a" || normalized === "none";
}

function hasUnknownCoreValues(values) {
    return values.some((value) => isUnknownValue(value));
}

function getSeverityColor(severity) {
    if (severity === "critical" || severity === "high") {
        return "#ff6b57";
    }
    if (severity === "medium") {
        return "#f5be37";
    }
    return "#2ccf8f";
}

function resizeCanvasToDisplaySize(canvas) {
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(320, Math.floor(rect.width));
    const height = Math.max(240, Math.floor(rect.height || canvas.height));

    if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
    }
}

function drawEmptyCanvas(canvas, message) {
    if (!canvas) {
        return;
    }
    resizeCanvasToDisplaySize(canvas);
    const context = canvas.getContext("2d");
    context.clearRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "rgba(157, 174, 195, 0.9)";
    context.font = "14px Segoe UI";
    context.textAlign = "center";
    context.fillText(message, canvas.width / 2, canvas.height / 2);
}

function renderAttackClusters(clusters) {
    if (!clusters.length) {
        attackClusterListElement.innerHTML = `<div class="empty-state">No attack clusters available yet.</div>`;
        return;
    }

    attackClusterListElement.innerHTML = clusters
        .slice(0, 8)
        .map(
            (cluster) => `
                <div class="cluster-item ${escapeHtml(cluster.severity)}">
                    <div class="cluster-title">
                        <span>${escapeHtml(cluster.attack_type)}</span>
                        ${createSeverityBadge(cluster.severity)}
                    </div>
                    <p class="cluster-meta">
                        ${escapeHtml(cluster.source_ip)} -> ${escapeHtml(cluster.target_host)}
                    </p>
                    <p class="cluster-meta">
                        ${escapeHtml(cluster.event_count)} events | Risk ${escapeHtml(cluster.risk_score)} | ${escapeHtml(cluster.first_seen)} to ${escapeHtml(cluster.last_seen)}
                    </p>
                </div>
            `
        )
        .join("");
}

function drawAttackGraph(graph) {
    const nodes = graph.nodes || [];
    const edges = (graph.edges || []).filter((edge) => !hasUnknownCoreValues([edge.from, edge.to, edge.label]));
    if (!nodes.length || !edges.length) {
        drawEmptyCanvas(attackGraphCanvas, "No attack graph data yet");
        return;
    }

    resizeCanvasToDisplaySize(attackGraphCanvas);
    const context = attackGraphCanvas.getContext("2d");
    const width = attackGraphCanvas.width;
    const height = attackGraphCanvas.height;
    const visibleEdges = [...edges]
        .sort((left, right) => (right.risk_score + right.event_count * 10) - (left.risk_score + left.event_count * 10))
        .slice(0, 7);
    const rowTop = 74;
    const rowHeight = Math.max(46, Math.min(64, (height - rowTop - 26) / visibleEdges.length));
    const attackerX = width * 0.18;
    const attackX = width * 0.5;
    const targetX = width * 0.82;

    context.clearRect(0, 0, width, height);

    context.fillStyle = "rgba(7, 16, 24, 0.56)";
    context.fillRect(0, 0, width, height);

    context.fillStyle = "#eef4fb";
    context.font = "800 16px Segoe UI";
    context.textAlign = "center";
    context.fillText("ATTACKER IP", attackerX, 30);
    context.fillText("ATTACK DETAILS", attackX, 30);
    context.fillText("TARGET NODE", targetX, 30);

    [
        ["High", "#ff6b57", width - 210],
        ["Medium", "#f5be37", width - 138],
        ["Low", "#2ccf8f", width - 50],
    ].forEach(([label, color, x]) => {
        context.beginPath();
        context.arc(x - 26, 52, 6, 0, Math.PI * 2);
        context.fillStyle = color;
        context.fill();
        context.fillStyle = "rgba(238, 244, 251, 0.9)";
        context.font = "11px Segoe UI";
        context.textAlign = "left";
        context.fillText(label, x - 16, 56);
    });

    visibleEdges.forEach((edge, index) => {
        const y = rowTop + index * rowHeight + rowHeight / 2;
        const severityColor = getSeverityColor(edge.severity);

        context.fillStyle = index % 2 === 0 ? "rgba(255, 255, 255, 0.035)" : "rgba(255, 255, 255, 0.015)";
        context.fillRect(18, y - rowHeight / 2 + 5, width - 36, rowHeight - 10);

        context.strokeStyle = severityColor;
        context.lineWidth = Math.min(7, 2 + edge.event_count * 0.5);
        context.beginPath();
        context.moveTo(attackerX + 90, y);
        context.lineTo(targetX - 90, y);
        context.stroke();

        context.beginPath();
        context.moveTo(targetX - 90, y);
        context.lineTo(targetX - 108, y - 9);
        context.lineTo(targetX - 108, y + 9);
        context.closePath();
        context.fillStyle = severityColor;
        context.fill();

        context.fillStyle = "rgba(9, 17, 31, 0.96)";
        context.strokeStyle = "rgba(238, 244, 251, 0.22)";
        context.lineWidth = 1;
        context.beginPath();
        context.roundRect(attackerX - 92, y - 20, 184, 40, 8);
        context.fill();
        context.stroke();

        context.beginPath();
        context.roundRect(targetX - 92, y - 20, 184, 40, 8);
        context.fill();
        context.stroke();

        context.fillStyle = "rgba(9, 17, 31, 0.98)";
        context.beginPath();
        context.roundRect(attackX - 106, y - 25, 212, 50, 8);
        context.fill();
        context.strokeStyle = severityColor;
        context.lineWidth = 2;
        context.stroke();

        context.fillStyle = "#eef4fb";
        context.font = "700 12px Segoe UI";
        context.textAlign = "center";
        context.fillText(String(edge.from).slice(0, 24), attackerX, y + 4);
        context.fillText(String(edge.to).slice(0, 24), targetX, y + 4);

        context.font = "800 13px Segoe UI";
        context.fillText(String(edge.label).slice(0, 24), attackX, y - 6);
        context.font = "11px Segoe UI";
        context.fillStyle = "rgba(238, 244, 251, 0.82)";
        context.fillText(`${edge.event_count} events | risk ${edge.risk_score} | ${edge.severity}`, attackX, y + 12);
    });

    if (edges.length > visibleEdges.length) {
        context.fillStyle = "rgba(157, 174, 195, 0.9)";
        context.font = "12px Segoe UI";
        context.textAlign = "right";
        context.fillText(`Showing top ${visibleEdges.length} of ${edges.length} attack paths`, width - 20, height - 10);
    }
}

function drawAttackFrequency(clusters) {
    if (!clusters.length) {
        drawEmptyCanvas(attackFrequencyCanvas, "No attack frequency data yet");
        return;
    }

    resizeCanvasToDisplaySize(attackFrequencyCanvas);
    const context = attackFrequencyCanvas.getContext("2d");
    const width = attackFrequencyCanvas.width;
    const height = attackFrequencyCanvas.height;
    const buckets = {};

    clusters.forEach((cluster) => {
        const bucket = String(cluster.first_seen || "Unknown").slice(0, 16).replace("T", " ");
        buckets[bucket] = (buckets[bucket] || 0) + cluster.event_count;
    });

    const labels = Object.keys(buckets).sort().slice(-8);
    const values = labels.map((label) => buckets[label]);
    const maxValue = Math.max(...values, 1);
    const chartLeft = 42;
    const chartBottom = height - 42;
    const chartTop = 18;
    const barWidth = Math.max(18, (width - chartLeft - 24) / labels.length - 12);

    context.clearRect(0, 0, width, height);
    context.strokeStyle = "rgba(148, 163, 184, 0.28)";
    context.beginPath();
    context.moveTo(chartLeft, chartTop);
    context.lineTo(chartLeft, chartBottom);
    context.lineTo(width - 16, chartBottom);
    context.stroke();

    labels.forEach((label, index) => {
        const barHeight = ((chartBottom - chartTop - 10) * values[index]) / maxValue;
        const x = chartLeft + 14 + index * (barWidth + 12);
        const y = chartBottom - barHeight;
        context.fillStyle = "#49c6f8";
        context.fillRect(x, y, barWidth, barHeight);
        context.fillStyle = "#eef4fb";
        context.font = "12px Segoe UI";
        context.textAlign = "center";
        context.fillText(values[index], x + barWidth / 2, y - 6);
        context.fillStyle = "rgba(157, 174, 195, 0.92)";
        context.font = "10px Segoe UI";
        context.fillText(label.slice(5), x + barWidth / 2, chartBottom + 16);
    });
}

function drawSeverityDistribution(clusters) {
    if (!clusters.length) {
        drawEmptyCanvas(severityDistributionCanvas, "No severity data yet");
        return;
    }

    resizeCanvasToDisplaySize(severityDistributionCanvas);
    const context = severityDistributionCanvas.getContext("2d");
    const width = severityDistributionCanvas.width;
    const height = severityDistributionCanvas.height;
    const counts = { high: 0, medium: 0, low: 0 };
    clusters.forEach((cluster) => {
        const severity = cluster.severity === "critical" ? "high" : cluster.severity;
        counts[severity] = (counts[severity] || 0) + 1;
    });

    const total = Math.max(1, counts.high + counts.medium + counts.low);
    const centerX = width * 0.38;
    const centerY = height / 2;
    const radius = Math.min(width, height) * 0.28;
    let startAngle = -Math.PI / 2;

    context.clearRect(0, 0, width, height);
    Object.entries(counts).forEach(([severity, count]) => {
        const angle = (count / total) * Math.PI * 2;
        context.beginPath();
        context.moveTo(centerX, centerY);
        context.arc(centerX, centerY, radius, startAngle, startAngle + angle);
        context.closePath();
        context.fillStyle = getSeverityColor(severity);
        context.fill();
        startAngle += angle;
    });

    Object.entries(counts).forEach(([severity, count], index) => {
        const x = width * 0.68;
        const y = centerY - 34 + index * 34;
        context.fillStyle = getSeverityColor(severity);
        context.fillRect(x, y - 10, 14, 14);
        context.fillStyle = "#eef4fb";
        context.font = "13px Segoe UI";
        context.textAlign = "left";
        context.fillText(`${severity}: ${count}`, x + 22, y + 2);
    });
}

function renderIsolationAnalysis(analyses) {
    const isolatedAnalyses = analyses.filter((analysis) => analysis.action_taken === "Node Isolated" || analysis.action_taken === "Host Isolated");
    if (!isolatedAnalyses.length) {
        isolationAnalysisListElement.innerHTML = `<div class="empty-state">No isolated nodes detected yet.</div>`;
        return;
    }

    isolationAnalysisListElement.innerHTML = isolatedAnalyses
        .slice(0, 6)
        .map((analysis) => {
            const triggers = (analysis.trigger_events || [])
                .slice(0, 5)
                .map((trigger) => `<li>${escapeHtml(trigger)}</li>`)
                .join("");
            const severityClass = analysis.risk_score >= 70 ? "high" : analysis.risk_score >= 45 ? "medium" : "low";
            return `
                <div class="isolation-item ${severityClass}">
                    <div class="isolation-title">
                        <span>${escapeHtml(analysis.affected_host || "Unknown node")}</span>
                        <span>${escapeHtml(analysis.action_taken || "Reviewed")}</span>
                    </div>
                    <p class="isolation-meta">${escapeHtml(analysis.isolation_reason || analysis.reason)}</p>
                    <p class="isolation-meta">${escapeHtml(analysis.decision || "")}</p>
                    <ul class="trigger-list">${triggers}</ul>
                </div>
            `;
        })
        .join("");
}

function renderNetworkLogs(networkLogs) {
    const cleanNetworkLogs = networkLogs.filter(
        (log) => !hasUnknownCoreValues([log.local_ip, log.remote_ip, log.process])
    );

    if (!cleanNetworkLogs.length) {
        networkTableBodyElement.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state">No live network connections found.</td>
            </tr>
        `;
        return;
    }

    const nextMarkup = cleanNetworkLogs
        .slice(0, DISPLAY_LIMIT)
        .map(
            (log) => `
                <tr class="${log.is_threat ? "threat-row" : "safe-row"}">
                    <td>${escapeHtml(log.local_ip)}</td>
                    <td>${escapeHtml(log.local_port || "-")}</td>
                    <td>${escapeHtml(log.remote_ip)}</td>
                    <td>${escapeHtml(log.remote_port || "-")}</td>
                    <td>${escapeHtml(log.process || "Unknown")}</td>
                    <td>${escapeHtml(log.pid || "-")}</td>
                    <td>${escapeHtml(log.status || "UNKNOWN")}</td>
                    <td>${escapeHtml(log.risk_score)}</td>
                    <td>${createThreatBadge(log.is_threat)}</td>
                </tr>
            `
        )
        .join("");

    if (networkTableBodyElement.innerHTML !== nextMarkup) {
        networkTableBodyElement.innerHTML = nextMarkup;
    }
}

function renderProcessLogs(processLogs) {
    const cleanProcessLogs = processLogs.filter((log) => !hasUnknownCoreValues([log.local_ip, log.remote_ip, log.process]));

    if (!cleanProcessLogs.length) {
        processTableBodyElement.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state">No live network logs found.</td>
            </tr>
        `;
        return;
    }

    const nextMarkup = cleanProcessLogs
        .slice(0, DISPLAY_LIMIT)
        .map((log) => {
            const reasons = (log.detection_reasons || []).join(", ") || "normal activity";
            const actionTaken = log.risk_score >= 70 ? "Node Detached (Rule Based)" : "None";
            return `
                <tr class="${log.severity_label === "high" ? "threat-row" : "safe-row"}">
                    <td>${escapeHtml(log.local_ip)}</td>
                    <td>${escapeHtml(log.remote_ip)}</td>
                    <td>${escapeHtml(log.remote_port)}</td>
                    <td>${escapeHtml(log.process)}</td>
                    <td>${escapeHtml(log.pid)}</td>
                    <td>${escapeHtml(log.status)}</td>
                    <td>${createSeverityBadge(log.severity_label)} ${escapeHtml(log.risk_score)}</td>
                    <td>${escapeHtml(actionTaken)}</td>
                    <td>${escapeHtml(reasons)}</td>
                </tr>
            `;
        })
        .join("");

    if (processTableBodyElement.innerHTML !== nextMarkup) {
        processTableBodyElement.innerHTML = nextMarkup;
    }
}

function renderProcessGroups(groups) {
    if (!groups.length) {
        processGroupListElement.innerHTML = `<div class="empty-state">No repeated network groups need attention yet.</div>`;
        return;
    }

    processGroupListElement.innerHTML = groups
        .slice(0, 8)
        .map((group) => {
            const reasons = (group.why_attention || [])
                .slice(0, 4)
                .map((reason) => `<li>${escapeHtml(reason)}</li>`)
                .join("");
            return `
                <div class="group-item ${escapeHtml(group.severity)}">
                    <div class="group-title">
                        <span>${escapeHtml(group.remote_ip)}:${escapeHtml(group.remote_port)}</span>
                        ${createSeverityBadge(group.severity)}
                    </div>
                    <p class="group-meta">${escapeHtml(group.analysis)}</p>
                    <p class="group-meta">${escapeHtml(group.process)} | ${escapeHtml(group.event_count)} logs grouped | Risk ${escapeHtml(group.risk_score)} | ${escapeHtml(group.action_taken)}</p>
                    <ul class="trigger-list">${reasons}</ul>
                </div>
            `;
        })
        .join("");
}

function drawProcessGroupGraph(groups) {
    if (!groups.length) {
        drawEmptyCanvas(processGroupCanvas, "No process groups need attention");
        return;
    }

    resizeCanvasToDisplaySize(processGroupCanvas);
    const context = processGroupCanvas.getContext("2d");
    const width = processGroupCanvas.width;
    const height = processGroupCanvas.height;
    const visibleGroups = groups.slice(0, 7);
    const maxRisk = Math.max(...visibleGroups.map((group) => group.risk_score), 70);
    const left = 132;
    const right = width - 28;
    const rowHeight = Math.max(34, (height - 38) / visibleGroups.length);

    context.clearRect(0, 0, width, height);
    context.fillStyle = "rgba(7, 16, 24, 0.56)";
    context.fillRect(0, 0, width, height);
    context.fillStyle = "#eef4fb";
    context.font = "800 13px Segoe UI";
    context.textAlign = "left";
    context.fillText("Risk threshold: 70 = detach node", 12, 22);

    visibleGroups.forEach((group, index) => {
        const y = 46 + index * rowHeight;
        const barWidth = ((right - left) * group.risk_score) / maxRisk;
        context.fillStyle = "rgba(255, 255, 255, 0.04)";
        context.fillRect(left, y - 14, right - left, 24);
        context.fillStyle = getSeverityColor(group.severity);
        context.fillRect(left, y - 14, barWidth, 24);
        context.fillStyle = "#eef4fb";
        context.font = "12px Segoe UI";
        context.textAlign = "right";
        context.fillText(`${group.remote_ip}:${group.remote_port}`.slice(0, 24), left - 10, y + 3);
        context.textAlign = "left";
        context.fillText(`${group.risk_score} risk | ${group.event_count} logs`, left + barWidth + 8, y + 3);
    });

    const thresholdX = left + ((right - left) * 70) / maxRisk;
    context.strokeStyle = "#ff6b57";
    context.setLineDash([5, 4]);
    context.beginPath();
    context.moveTo(thresholdX, 34);
    context.lineTo(thresholdX, height - 12);
    context.stroke();
    context.setLineDash([]);
}

function renderVulnerabilities(vulnerabilities) {
    if (!vulnerabilities.length) {
        vulnerabilityTableBodyElement.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state">No vulnerable node findings detected.</td>
            </tr>
        `;
        return;
    }

    const nextMarkup = vulnerabilities
        .slice(0, DISPLAY_LIMIT)
        .map(
            (finding) => `
                <tr class="${finding.detach_recommended ? "threat-row" : "safe-row"}">
                    <td>${escapeHtml(finding.node)}</td>
                    <td>${escapeHtml(finding.vulnerability_type)}</td>
                    <td>${escapeHtml(finding.process || "-")}</td>
                    <td>${escapeHtml(finding.local_ip)}:${escapeHtml(finding.local_port || "-")}</td>
                    <td>${escapeHtml(finding.remote_ip || "-")}:${escapeHtml(finding.remote_port || "-")}</td>
                    <td>${escapeHtml(finding.risk_score)}</td>
                    <td>${createSeverityBadge(finding.severity_label)}</td>
                    <td>${escapeHtml(finding.action_taken || "None")}</td>
                    <td>${escapeHtml(finding.recommendation || "-")}</td>
                </tr>
            `
        )
        .join("");

    if (vulnerabilityTableBodyElement.innerHTML !== nextMarkup) {
        vulnerabilityTableBodyElement.innerHTML = nextMarkup;
    }
}

function renderAlerts() {
    const filteredAlerts = allAlerts.filter((alert) => {
        if (hasUnknownCoreValues([alert.source_ip || alert.threat_source_ip || alert.ip, alert.affected_host || alert.agent])) {
            return false;
        }
        if (alert.process && isUnknownValue(alert.process)) {
            return false;
        }
        if (currentFilter === "all") {
            return true;
        }
        if (currentFilter === "network") {
            return alert.is_network_alert;
        }
        return alert.severity_label === currentFilter;
    });

    if (!filteredAlerts.length) {
        tableBodyElement.innerHTML = `
            <tr>
                <td colspan="11" class="empty-state">No alerts found for the selected filter.</td>
            </tr>
        `;
        return;
    }

    const nextMarkup = filteredAlerts
        .slice(0, DISPLAY_LIMIT)
        .map(
            (alert) => `
                <tr class="${alert.is_threat ? "threat-row" : "safe-row"}">
                    <td>${escapeHtml(alert.timestamp)}</td>
                    <td>${escapeHtml(alert.source_ip || alert.threat_source_ip || alert.ip || "Unknown")}</td>
                    <td>${escapeHtml(alert.destination_ip || "-")}</td>
                    <td>${escapeHtml(alert.port || "-")}</td>
                    <td>${escapeHtml(alert.process || "-")}</td>
                    <td>${escapeHtml(alert.affected_host || alert.agent || "Unknown")}</td>
                    <td>${createSeverityBadge(alert.severity_label)}</td>
                    <td>${escapeHtml(alert.risk_score)}</td>
                    <td>${createThreatBadge(alert.is_threat)}</td>
                    <td>${escapeHtml(alert.action_taken || "None")}</td>
                    <td>${escapeHtml(alert.description)}</td>
                </tr>
            `
        )
        .join("");

    if (tableBodyElement.innerHTML !== nextMarkup) {
        tableBodyElement.innerHTML = nextMarkup;
    }
}

async function fetchNetworkLogs() {
    try {
        const response = await fetch("/api/network/logs");
        const data = await response.json();
        const networkLogs = data.network_logs || [];
        const nextSignature = JSON.stringify(
            networkLogs.slice(0, DISPLAY_LIMIT).map((log) => [
                log.local_ip,
                log.local_port,
                log.remote_ip,
                log.remote_port,
                log.process,
                log.pid,
                log.status,
                log.risk_score,
                log.is_threat,
            ])
        );

        networkCountElement.textContent = data.count || 0;
        networkMessageTextElement.textContent = data.message || "Live network connections updated.";

        if (nextSignature !== lastNetworkSignature) {
            lastNetworkSignature = nextSignature;
            renderNetworkLogs(networkLogs);
        }
    } catch (error) {
        networkMessageTextElement.textContent = "Unable to load live network connections.";
        networkTableBodyElement.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state">An error occurred while loading live network data.</td>
            </tr>
        `;
    }
}

async function fetchProcessLogs() {
    try {
        const response = await fetch("/api/network/logs");
        const data = await response.json();
        const processLogs = data.network_logs || [];
        const nextSignature = JSON.stringify(
            processLogs.slice(0, DISPLAY_LIMIT).map((log) => [
                log.local_ip,
                log.local_port,
                log.remote_ip,
                log.remote_port,
                log.pid,
                log.process,
                log.status,
                log.risk_score,
                log.severity_label,
                log.detection_reasons,
            ])
        );

        processCountElement.textContent = data.count || 0;
        processHighCountElement.textContent = processLogs.filter((log) => log.severity_label === "high").length;
        processMediumCountElement.textContent = processLogs.filter((log) => log.severity_label === "medium").length;
        processLowCountElement.textContent = processLogs.filter((log) => log.severity_label === "low").length;
        processMessageTextElement.textContent = `${data.message || "Live network logs updated."} High-risk threshold: 70.`;

        if (nextSignature !== lastProcessSignature) {
            lastProcessSignature = nextSignature;
            renderProcessLogs(processLogs);
        }
    } catch (error) {
        processMessageTextElement.textContent = "Unable to load live network logs.";
        processTableBodyElement.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state">An error occurred while loading network data.</td>
            </tr>
        `;
    }
}

async function fetchProcessGroups() {
    try {
        const response = await fetch("/api/network/groups");
        const data = await response.json();
        const groups = data.groups || [];
        const nextSignature = JSON.stringify(
            groups.map((group) => [
                group.group_id,
                group.remote_ip,
                group.remote_port,
                group.process,
                group.event_count,
                group.risk_score,
                group.severity,
                group.action_taken,
                group.why_attention,
            ])
        );

        processGroupCountElement.textContent = data.count || 0;
        processGroupMessageTextElement.textContent = `${data.message || "Network groups updated."} Detach threshold: ${data.threshold || 70}.`;

        if (nextSignature !== lastProcessGroupSignature) {
            lastProcessGroupSignature = nextSignature;
            renderProcessGroups(groups);
            drawProcessGroupGraph(groups);
        }
    } catch (error) {
        processGroupMessageTextElement.textContent = "Unable to load grouped process analysis.";
        processGroupListElement.innerHTML = `<div class="empty-state">An error occurred while loading grouped process analysis.</div>`;
        drawEmptyCanvas(processGroupCanvas, "Process grouping unavailable");
    }
}

async function fetchVulnerabilities() {
    try {
        const response = await fetch("/api/vulnerabilities");
        const data = await response.json();
        const vulnerabilities = data.vulnerabilities || [];
        const nextSignature = JSON.stringify(
            vulnerabilities.slice(0, DISPLAY_LIMIT).map((finding) => [
                finding.node,
                finding.vulnerability_type,
                finding.process,
                finding.local_ip,
                finding.local_port,
                finding.remote_ip,
                finding.remote_port,
                finding.risk_score,
                finding.action_taken,
            ])
        );

        vulnerabilityCountElement.textContent = data.count || 0;
        vulnerabilityMessageTextElement.textContent = data.message || "Live vulnerability analysis updated.";

        if (nextSignature !== lastVulnerabilitySignature) {
            lastVulnerabilitySignature = nextSignature;
            renderVulnerabilities(vulnerabilities);
        }
    } catch (error) {
        vulnerabilityMessageTextElement.textContent = "Unable to load vulnerability analysis.";
        vulnerabilityTableBodyElement.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state">An error occurred while loading vulnerability data.</td>
            </tr>
        `;
    }
}

async function fetchAttackGraph() {
    try {
        const response = await fetch("/api/attack-graph");
        const data = await response.json();
        const clusters = data.clusters || [];
        const nextSignature = JSON.stringify({
            nodes: data.nodes || [],
            edges: data.edges || [],
            clusters: clusters.map((cluster) => [
                cluster.cluster_id,
                cluster.attack_type,
                cluster.source_ip,
                cluster.target_host,
                cluster.event_count,
                cluster.severity,
                cluster.risk_score,
                cluster.first_seen,
                cluster.last_seen,
            ]),
        });

        attackClusterCountElement.textContent = clusters.length;
        attackGraphMessageElement.textContent = data.message || "Attack graph updated.";

        if (nextSignature !== lastAttackGraphSignature) {
            lastAttackGraphSignature = nextSignature;
            renderAttackClusters(clusters);
            drawAttackGraph(data);
            drawAttackFrequency(clusters);
            drawSeverityDistribution(clusters);
        }
    } catch (error) {
        attackGraphMessageElement.textContent = "Unable to load attack visualization.";
        attackClusterListElement.innerHTML = `<div class="empty-state">An error occurred while loading attack clusters.</div>`;
        drawEmptyCanvas(attackGraphCanvas, "Attack graph unavailable");
        drawEmptyCanvas(attackFrequencyCanvas, "Frequency chart unavailable");
        drawEmptyCanvas(severityDistributionCanvas, "Severity chart unavailable");
    }
}

async function fetchIsolationAnalysis() {
    try {
        const response = await fetch("/api/isolation-analysis");
        const data = await response.json();
        const analyses = data.isolation_analysis || [];
        const nextSignature = JSON.stringify(
            analyses.map((analysis) => [
                analysis.incident_id,
                analysis.affected_host,
                analysis.action_taken,
                analysis.isolation_reason,
                analysis.risk_score,
                analysis.trigger_events,
            ])
        );

        isolationCountElement.textContent = analyses.filter(
            (analysis) => analysis.action_taken === "Node Isolated" || analysis.action_taken === "Host Isolated"
        ).length;
        isolationMessageTextElement.textContent = data.message || "Isolation analysis updated.";

        if (nextSignature !== lastIsolationSignature) {
            lastIsolationSignature = nextSignature;
            renderIsolationAnalysis(analyses);
        }
    } catch (error) {
        isolationMessageTextElement.textContent = "Unable to load isolation analysis.";
        isolationAnalysisListElement.innerHTML = `<div class="empty-state">An error occurred while loading isolation analysis.</div>`;
    }
}

async function fetchAlerts() {
    try {
        const response = await fetch("/api/alerts");
        const data = await response.json();
        const latestAlerts = [...(data.alerts || [])].reverse();
        const nextSignature = JSON.stringify({
            summary: data.summary || {},
            alerts: latestAlerts.slice(0, DISPLAY_LIMIT).map((alert) => [
                alert.timestamp,
                alert.source_ip,
                alert.threat_source_ip,
                alert.destination_ip,
                alert.port,
                alert.process,
                alert.affected_host,
                alert.severity_label,
                alert.risk_score,
                alert.is_threat,
                alert.action_taken,
                alert.description,
                alert.is_network_alert,
            ]),
        });

        updateSummary(data.summary || {});
        messageTextElement.textContent = data.message || "Alerts updated.";
        sourceFileElement.textContent = `Source: ${data.source_file || "Unknown"}`;

        if (nextSignature !== lastRenderSignature) {
            allAlerts = latestAlerts;
            lastRenderSignature = nextSignature;
            renderAlerts();
        }
    } catch (error) {
        messageTextElement.textContent = "Unable to load alerts. Check the backend or log file.";
        sourceFileElement.textContent = "Source unavailable";
        tableBodyElement.innerHTML = `
            <tr>
                <td colspan="11" class="empty-state">An error occurred while loading alert data.</td>
            </tr>
        `;
    }
}

filterButtons.forEach((button) => {
    button.addEventListener("click", () => {
        filterButtons.forEach((item) => item.classList.remove("active"));
        button.classList.add("active");
        currentFilter = button.dataset.filter;
        renderAlerts();
    });
});

fetchAlerts();
fetchNetworkLogs();
fetchProcessLogs();
fetchProcessGroups();
fetchVulnerabilities();
fetchAttackGraph();
fetchIsolationAnalysis();
setInterval(fetchAlerts, 5000);
setInterval(fetchNetworkLogs, 10000);
setInterval(fetchProcessLogs, 5000);
setInterval(fetchProcessGroups, 5000);
setInterval(fetchVulnerabilities, 10000);
setInterval(fetchAttackGraph, 10000);
setInterval(fetchIsolationAnalysis, 10000);
window.addEventListener("resize", () => {
    lastAttackGraphSignature = "";
    lastProcessGroupSignature = "";
    fetchAttackGraph();
    fetchProcessGroups();
});
