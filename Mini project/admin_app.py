# admin_app.py
import sqlite3
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Form
from fastapi.responses import HTMLResponse, JSONResponse
from database import init_db, get_db, admin_add_station, admin_add_route, admin_add_trip
from middleware import SQLiShieldMiddleware
from ai_engine import detector

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(title="Transport SQLi Shield - Central Authority Admin", lifespan=lifespan)
app.add_middleware(SQLiShieldMiddleware)

# --- Admin Database Management APIs ---

@app.get("/api/admin/metadata")
def get_transit_metadata(db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT station_id, station_name, category FROM stations ORDER BY station_name ASC;")
    stations = [dict(r) for r in cursor.fetchall()]
    cursor.execute("SELECT vehicle_id, vehicle_reg_no, vehicle_type, mode FROM vehicles;")
    vehicles = [dict(r) for r in cursor.fetchall()]
    cursor.execute("""
        SELECT r.route_id, r.route_code, s1.station_name as orig, s2.station_name as dest 
        FROM routes r
        JOIN stations s1 ON r.origin_station_id = s1.station_id
        JOIN stations s2 ON r.dest_station_id = s2.station_id;
    """)
    routes = [dict(r) for r in cursor.fetchall()]
    return {"stations": stations, "vehicles": vehicles, "routes": routes}

@app.post("/api/admin/station/create")
def create_station(code: str = Form(...), name: str = Form(...), city: str = Form(...), category: str = Form(...)):
    try:
        new_id = admin_add_station(code, name, city, category)
        return {"status": "success", "message": f"Station '{name}' created with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})

@app.post("/api/admin/route/create")
def create_route(code: str = Form(...), origin_id: int = Form(...), dest_id: int = Form(...), distance: float = Form(...), fare: float = Form(...)):
    try:
        new_id = admin_add_route(code, origin_id, dest_id, distance, fare)
        return {"status": "success", "message": f"Route '{code}' created with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})

@app.post("/api/admin/trip/create")
def create_trip(route_id: int = Form(...), vehicle_id: int = Form(...), departure: str = Form(...), arrival: str = Form(...), seats: int = Form(...)):
    try:
        new_id = admin_add_trip(route_id, vehicle_id, departure, arrival, seats)
        return {"status": "success", "message": f"Trip scheduled successfully with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})

# --- Admin Security Endpoints ---

@app.get("/admin/logs")
def view_security_logs(db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM attack_logs ORDER BY timestamp DESC LIMIT 60;")
    logs = [dict(row) for row in cursor.fetchall()]
    return {"total_intercepted": len(logs), "logs": logs}

@app.get("/admin/test-payload")
def test_payload_ai(payload: str):
    score = detector.predict_anomaly(payload)
    return {
        "payload": payload,
        "anomaly_score": round(score, 4),
        "threat_level": "CRITICAL" if score >= 0.70 else ("SUSPICIOUS" if score >= 0.50 else "BENIGN"),
        "action": "BLOCK" if score >= 0.50 else "ALLOW"
    }

# --- Full Feature SOC & Admin Console Frontend ---

@app.get("/", response_class=HTMLResponse)
def admin_unified_console():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Transport SQLi Shield // NextGen SOC & Admin</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
        <style>
            :root {
                --bg: #060913;
                --panel: #0d1527;
                --panel-border: #1e2e4a;
                --accent: #00f0ff;
                --accent-purple: #a855f7;
                --danger: #ff0055;
                --warning: #facc15;
                --success: #00ff88;
                --text: #f8fafc;
                --muted: #64748b;
            }
            body {
                font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, monospace;
                background-color: var(--bg);
                color: var(--text);
                margin: 0;
                padding: 24px;
            }
            .header {
                display: flex;
                justify-content: space-between;
                align-items: center;
                background: linear-gradient(90deg, #0d1527 0%, #111d38 100%);
                border: 1px solid var(--panel-border);
                border-radius: 12px;
                padding: 16px 24px;
                margin-bottom: 20px;
            }
            .title-area h1 {
                margin: 0;
                font-size: 22px;
                letter-spacing: 1px;
                background: linear-gradient(45deg, var(--accent), #7000ff);
                -webkit-background-clip: text;
                -webkit-text-fill-color: transparent;
            }
            .title-area small { color: var(--muted); }
            
            /* Tabs Navigation */
            .tabs-bar {
                display: flex;
                gap: 12px;
                margin-bottom: 20px;
            }
            .tab-btn {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                color: var(--muted);
                padding: 10px 22px;
                border-radius: 8px;
                font-weight: bold;
                font-size: 13px;
                cursor: pointer;
                transition: 0.2s;
            }
            .tab-btn.active {
                color: var(--accent);
                border-color: var(--accent);
                background: #131e33;
                box-shadow: 0 0 15px rgba(0, 240, 255, 0.15);
            }
            .section { display: none; }
            .section.active { display: block; }

            /* Top 4 Metrics */
            .metrics-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
                gap: 16px;
                margin-bottom: 24px;
            }
            .metric-card {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 18px;
                border-left: 4px solid var(--accent);
            }
            .metric-card.danger { border-left-color: var(--danger); }
            .metric-card.purple { border-left-color: var(--accent-purple); }
            .metric-card.green { border-left-color: var(--success); }
            .metric-label { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 1px; }
            .metric-val { font-size: 30px; font-weight: 800; margin-top: 6px; }

            /* Charts */
            .charts-grid {
                display: grid;
                grid-template-columns: 2fr 1fr;
                gap: 16px;
                margin-bottom: 24px;
            }
            @media (max-width: 900px) { .charts-grid { grid-template-columns: 1fr; } }
            .chart-box {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 18px;
                height: 250px;
            }
            .chart-box h3 {
                margin: 0 0 12px 0;
                font-size: 12px;
                color: var(--muted);
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }

            /* Payload Sandbox */
            .sandbox-panel {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 18px;
                margin-bottom: 24px;
            }
            .sandbox-title {
                font-size: 13px;
                color: var(--accent);
                text-transform: uppercase;
                font-weight: bold;
                letter-spacing: 0.5px;
                margin-bottom: 12px;
                display: flex;
                align-items: center;
                gap: 8px;
            }
            .sandbox-controls { display: flex; gap: 10px; }
            .sandbox-controls input {
                flex: 1;
                background: #060913;
                border: 1px solid var(--panel-border);
                padding: 12px;
                color: #f8fafc;
                border-radius: 6px;
                font-family: monospace;
            }
            .sandbox-btn {
                background: linear-gradient(135deg, #00f0ff, #0077ff);
                color: black;
                border: none;
                padding: 12px 24px;
                font-weight: bold;
                border-radius: 6px;
                cursor: pointer;
            }
            .sandbox-result {
                margin-top: 12px;
                padding: 10px 14px;
                border-radius: 6px;
                background: #060913;
                border: 1px solid var(--panel-border);
                font-family: monospace;
                display: none;
                font-size: 13px;
            }

            /* Table & Controls */
            .table-container {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 18px;
            }
            .table-header-bar {
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 16px;
            }
            .search-filter {
                background: #060913;
                border: 1px solid var(--panel-border);
                padding: 10px 14px;
                border-radius: 6px;
                color: white;
                font-size: 13px;
                width: 280px;
            }
            .search-filter:focus { outline: none; border-color: var(--accent); }
            .btn-export {
                background: #1e293b;
                color: var(--accent);
                border: 1px solid var(--panel-border);
                padding: 9px 16px;
                border-radius: 6px;
                font-size: 12px;
                cursor: pointer;
                font-weight: bold;
                display: flex;
                align-items: center;
                gap: 6px;
            }
            .btn-export:hover { background: #334155; }
            table { width: 100%; border-collapse: collapse; }
            th, td {
                padding: 12px 14px;
                text-align: left;
                border-bottom: 1px solid #131e33;
                font-size: 13px;
            }
            th { color: var(--muted); text-transform: uppercase; font-size: 11px; background: rgba(0,0,0,0.2); }
            .payload-text {
                font-family: monospace;
                color: var(--warning);
                background: rgba(0,0,0,0.4);
                padding: 3px 6px;
                border-radius: 4px;
                word-break: break-all;
            }
            .badge-blocked {
                background: rgba(255, 0, 85, 0.15);
                color: var(--danger);
                border: 1px solid rgba(255, 0, 85, 0.4);
                padding: 3px 8px;
                border-radius: 4px;
                font-size: 11px;
                font-weight: bold;
            }

            /* Database Ops Tab Forms */
            .form-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
                gap: 20px;
            }
            .db-card {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 22px;
            }
            .db-card h3 {
                margin: 0 0 14px 0;
                font-size: 14px;
                color: var(--accent);
                text-transform: uppercase;
            }
            label {
                display: block;
                font-size: 11px;
                text-transform: uppercase;
                color: var(--muted);
                margin: 10px 0 4px;
                font-weight: bold;
            }
            .db-card input, .db-card select {
                width: 100%;
                box-sizing: border-box;
                background: #060913;
                border: 1px solid var(--panel-border);
                color: white;
                padding: 10px 12px;
                border-radius: 6px;
                font-size: 13px;
            }
            .btn-db-submit {
                width: 100%;
                margin-top: 16px;
                background: linear-gradient(135deg, #00f0ff, #0077ff);
                color: black;
                border: none;
                padding: 12px;
                font-weight: bold;
                border-radius: 6px;
                cursor: pointer;
            }
        </style>
    </head>
    <body>
        <div class="header">
            <div class="title-area">
                <h1>TRANSPORT SQLi SHIELD // NEXTGEN SOC</h1>
                <small>Autonomous AI Anomaly Engine & Immutable Audit Ledger</small>
            </div>
            <div style="display: flex; align-items: center; gap: 14px;">
                <span style="background: rgba(0, 255, 136, 0.1); color: var(--success); border: 1px solid rgba(0, 255, 136, 0.3); padding: 6px 14px; border-radius: 99px; font-size: 12px; font-weight: bold;">
                    ● REAL-TIME SENTINEL ACTIVE
                </span>
            </div>
        </div>

        <div class="tabs-bar">
            <button class="tab-btn active" onclick="switchTab('socTab', this)">🛡️ Transport SQLi Shield SOC</button>
            <button class="tab-btn" onclick="switchTab('dbTab', this)">🗄 Database Fleet Operations</button>
        </div>

        <!-- TAB 1: FULL CYBERPUNK SOC MONITOR -->
        <div id="socTab" class="section active">
            <!-- 4 Metrics Restored -->
            <div class="metrics-grid">
                <div class="metric-card danger">
                    <div class="metric-label">Threats Intercepted</div>
                    <div class="metric-val" id="threatCount">0</div>
                </div>
                <div class="metric-card">
                    <div class="metric-label">Inference Engine Latency</div>
                    <div class="metric-val" style="color: var(--accent);">&lt; 3.2 ms</div>
                </div>
                <div class="metric-card purple">
                    <div class="metric-label">Model Pipeline</div>
                    <div class="metric-val" style="font-size: 20px; margin-top: 14px;">TF-IDF + LR</div>
                </div>
                <div class="metric-card green">
                    <div class="metric-label">Audit Table Schema</div>
                    <div class="metric-val" style="font-size: 19px; margin-top: 14px; color: var(--success);">3NF (Trigger Locked)</div>
                </div>
            </div>

            <!-- Charts Grid -->
            <div class="charts-grid">
                <div class="chart-box">
                    <h3>Real-Time Threat Severity Timeline</h3>
                    <div style="height: 190px;"><canvas id="timelineChart"></canvas></div>
                </div>
                <div class="chart-box">
                    <h3>Attack Pattern Classifications</h3>
                    <div style="height: 190px; display: flex; justify-content: center;"><canvas id="vectorChart"></canvas></div>
                </div>
            </div>

            <!-- Payload Evaluation Sandbox Restored -->
            <div class="sandbox-panel">
                <div class="sandbox-title">⚡ REAL-TIME PAYLOAD EVALUATION SANDBOX</div>
                <div class="sandbox-controls">
                    <input type="text" id="sandboxInput" placeholder="Input an SQL payload to test AI model in real time (e.g. ' UNION SELECT @@version --)...">
                    <button class="sandbox-btn" onclick="testPayload()">Inspect Payload</button>
                </div>
                <div id="sandboxResult" class="sandbox-result"></div>
            </div>

            <!-- Audit Logs Table with Filter & CSV Export Restored -->
            <div class="table-container">
                <div class="table-header-bar">
                    <input type="text" class="search-filter" id="filterInput" placeholder="Filter by IP, endpoint, or payload..." onkeyup="filterLogs()">
                    <button class="btn-export" onclick="exportLogsToCSV()">📥 Export Immutable Audit CSV</button>
                </div>
                <table>
                    <thead>
                        <tr>
                            <th>Log ID</th>
                            <th>Timestamp</th>
                            <th>Origin IP</th>
                            <th>Target Endpoint</th>
                            <th>Captured Payload</th>
                            <th>Anomaly Score</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody id="auditTableBody">
                        <tr><td colspan="7" style="text-align: center; color: var(--muted);">Connecting to Security Audit Bus...</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- TAB 2: DATABASE FLEET OPERATIONS -->
        <div id="dbTab" class="section">
            <div class="form-grid">
                <div class="db-card">
                    <h3>➕ Add Terminal / Stop</h3>
                    <form onsubmit="handleFormSubmit(event, '/api/admin/station/create')">
                        <label>Station Code</label>
                        <input type="text" name="code" placeholder="e.g. HBL-BUS" required>
                        <label>Station Name</label>
                        <input type="text" name="name" placeholder="e.g. Hebbal Flyover Junction" required>
                        <label>City</label>
                        <input type="text" name="city" value="Bengaluru" required>
                        <label>Transit Mode</label>
                        <select name="category">
                            <option value="BUS">Bus Stand / TTMC</option>
                            <option value="TRAIN">Metro / Railway Station</option>
                            <option value="FLIGHT">Airport Terminal</option>
                        </select>
                        <button type="submit" class="btn-db-submit">Save Station to DB</button>
                    </form>
                </div>

                <div class="db-card">
                    <h3>➕ Create Transit Route</h3>
                    <form onsubmit="handleFormSubmit(event, '/api/admin/route/create')">
                        <label>Route Code</label>
                        <input type="text" name="code" placeholder="e.g. R-204" required>
                        <label>Origin Station</label>
                        <select name="origin_id" id="routeOriginSelect"></select>
                        <label>Destination Station</label>
                        <select name="dest_id" id="routeDestSelect"></select>
                        <label>Distance (KM)</label>
                        <input type="number" step="0.1" name="distance" placeholder="e.g. 18.5" required>
                        <label>Base Fare (₹)</label>
                        <input type="number" step="0.5" name="fare" placeholder="e.g. 45.00" required>
                        <button type="submit" class="btn-db-submit">Save Route to DB</button>
                    </form>
                </div>

                <div class="db-card">
                    <h3>➕ Schedule Trip / Fleet Assignment</h3>
                    <form onsubmit="handleFormSubmit(event, '/api/admin/trip/create')">
                        <label>Select Route</label>
                        <select name="route_id" id="tripRouteSelect"></select>
                        <label>Assigned Vehicle</label>
                        <select name="vehicle_id" id="tripVehicleSelect"></select>
                        <label>Departure Time</label>
                        <input type="text" name="departure" placeholder="e.g. 11:30 AM" required>
                        <label>Arrival Time</label>
                        <input type="text" name="arrival" placeholder="e.g. 01:00 PM" required>
                        <label>Available Seats</label>
                        <input type="number" name="seats" value="45" required>
                        <button type="submit" class="btn-db-submit">Publish Scheduled Trip</button>
                    </form>
                </div>
            </div>
        </div>

        <script>
            let cachedLogs = [];
            let timelineChart, vectorChart;

            function switchTab(tabId, btn) {
                document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
                document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
                document.getElementById(tabId).classList.add('active');
                btn.classList.add('active');
                if (tabId === 'dbTab') loadMetadata();
            }

            function initCharts() {
                const ctxTimeline = document.getElementById('timelineChart').getContext('2d');
                timelineChart = new Chart(ctxTimeline, {
                    type: 'line',
                    data: {
                        labels: [],
                        datasets: [{
                            label: 'Threat Anomaly %',
                            data: [],
                            borderColor: '#00f0ff',
                            backgroundColor: 'rgba(0, 240, 255, 0.1)',
                            fill: true,
                            tension: 0.35
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            x: { grid: { color: '#131e33' }, ticks: { color: '#64748b' } },
                            y: { min: 0, max: 100, grid: { color: '#131e33' }, ticks: { color: '#64748b' } }
                        },
                        plugins: { legend: { display: false } }
                    }
                });

                const ctxVector = document.getElementById('vectorChart').getContext('2d');
                vectorChart = new Chart(ctxVector, {
                    type: 'doughnut',
                    data: {
                        labels: ['Tautology', 'UNION Select', 'Batch/Stacked', 'Schema Probes'],
                        datasets: [{
                            data: [1, 1, 1, 1],
                            backgroundColor: ['#ff0055', '#a855f7', '#00f0ff', '#facc15'],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { position: 'right', labels: { color: '#94a3b8', font: { size: 11 } } } }
                    }
                });
            }

            async function fetchAuditLogs() {
                try {
                    const res = await fetch('/admin/logs');
                    const data = await res.json();
                    cachedLogs = data.logs || [];
                    document.getElementById('threatCount').innerText = data.total_intercepted;
                    renderTable(cachedLogs);
                    updateCharts(cachedLogs);
                } catch(e) { console.error("SOC sync error", e); }
            }

            function renderTable(logs) {
                const tbody = document.getElementById('auditTableBody');
                if (logs.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--muted);">No attacks detected yet. Fire a simulated attack to view live interception.</td></tr>';
                    return;
                }
                tbody.innerHTML = '';
                logs.forEach(log => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td style="color: var(--accent); font-weight: bold;">#${log.log_id}</td>
                        <td style="color: var(--muted);">${log.timestamp}</td>
                        <td><code>${log.client_ip}</code></td>
                        <td><code>${log.endpoint}</code></td>
                        <td><span class="payload-text">${log.suspicious_payload}</span></td>
                        <td style="color: #ff0055; font-weight: bold;">${(log.anomaly_score * 100).toFixed(1)}%</td>
                        <td><span class="badge-blocked">${log.action_taken}</span></td>
                    `;
                    tbody.appendChild(tr);
                });
            }

            function updateCharts(logs) {
                if (logs.length === 0) return;
                const lastTen = [...logs].reverse().slice(-10);
                timelineChart.data.labels = lastTen.map(l => l.timestamp.split(' ')[1] || l.timestamp);
                timelineChart.data.datasets[0].data = lastTen.map(l => l.anomaly_score * 100);
                timelineChart.update();

                let tautology = 0, union = 0, batch = 0, probes = 0;
                logs.forEach(l => {
                    const p = l.suspicious_payload.toUpperCase();
                    if (p.includes("1=1") || p.includes("'A'='A") || p.includes("OR")) tautology++;
                    else if (p.includes("UNION")) union++;
                    else if (p.includes(";") || p.includes("DROP")) batch++;
                    else probes++;
                });
                vectorChart.data.datasets[0].data = [tautology, union, batch, probes];
                vectorChart.update();
            }

            function filterLogs() {
                const filter = document.getElementById('filterInput').value.toLowerCase();
                const filtered = cachedLogs.filter(l => 
                    l.suspicious_payload.toLowerCase().includes(filter) ||
                    l.client_ip.toLowerCase().includes(filter) ||
                    l.endpoint.toLowerCase().includes(filter)
                );
                renderTable(filtered);
            }

            async function testPayload() {
                const input = document.getElementById('sandboxInput').value;
                if (!input.trim()) return;
                const box = document.getElementById('sandboxResult');
                box.style.display = 'block';
                box.innerHTML = 'Evaluating syntax against character n-gram model...';

                const res = await fetch(`/admin/test-payload?payload=${encodeURIComponent(input)}`);
                const data = await res.json();
                const isBlocked = data.action === "BLOCK";
                box.innerHTML = `
                    <strong>Analysis Result:</strong> 
                    Anomaly Score: <span style="color:${isBlocked ? '#ff0055':'#00ff88'}">${(data.anomaly_score * 100).toFixed(2)}%</span> | 
                    Threat Level: <span style="color:${isBlocked ? '#ff0055':'#00ff88'}">${data.threat_level}</span> | 
                    Action: <strong>${data.action}</strong>
                `;
            }

            function exportLogsToCSV() {
                if (cachedLogs.length === 0) { alert("No logs to export!"); return; }
                let csv = "Log ID,Timestamp,Client IP,Endpoint,Flagged Payload,Anomaly Score,Action Taken\\n";
                cachedLogs.forEach(l => {
                    csv += `"${l.log_id}","${l.timestamp}","${l.client_ip}","${l.endpoint}","${l.suspicious_payload.replace(/"/g, '""')}","${l.anomaly_score}","${l.action_taken}"\\n`;
                });
                const blob = new Blob([csv], { type: 'text/csv' });
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `SQLi_Audit_Ledger_${new Date().toISOString().slice(0,10)}.csv`;
                a.click();
            }

            async function loadMetadata() {
                const res = await fetch('/api/admin/metadata');
                const data = await res.json();
                
                const orig = document.getElementById('routeOriginSelect');
                const dest = document.getElementById('routeDestSelect');
                orig.innerHTML = ''; dest.innerHTML = '';
                data.stations.forEach(s => {
                    orig.innerHTML += `<option value="${s.station_id}">${s.station_name} (${s.category})</option>`;
                    dest.innerHTML += `<option value="${s.station_id}">${s.station_name} (${s.category})</option>`;
                });

                const rSel = document.getElementById('tripRouteSelect');
                rSel.innerHTML = '';
                data.routes.forEach(r => {
                    rSel.innerHTML += `<option value="${r.route_id}">${r.route_code}: ${r.orig} &rarr; ${r.dest}</option>`;
                });

                const vSel = document.getElementById('tripVehicleSelect');
                vSel.innerHTML = '';
                data.vehicles.forEach(v => {
                    vSel.innerHTML += `<option value="${v.vehicle_id}">${v.vehicle_type} (${v.vehicle_reg_no})</option>`;
                });
            }

            async function handleFormSubmit(e, url) {
                e.preventDefault();
                const formData = new FormData(e.target);
                const res = await fetch(url, { method: 'POST', body: formData });
                const result = await res.json();
                alert(result.message || result.status);
                if (result.status === 'success') {
                    e.target.reset();
                    loadMetadata();
                }
            }

            window.onload = () => {
                initCharts();
                fetchAuditLogs();
                setInterval(fetchAuditLogs, 2500);
            };
        </script>
    </body>
    </html>
    """