import sqlite3
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from database import (
    init_db,
    yield_db,
    verify_password,
    create_session_token,
    verify_session_token,
    admin_add_station,
    admin_add_vehicle,
    admin_add_route,
    admin_add_trip,
)
from middleware import SQLiShieldMiddleware
from ai_engine import detector

ADMIN_COOKIE = "admin_session"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Transport SQLi Shield - Central Authority Admin", lifespan=lifespan)
app.add_middleware(SQLiShieldMiddleware)


def get_current_admin(request: Request, db: sqlite3.Connection = Depends(yield_db)):
    token = request.cookies.get(ADMIN_COOKIE)
    claims = verify_session_token(token)
    if not claims or claims.get("role") != "admin" or not claims.get("user_id"):
        return None
    cur = db.cursor()
    cur.execute(
        "SELECT user_id, username, email, role FROM users WHERE user_id = ? AND role = 'admin';",
        (claims["user_id"],),
    )
    row = cur.fetchone()
    return dict(row) if row else None


def require_admin(admin: dict | None = Depends(get_current_admin)):
    if not admin:
        return None
    return admin


@app.get("/api/admin/session")
def admin_session(admin: dict | None = Depends(get_current_admin)):
    return {"authenticated": bool(admin), "admin": admin}


@app.post("/api/admin/login")
def admin_login(
    username: str = Form(...),
    password: str = Form(...),
    db: sqlite3.Connection = Depends(yield_db),
):
    clean_user = username.strip()
    cur = db.cursor()
    cur.execute(
        "SELECT user_id, username, email, password_hash, role FROM users WHERE username = ? AND role = 'admin';",
        (clean_user,),
    )
    row = cur.fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return JSONResponse(status_code=401, content={"error": "Invalid administrator credentials."})

    token = create_session_token({"user_id": row["user_id"], "role": "admin"})
    resp = JSONResponse(
        content={
            "status": "authenticated",
            "admin": {"user_id": row["user_id"], "username": row["username"], "role": row["role"]},
        }
    )
    resp.set_cookie(key=ADMIN_COOKIE, value=token, httponly=True, samesite="lax")
    return resp


@app.post("/api/admin/logout")
def admin_logout():
    resp = JSONResponse(content={"status": "logged_out"})
    resp.delete_cookie(key=ADMIN_COOKIE)
    return resp


@app.get("/api/admin/metadata")
def get_transit_metadata(
    admin: dict | None = Depends(require_admin),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not admin:
        return JSONResponse(status_code=401, content={"error": "Admin authentication required."})
    cursor = db.cursor()
    cursor.execute("SELECT station_id, station_name, category FROM stations ORDER BY station_name ASC;")
    stations = [dict(r) for r in cursor.fetchall()]
    cursor.execute("SELECT vehicle_id, vehicle_reg_no, vehicle_type, mode, seating_capacity FROM vehicles ORDER BY vehicle_id DESC;")
    vehicles = [dict(r) for r in cursor.fetchall()]
    cursor.execute("""
        SELECT r.route_id, r.route_code, s1.station_name as orig, s2.station_name as dest
        FROM routes r
        JOIN stations s1 ON r.origin_station_id = s1.station_id
        JOIN stations s2 ON r.dest_station_id = s2.station_id
        ORDER BY r.route_id DESC;
    """)
    routes = [dict(r) for r in cursor.fetchall()]
    return {"stations": stations, "vehicles": vehicles, "routes": routes}


@app.post("/api/admin/station/create")
def create_station(
    code: str = Form(...),
    name: str = Form(...),
    city: str = Form(...),
    category: str = Form(...),
    admin: dict | None = Depends(require_admin),
):
    if not admin:
        return JSONResponse(status_code=401, content={"status": "error", "message": "Admin authentication required."})
    try:
        new_id = admin_add_station(code, name, city, category)
        return {"status": "success", "message": f"Station '{name}' created with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})


@app.post("/api/admin/vehicle/create")
def create_vehicle(
    reg_no: str = Form(...),
    vehicle_type: str = Form(...),
    mode: str = Form(...),
    seating_capacity: int = Form(...),
    admin: dict | None = Depends(require_admin),
):
    if not admin:
        return JSONResponse(status_code=401, content={"status": "error", "message": "Admin authentication required."})
    try:
        new_id = admin_add_vehicle(reg_no, vehicle_type, mode, seating_capacity)
        return {"status": "success", "message": f"Vehicle '{reg_no.strip().upper()}' added with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})


@app.post("/api/admin/route/create")
def create_route(
    code: str = Form(...),
    origin_id: int = Form(...),
    dest_id: int = Form(...),
    distance: float = Form(...),
    fare: float = Form(...),
    admin: dict | None = Depends(require_admin),
):
    if not admin:
        return JSONResponse(status_code=401, content={"status": "error", "message": "Admin authentication required."})
    try:
        new_id = admin_add_route(code, origin_id, dest_id, distance, fare)
        return {"status": "success", "message": f"Route '{code}' created with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})


@app.post("/api/admin/trip/create")
def create_trip(
    route_id: int = Form(...),
    vehicle_id: int = Form(...),
    departure: str = Form(...),
    arrival: str = Form(...),
    seats: int = Form(...),
    admin: dict | None = Depends(require_admin),
):
    if not admin:
        return JSONResponse(status_code=401, content={"status": "error", "message": "Admin authentication required."})
    try:
        new_id = admin_add_trip(route_id, vehicle_id, departure, arrival, seats)
        return {"status": "success", "message": f"Trip scheduled successfully with ID #{new_id}"}
    except Exception as e:
        return JSONResponse(status_code=400, content={"status": "error", "message": str(e)})


@app.get("/admin/logs")
def view_security_logs(
    admin: dict | None = Depends(require_admin),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not admin:
        return JSONResponse(status_code=401, content={"error": "Admin authentication required."})
    cursor = db.cursor()
    cursor.execute("SELECT * FROM attack_logs ORDER BY log_id DESC LIMIT 60;")
    logs = [dict(row) for row in cursor.fetchall()]
    return {"total_intercepted": len(logs), "logs": logs}


@app.get("/admin/test-payload")
def test_payload_ai(
    payload: str,
    admin: dict | None = Depends(require_admin),
):
    if not admin:
        return JSONResponse(status_code=401, content={"error": "Admin authentication required."})
    start_t = time.perf_counter()
    score = detector.predict_anomaly(payload)
    latency_ms = round((time.perf_counter() - start_t) * 1000.0, 2)
    return {
        "payload": payload,
        "anomaly_score": round(score, 4),
        "inference_ms": latency_ms,
        "threat_level": "CRITICAL" if score >= 0.70 else ("SUSPICIOUS" if score >= 0.50 else "BENIGN"),
        "action": "BLOCK" if score >= 0.50 else "ALLOW",
    }


@app.get("/", response_class=HTMLResponse)
def admin_unified_console():
    return """
    <!DOCTYPE html>
    <html lang="en" data-theme="dark">
    <head>
        <meta charset="UTF-8">
        <title>Transport SQLi Shield // Admin & SOC Console</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
        <style>
            :root[data-theme="dark"] {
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
                --header-grad: linear-gradient(90deg, #0d1527 0%, #111d38 100%);
            }
            :root[data-theme="light"] {
                --bg: #f1f5f9;
                --panel: #ffffff;
                --panel-border: #cbd5e1;
                --accent: #0284c7;
                --accent-purple: #7c3aed;
                --danger: #dc2626;
                --warning: #b45309;
                --success: #059669;
                --text: #0f172a;
                --muted: #475569;
                --header-grad: linear-gradient(90deg, #ffffff 0%, #e2e8f0 100%);
            }
            body {
                font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, monospace;
                background-color: var(--bg);
                color: var(--text);
                margin: 0;
                padding: 24px;
                transition: background-color 0.2s, color 0.2s;
            }
            .login-shell {
                max-width: 400px;
                margin: 70px auto;
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 12px;
                padding: 28px;
            }
            .login-shell h2 { margin: 0 0 6px 0; color: var(--accent); }
            .login-shell p { margin: 0 0 18px 0; font-size: 13px; color: var(--muted); }
            .header {
                display: flex;
                justify-content: space-between;
                align-items: center;
                flex-wrap: wrap;
                gap: 12px;
                background: var(--header-grad);
                border: 1px solid var(--panel-border);
                border-radius: 12px;
                padding: 16px 24px;
                margin-bottom: 20px;
            }
            .title-area h1 { margin: 0; font-size: 21px; color: var(--accent); }
            .title-area small { color: var(--muted); }
            .tabs-bar { display: flex; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }
            .tab-btn {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                color: var(--muted);
                padding: 10px 20px;
                border-radius: 8px;
                font-weight: bold;
                font-size: 13px;
                cursor: pointer;
            }
            .tab-btn.active { color: var(--accent); border-color: var(--accent); }
            .section { display: none; }
            .section.active { display: block; }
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
            .metric-val { font-size: 28px; font-weight: 800; margin-top: 6px; }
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
            .chart-box h3 { margin: 0 0 12px 0; font-size: 12px; color: var(--muted); text-transform: uppercase; }
            .sandbox-panel {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 18px;
                margin-bottom: 24px;
            }
            .sandbox-title { font-size: 13px; color: var(--accent); text-transform: uppercase; font-weight: bold; margin-bottom: 12px; }
            .sandbox-controls { display: flex; gap: 10px; }
            .sandbox-controls input {
                flex: 1;
                background: var(--bg);
                border: 1px solid var(--panel-border);
                padding: 12px;
                color: var(--text);
                border-radius: 6px;
                font-family: monospace;
            }
            .sandbox-btn, .btn-db-submit {
                background: linear-gradient(135deg, #0284c7, #00c2ff);
                color: #ffffff;
                border: none;
                padding: 12px 20px;
                font-weight: bold;
                border-radius: 6px;
                cursor: pointer;
            }
            .sandbox-result {
                margin-top: 12px;
                padding: 10px 14px;
                border-radius: 6px;
                background: var(--bg);
                border: 1px solid var(--panel-border);
                font-family: monospace;
                display: none;
                font-size: 13px;
            }
            .table-container {
                background: var(--panel);
                border: 1px solid var(--panel-border);
                border-radius: 10px;
                padding: 18px;
                overflow-x: auto;
            }
            .table-header-bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; gap: 10px; flex-wrap: wrap; }
            .search-filter {
                background: var(--bg);
                border: 1px solid var(--panel-border);
                padding: 10px 14px;
                border-radius: 6px;
                color: var(--text);
                font-size: 13px;
                width: 280px;
            }
            .btn-export {
                background: var(--bg);
                color: var(--accent);
                border: 1px solid var(--panel-border);
                padding: 9px 16px;
                border-radius: 6px;
                font-size: 12px;
                cursor: pointer;
                font-weight: bold;
            }
            table { width: 100%; border-collapse: collapse; }
            th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--panel-border); font-size: 13px; }
            th { color: var(--muted); text-transform: uppercase; font-size: 11px; }
            .payload-text { font-family: monospace; color: var(--warning); padding: 2px 6px; border-radius: 4px; word-break: break-all; }
            .badge-blocked {
                background: rgba(255, 0, 85, 0.14);
                color: var(--danger);
                border: 1px solid rgba(255, 0, 85, 0.4);
                padding: 3px 8px;
                border-radius: 4px;
                font-size: 11px;
                font-weight: bold;
            }
            .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 20px; }
            .db-card { background: var(--panel); border: 1px solid var(--panel-border); border-radius: 10px; padding: 20px; }
            .db-card h3 { margin: 0 0 12px 0; font-size: 14px; color: var(--accent); text-transform: uppercase; }
            label { display: block; font-size: 11px; text-transform: uppercase; color: var(--muted); margin: 10px 0 4px; font-weight: bold; }
            input, select {
                width: 100%;
                box-sizing: border-box;
                background: var(--bg);
                border: 1px solid var(--panel-border);
                color: var(--text);
                padding: 10px 12px;
                border-radius: 6px;
                font-size: 13px;
            }
            .btn-db-submit { width: 100%; margin-top: 14px; }
        </style>
    </head>
    <body>
        <div id="loginView" class="login-shell">
            <h2>Administrator Sign In</h2>
            <p>Authenticate to access SOC audit telemetry and fleet management.</p>
            <form onsubmit="handleAdminLogin(event)">
                <label>Admin Username</label>
                <input type="text" id="adminUserInput" value="admin" required>
                <label>Password</label>
                <input type="password" id="adminPassInput" placeholder="Enter admin password" required>
                <button type="submit" class="btn-db-submit">Sign In to Console</button>
            </form>
            <div id="adminLoginErr" style="color:var(--danger); font-size:13px; margin-top:10px;"></div>
            <button type="button" class="tab-btn" style="margin-top:14px; width:100%;" onclick="toggleTheme()" id="loginThemeBtn">Light Theme</button>
        </div>

        <div id="consoleView" style="display:none;">
            <div class="header">
                <div class="title-area">
                    <h1>TRANSPORT SQLi SHIELD // ADMIN & SOC</h1>
                    <small id="adminIdentityLabel">Authenticated Administrator Session</small>
                </div>
                <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
                    <button type="button" class="tab-btn" onclick="toggleTheme()" id="consoleThemeBtn">Light Theme</button>
                    <button type="button" class="tab-btn" onclick="handleAdminLogout()">Sign Out</button>
                </div>
            </div>

            <div class="tabs-bar">
                <button class="tab-btn active" onclick="switchTab('socTab', this)">SOC Threat Monitor</button>
                <button class="tab-btn" onclick="switchTab('dbTab', this)">Database Fleet Operations</button>
            </div>

            <div id="socTab" class="section active">
                <div class="metrics-grid">
                    <div class="metric-card danger">
                        <div class="metric-label">Threats Intercepted</div>
                        <div class="metric-val" id="threatCount">0</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Inference Engine Latency</div>
                        <div class="metric-val" id="latencyVal" style="color: var(--accent);">&lt; 3.2 ms</div>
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

                <div class="sandbox-panel">
                    <div class="sandbox-title">REAL-TIME PAYLOAD EVALUATION SANDBOX</div>
                    <div class="sandbox-controls">
                        <input type="text" id="sandboxInput" placeholder="Enter payload to evaluate against character n-gram model...">
                        <button class="sandbox-btn" onclick="testPayload()">Inspect Payload</button>
                    </div>
                    <div id="sandboxResult" class="sandbox-result"></div>
                    <div style="display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px;">
                        <button type="button" class="tab-btn" style="padding: 6px 12px; font-size: 11px;" onclick="fillSandbox(`' OR 1=1 --`)">Tautology</button>
                        <button type="button" class="tab-btn" style="padding: 6px 12px; font-size: 11px;" onclick="fillSandbox(`' UNION SELECT null, username, email FROM users --`)">UNION Select</button>
                        <button type="button" class="tab-btn" style="padding: 6px 12px; font-size: 11px;" onclick="fillSandbox(`1; DROP TABLE bookings; --`)">Stacked / Batch</button>
                        <button type="button" class="tab-btn" style="padding: 6px 12px; font-size: 11px;" onclick="fillSandbox(`Kempegowda International Airport`)">Benign Transit</button>
                    </div>
                </div>

                <div class="table-container">
                    <div class="table-header-bar">
                        <input type="text" class="search-filter" id="filterInput" placeholder="Filter by IP, endpoint, or payload..." onkeyup="filterLogs()">
                        <button class="btn-export" onclick="exportLogsToCSV()">Export Immutable Audit CSV</button>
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
                            <tr><td colspan="7" style="text-align: center; color: var(--muted);">Loading audit records...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <div id="dbTab" class="section">
                <div class="form-grid">
                    <div class="db-card">
                        <h3>Add Terminal / Stop</h3>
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
                        <h3>Register Fleet Vehicle</h3>
                        <form onsubmit="handleFormSubmit(event, '/api/admin/vehicle/create')">
                            <label>Registration / Flight / Rake No.</label>
                            <input type="text" name="reg_no" placeholder="e.g. KA-57-F-1122" required>
                            <label>Vehicle Model / Type</label>
                            <input type="text" name="vehicle_type" placeholder="e.g. Volvo 9600 Sleeper" required>
                            <label>Transit Mode</label>
                            <select name="mode">
                                <option value="BUS">BUS</option>
                                <option value="TRAIN">TRAIN</option>
                                <option value="FLIGHT">FLIGHT</option>
                            </select>
                            <label>Seating Capacity</label>
                            <input type="number" name="seating_capacity" value="45" min="1" required>
                            <button type="submit" class="btn-db-submit">Save Vehicle to DB</button>
                        </form>
                    </div>

                    <div class="db-card">
                        <h3>Create Transit Route</h3>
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
                        <h3>Schedule Trip / Fleet Assignment</h3>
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
                            <input type="number" name="seats" value="45" min="1" required>
                            <button type="submit" class="btn-db-submit">Publish Scheduled Trip</button>
                        </form>
                    </div>
                </div>
            </div>
        </div>

        <script>
            let cachedLogs = [];
            let timelineChart, vectorChart;
            let pollTimer = null;
            let isAuthenticated = false;

            function applyTheme(theme) {
                document.documentElement.setAttribute("data-theme", theme);
                localStorage.setItem("admin_theme", theme);
                const label = theme === "dark" ? "Light Theme" : "Dark Theme";
                const b1 = document.getElementById("loginThemeBtn");
                const b2 = document.getElementById("consoleThemeBtn");
                if (b1) b1.innerText = label;
                if (b2) b2.innerText = label;
            }

            function toggleTheme() {
                const cur = document.documentElement.getAttribute("data-theme") || "dark";
                applyTheme(cur === "dark" ? "light" : "dark");
            }

            function escapeHtml(str) {
                return String(str ?? "")
                    .replace(/&/g, "&amp;")
                    .replace(/</g, "&lt;")
                    .replace(/>/g, "&gt;")
                    .replace(/"/g, "&quot;")
                    .replace(/'/g, "&#39;");
            }

            function showLogin(msg = "") {
                isAuthenticated = false;
                if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
                document.getElementById("loginView").style.display = "block";
                document.getElementById("consoleView").style.display = "none";
                document.getElementById("adminLoginErr").innerText = msg;
            }

            function showConsole(adminInfo) {
                isAuthenticated = true;
                document.getElementById("loginView").style.display = "none";
                document.getElementById("consoleView").style.display = "block";
                document.getElementById("adminIdentityLabel").innerText = `Signed in as ${adminInfo.username} (Administrator)`;
                if (!timelineChart || !vectorChart) {
                    initCharts();
                }
                fetchAuditLogs();
                if (!pollTimer) {
                    pollTimer = setInterval(() => {
                        if (isAuthenticated) fetchAuditLogs();
                    }, 2500);
                }
            }

            async function handleAdminLogin(e) {
                e.preventDefault();
                document.getElementById("adminLoginErr").innerText = "";
                const fd = new FormData();
                fd.append("username", document.getElementById("adminUserInput").value);
                fd.append("password", document.getElementById("adminPassInput").value);

                const res = await fetch("/api/admin/login", { method: "POST", body: fd });
                const data = await res.json();
                if (!res.ok) {
                    document.getElementById("adminLoginErr").innerText =
                        data.reason || data.error || `Login failed (${res.status}).`;
                    return;
                }
                document.getElementById("adminPassInput").value = "";
                showConsole(data.admin);
            }

            async function handleAdminLogout() {
                await fetch("/api/admin/logout", { method: "POST" });
                showLogin();
            }

            function switchTab(tabId, btn) {
                document.querySelectorAll(".section").forEach(s => s.classList.remove("active"));
                document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
                document.getElementById(tabId).classList.add("active");
                btn.classList.add("active");
                if (tabId === "dbTab") loadMetadata();
            }

            function initCharts() {
                const ctxTimeline = document.getElementById("timelineChart").getContext("2d");
                timelineChart = new Chart(ctxTimeline, {
                    type: "line",
                    data: {
                        labels: [],
                        datasets: [{
                            label: "Threat Anomaly %",
                            data: [],
                            borderColor: "#00f0ff",
                            backgroundColor: "rgba(0, 240, 255, 0.12)",
                            fill: true,
                            tension: 0.35
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            x: { ticks: { color: "#64748b" } },
                            y: { min: 0, max: 100, ticks: { color: "#64748b" } }
                        },
                        plugins: { legend: { display: false } }
                    }
                });

                const ctxVector = document.getElementById("vectorChart").getContext("2d");
                vectorChart = new Chart(ctxVector, {
                    type: "doughnut",
                    data: {
                        labels: ["Tautology", "UNION Select", "Batch/Stacked", "Schema Probes"],
                        datasets: [{
                            data: [0, 0, 0, 0],
                            backgroundColor: ["#ff0055", "#a855f7", "#00f0ff", "#facc15"],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { position: "right", labels: { color: "#94a3b8", font: { size: 11 } } } }
                    }
                });
            }

            async function fetchAuditLogs() {
                try {
                    const res = await fetch("/admin/logs");
                    if (res.status === 401) { showLogin("Session expired. Sign in again."); return; }
                    const data = await res.json();
                    cachedLogs = data.logs || [];
                    document.getElementById("threatCount").innerText = data.total_intercepted;
                    renderTable(cachedLogs);
                    updateCharts(cachedLogs);
                } catch (e) { console.error("SOC sync error", e); }
            }

            function renderTable(logs) {
                const tbody = document.getElementById("auditTableBody");
                if (logs.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--muted);">No intercepted payloads recorded yet.</td></tr>';
                    return;
                }
                tbody.innerHTML = "";
                logs.forEach(log => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `
                        <td style="color: var(--accent); font-weight: bold;">#${escapeHtml(log.log_id)}</td>
                        <td style="color: var(--muted);">${escapeHtml(log.timestamp)}</td>
                        <td><code>${escapeHtml(log.client_ip)}</code></td>
                        <td><code>${escapeHtml(log.endpoint)}</code></td>
                        <td><span class="payload-text">${escapeHtml(log.suspicious_payload)}</span></td>
                        <td style="color: var(--danger); font-weight: bold;">${(Number(log.anomaly_score) * 100).toFixed(1)}%</td>
                        <td><span class="badge-blocked">${escapeHtml(log.action_taken)}</span></td>
                    `;
                    tbody.appendChild(tr);
                });
            }

            function updateCharts(logs) {
                if (!timelineChart || !vectorChart) return;
                const lastTen = [...logs].reverse().slice(-10);
                timelineChart.data.labels = lastTen.map(l => String(l.timestamp).split(" ")[1] || l.timestamp);
                timelineChart.data.datasets[0].data = lastTen.map(l => Number(l.anomaly_score) * 100);
                timelineChart.update();

                let tautology = 0, union = 0, batch = 0, probes = 0;
                logs.forEach(l => {
                    const p = String(l.suspicious_payload || "").toUpperCase();
                    if (/\\bUNION\\b/.test(p)) union++;
                    else if (p.includes(";") || /\\b(DROP|DELETE|TRUNCATE|ALTER|UPDATE|INSERT|SHUTDOWN)\\b/.test(p)) batch++;
                    else if (/\\b(SLEEP|WAITFOR\\s+DELAY|ORDER\\s+BY|GROUP\\s+BY|HAVING|INFORMATION_SCHEMA|SQLITE_VERSION)\\b/.test(p)) probes++;
                    else if (p.includes("1=1") || p.includes("'='") || /\\b(OR|AND)\\b\\s+\\S+\\s*=/.test(p)) tautology++;
                    else probes++;
                });
                vectorChart.data.datasets[0].data = [tautology, union, batch, probes];
                vectorChart.update();
            }

            function filterLogs() {
                const filter = document.getElementById("filterInput").value.toLowerCase();
                const filtered = cachedLogs.filter(l =>
                    String(l.suspicious_payload).toLowerCase().includes(filter) ||
                    String(l.client_ip).toLowerCase().includes(filter) ||
                    String(l.endpoint).toLowerCase().includes(filter)
                );
                renderTable(filtered);
            }

            async function testPayload() {
                const input = document.getElementById("sandboxInput").value;
                if (!input.trim()) return;
                const box = document.getElementById("sandboxResult");
                box.style.display = "block";
                box.innerHTML = "Evaluating payload...";

                const res = await fetch(`/admin/test-payload?payload=${encodeURIComponent(input)}`);
                if (res.status === 401) { showLogin("Session expired."); return; }
                const data = await res.json();
                const isBlocked = data.action === "BLOCK";
                document.getElementById("latencyVal").innerText = `${data.inference_ms} ms`;
                box.innerHTML = `
                    <strong>Result:</strong>
                    Score: <span style="color:${isBlocked ? 'var(--danger)':'var(--success)'}">${(Number(data.anomaly_score) * 100).toFixed(2)}%</span> |
                    Latency: <span style="color:var(--accent)">${escapeHtml(data.inference_ms)} ms</span> |
                    Level: <strong>${escapeHtml(data.threat_level)}</strong> |
                    Action: <strong>${escapeHtml(data.action)}</strong>
                `;
            }

            function fillSandbox(val) {
                document.getElementById("sandboxInput").value = val;
                testPayload();
            }

            function exportLogsToCSV() {
                if (cachedLogs.length === 0) { alert("No logs to export."); return; }
                let csv = "Log ID,Timestamp,Client IP,Endpoint,Flagged Payload,Anomaly Score,Action Taken\\n";
                cachedLogs.forEach(l => {
                    csv += `"${l.log_id}","${l.timestamp}","${l.client_ip}","${l.endpoint}","${String(l.suspicious_payload).replace(/"/g, '""')}","${l.anomaly_score}","${l.action_taken}"\\n`;
                });
                const blob = new Blob([csv], { type: "text/csv" });
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = `SQLi_Audit_Ledger_${new Date().toISOString().slice(0,10)}.csv`;
                a.click();
            }

            async function loadMetadata() {
                const res = await fetch("/api/admin/metadata");
                if (res.status === 401) { showLogin("Session expired."); return; }
                const data = await res.json();

                const orig = document.getElementById("routeOriginSelect");
                const dest = document.getElementById("routeDestSelect");
                orig.innerHTML = ""; dest.innerHTML = "";
                (data.stations || []).forEach(s => {
                    orig.innerHTML += `<option value="${s.station_id}">${escapeHtml(s.station_name)} (${escapeHtml(s.category)})</option>`;
                    dest.innerHTML += `<option value="${s.station_id}">${escapeHtml(s.station_name)} (${escapeHtml(s.category)})</option>`;
                });

                const rSel = document.getElementById("tripRouteSelect");
                rSel.innerHTML = "";
                (data.routes || []).forEach(r => {
                    rSel.innerHTML += `<option value="${r.route_id}">${escapeHtml(r.route_code)}: ${escapeHtml(r.orig)} &rarr; ${escapeHtml(r.dest)}</option>`;
                });

                const vSel = document.getElementById("tripVehicleSelect");
                vSel.innerHTML = "";
                (data.vehicles || []).forEach(v => {
                    vSel.innerHTML += `<option value="${v.vehicle_id}">${escapeHtml(v.vehicle_type)} (${escapeHtml(v.vehicle_reg_no)})</option>`;
                });
            }

            async function handleFormSubmit(e, url) {
                e.preventDefault();
                const formData = new FormData(e.target);
                const res = await fetch(url, { method: "POST", body: formData });
                const result = await res.json();
                alert(result.message || result.error || result.status);
                if (result.status === "success") {
                    e.target.reset();
                    loadMetadata();
                }
            }

            window.onload = async () => {
                applyTheme(localStorage.getItem("admin_theme") || "dark");
                try {
                    const res = await fetch("/api/admin/session");
                    const data = await res.json();
                    if (data.authenticated && data.admin) {
                        showConsole(data.admin);
                    } else {
                        showLogin();
                    }
                } catch (e) {
                    showLogin();
                }
            };
        </script>
    </body>
    </html>
    """