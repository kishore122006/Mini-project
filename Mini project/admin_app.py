import sqlite3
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


@app.get("/api/admin/bookings")
def admin_list_bookings(
    admin: dict | None = Depends(require_admin),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not admin:
        return JSONResponse(status_code=401, content={"error": "Admin authentication required."})
    cur = db.cursor()
    cur.execute("""
        SELECT
            b.booking_id,
            COALESCE(NULLIF(b.pnr_number, ''), b.ticket_number) AS pnr_number,
            b.ticket_number,
            u.user_id,
            u.username AS booked_by_username,
            u.full_name AS booked_by_name,
            u.email AS booked_by_email,
            b.passenger_name,
            b.passenger_age,
            b.passenger_gender,
            b.quota_type,
            b.seat_label,
            b.fare_paid,
            b.payment_status,
            b.booking_timestamp,
            r.route_code,
            s1.station_name AS origin,
            s2.station_name AS destination,
            v.mode,
            v.vehicle_type
        FROM bookings b
        JOIN users u ON b.user_id = u.user_id
        JOIN trips t ON b.trip_id = t.trip_id
        JOIN routes r ON t.route_id = r.route_id
        JOIN stations s1 ON r.origin_station_id = s1.station_id
        JOIN stations s2 ON r.dest_station_id = s2.station_id
        JOIN vehicles v ON t.vehicle_id = v.vehicle_id
        ORDER BY b.booking_id DESC
        LIMIT 120;
    """)
    rows = [dict(r) for r in cur.fetchall()]
    return {"count": len(rows), "bookings": rows}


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
        SELECT r.route_id, r.route_code, s1.station_name AS orig, s2.station_name AS dest, s1.category AS mode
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
    info = detector.inspect_payload(payload)
    score = float(info["score"])
    return {
        "payload": payload,
        "anomaly_score": score,
        "ml_probability": info["ml_probability"],
        "heuristic_boosted": info["heuristic_boosted"],
        "matched_vector": info["matched_vector"],
        "model_source": info["model_source"],
        "inference_ms": info["inference_ms"],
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
        <title>Transport SQLi Shield // Operations & SOC</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
        <style>
            :root[data-theme="dark"] {
                --bg: #0b0f17;
                --surface: #121824;
                --surface-2: #182030;
                --border: rgba(148, 163, 184, 0.14);
                --border-strong: rgba(148, 163, 184, 0.26);
                --text: #eef2f6;
                --muted: #93a1b5;
                --accent: #38bdf8;
                --accent-ink: #061018;
                --warm: #e5a93c;
                --success: #34d399;
                --danger: #f87171;
                --shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
            }
            :root[data-theme="light"] {
                --bg: #f6f5f1;
                --surface: #ffffff;
                --surface-2: #efede6;
                --border: rgba(15, 23, 42, 0.11);
                --border-strong: rgba(15, 23, 42, 0.22);
                --text: #141b26;
                --muted: #5b6778;
                --accent: #0f6b8a;
                --accent-ink: #ffffff;
                --warm: #b4690e;
                --success: #0d7a55;
                --danger: #b91c1c;
                --shadow: 0 10px 26px rgba(15, 23, 42, 0.06);
            }
            * { box-sizing: border-box; }
            body {
                font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
                background-color: var(--bg);
                color: var(--text);
                margin: 0;
                padding: 28px 32px 56px;
                line-height: 1.5;
                -webkit-font-smoothing: antialiased;
                transition: background-color 0.2s ease, color 0.2s ease;
            }
            @media (max-width: 760px) {
                body { padding: 18px 16px 40px; }
            }
            .login-shell {
                max-width: 410px;
                margin: 76px auto;
                background: var(--surface);
                border: 1px solid var(--border-strong);
                border-radius: 14px;
                padding: 28px;
                box-shadow: var(--shadow);
            }
            .login-shell h2 { margin: 0 0 6px 0; font-size: 20px; letter-spacing: -0.02em; }
            .login-shell p { margin: 0 0 18px 0; font-size: 13px; color: var(--muted); }
            .header {
                max-width: 1240px;
                margin: 0 auto 20px;
                display: flex;
                justify-content: space-between;
                align-items: center;
                flex-wrap: wrap;
                gap: 14px;
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 14px;
                padding: 18px 24px;
                box-shadow: var(--shadow);
            }
            .title-area h1 {
                margin: 0;
                font-size: 20px;
                font-weight: 700;
                letter-spacing: -0.02em;
            }
            .title-area h1 span { color: var(--accent); }
            .title-area small { color: var(--muted); font-size: 12px; }
            .console-wrap {
                max-width: 1240px;
                margin: 0 auto;
            }
            .tabs-bar {
                display: flex;
                gap: 8px;
                margin-bottom: 22px;
                flex-wrap: wrap;
            }
            .tab-btn {
                background: var(--surface);
                border: 1px solid var(--border);
                color: var(--muted);
                padding: 9px 18px;
                border-radius: 8px;
                font-weight: 600;
                font-size: 13px;
                cursor: pointer;
                transition: all 0.15s ease;
            }
            .tab-btn:hover {
                color: var(--text);
                border-color: var(--border-strong);
            }
            .tab-btn.active {
                background: var(--surface-2);
                color: var(--accent);
                border-color: var(--accent);
            }
            .section { display: none; }
            .section.active { display: block; }
            .metrics-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
                gap: 14px;
                margin-bottom: 20px;
            }
            .metric-card {
                background: var(--surface);
                border: 1px solid var(--border);
                border-top: 2px solid var(--accent);
                border-radius: 12px;
                padding: 18px 20px;
            }
            .metric-card.danger { border-top-color: var(--danger); }
            .metric-card.warm { border-top-color: var(--warm); }
            .metric-card.green { border-top-color: var(--success); }
            .metric-label {
                font-size: 11px;
                font-weight: 700;
                text-transform: uppercase;
                color: var(--muted);
                letter-spacing: 0.08em;
            }
            .metric-val {
                font-size: 28px;
                font-weight: 700;
                margin-top: 6px;
                font-variant-numeric: tabular-nums;
            }
            .charts-grid {
                display: grid;
                grid-template-columns: 2fr 1fr;
                gap: 14px;
                margin-bottom: 20px;
            }
            @media (max-width: 900px) { .charts-grid { grid-template-columns: 1fr; } }
            .chart-box {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 18px 20px;
                height: 250px;
            }
            .chart-box h3 {
                margin: 0 0 12px 0;
                font-size: 11px;
                font-weight: 700;
                color: var(--muted);
                letter-spacing: 0.08em;
                text-transform: uppercase;
            }
            .sandbox-panel {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 18px 20px;
                margin-bottom: 20px;
            }
            .sandbox-title {
                font-size: 11px;
                font-weight: 700;
                color: var(--accent);
                letter-spacing: 0.08em;
                text-transform: uppercase;
                margin-bottom: 10px;
            }
            .sandbox-controls { display: flex; gap: 10px; flex-wrap: wrap; }
            .sandbox-controls input {
                flex: 1;
                min-width: 240px;
                background: var(--bg);
                border: 1px solid var(--border);
                padding: 10px 13px;
                color: var(--text);
                border-radius: 8px;
                font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
                font-size: 13px;
            }
            .sandbox-btn, .btn-db-submit {
                background: var(--accent);
                color: var(--accent-ink);
                border: none;
                padding: 10px 20px;
                font-weight: 600;
                border-radius: 8px;
                cursor: pointer;
                font-size: 13px;
            }
            .sandbox-result {
                margin-top: 12px;
                padding: 11px 14px;
                border-radius: 8px;
                background: var(--bg);
                border: 1px solid var(--border);
                font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
                display: none;
                font-size: 12.5px;
            }
            .table-container {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 18px 20px;
                overflow-x: auto;
            }
            .table-header-bar {
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 14px;
                gap: 10px;
                flex-wrap: wrap;
            }
            .search-filter {
                background: var(--bg);
                border: 1px solid var(--border);
                padding: 9px 13px;
                border-radius: 8px;
                color: var(--text);
                font-size: 13px;
                width: 290px;
            }
            .btn-export {
                background: var(--surface-2);
                color: var(--text);
                border: 1px solid var(--border);
                padding: 8px 15px;
                border-radius: 8px;
                font-size: 12px;
                cursor: pointer;
                font-weight: 600;
            }
            .btn-export:hover { border-color: var(--border-strong); }
            table { width: 100%; border-collapse: collapse; }
            th, td {
                padding: 11px 13px;
                text-align: left;
                border-bottom: 1px solid var(--border);
                font-size: 13px;
            }
            th {
                color: var(--muted);
                font-weight: 700;
                text-transform: uppercase;
                font-size: 11px;
                letter-spacing: 0.06em;
            }
            .payload-text {
                font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
                color: var(--warm);
                background: var(--bg);
                padding: 3px 7px;
                border-radius: 5px;
                border: 1px solid var(--border);
                word-break: break-all;
                font-size: 12px;
            }
            .badge-blocked {
                background: rgba(248, 113, 113, 0.14);
                color: var(--danger);
                border: 1px solid rgba(248, 113, 113, 0.35);
                padding: 3px 8px;
                border-radius: 6px;
                font-size: 11px;
                font-weight: 700;
            }
            .badge-ok {
                background: rgba(52, 211, 153, 0.14);
                color: var(--success);
                border: 1px solid rgba(52, 211, 153, 0.35);
                padding: 3px 8px;
                border-radius: 6px;
                font-size: 11px;
                font-weight: 700;
            }
            .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
            .db-card {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 20px;
            }
            .db-card h3 {
                margin: 0 0 10px 0;
                font-size: 13px;
                font-weight: 700;
                color: var(--accent);
                letter-spacing: 0.06em;
                text-transform: uppercase;
            }
            label {
                display: block;
                font-size: 11px;
                text-transform: uppercase;
                letter-spacing: 0.07em;
                color: var(--muted);
                margin: 10px 0 4px;
                font-weight: 700;
            }
            input, select {
                width: 100%;
                background: var(--bg);
                border: 1px solid var(--border);
                color: var(--text);
                padding: 9px 12px;
                border-radius: 8px;
                font-size: 13px;
                font-family: inherit;
            }
            input:focus, select:focus { outline: none; border-color: var(--accent); }
            .btn-db-submit { width: 100%; margin-top: 14px; }
        </style>
    </head>
    <body>
        <div id="loginView" class="login-shell">
            <h2>Operations Sign In</h2>
            <p>Access SOC threat telemetry, passenger bookings, and fleet schedules.</p>
            <form onsubmit="handleAdminLogin(event)">
                <label>Administrator Username</label>
                <input type="text" id="adminUserInput" value="admin" required>
                <label>Password</label>
                <input type="password" id="adminPassInput" placeholder="Enter password" required>
                <button type="submit" class="btn-db-submit">Sign In</button>
            </form>
            <div id="adminLoginErr" style="color:var(--danger); font-size:13px; margin-top:10px;"></div>
            <button type="button" class="tab-btn" style="margin-top:14px; width:100%;" onclick="toggleTheme()" id="loginThemeBtn">Light Theme</button>
        </div>

        <div id="consoleView" style="display:none;">
            <div class="header">
                <div class="title-area">
                    <h1>NagarTransit <span>// Operations &amp; SOC</span></h1>
                    <small id="adminIdentityLabel">Authenticated Administrator Session</small>
                </div>
                <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
                    <button type="button" class="tab-btn" onclick="toggleTheme()" id="consoleThemeBtn">Light Theme</button>
                    <button type="button" class="tab-btn" onclick="handleAdminLogout()">Sign Out</button>
                </div>
            </div>

            <div class="console-wrap">
                <div class="tabs-bar">
                    <button class="tab-btn active" onclick="switchTab('socTab', this)">Threat Monitor</button>
                    <button class="tab-btn" onclick="switchTab('bookingsTab', this)">Passenger Bookings</button>
                    <button class="tab-btn" onclick="switchTab('dbTab', this)">Fleet &amp; Schedules</button>
                </div>

                <div id="socTab" class="section active">
                    <div class="metrics-grid">
                        <div class="metric-card danger">
                            <div class="metric-label">Intercepted Payloads</div>
                            <div class="metric-val" id="threatCount">0</div>
                        </div>
                        <div class="metric-card">
                            <div class="metric-label">Inference Latency</div>
                            <div class="metric-val" id="latencyVal" style="color: var(--accent);">&lt; 3.2 ms</div>
                        </div>
                        <div class="metric-card warm">
                            <div class="metric-label">Detector Pipeline</div>
                            <div class="metric-val" style="font-size: 19px; margin-top: 10px;">TF-IDF + LR</div>
                        </div>
                        <div class="metric-card green">
                            <div class="metric-label">Audit Ledger</div>
                            <div class="metric-val" style="font-size: 18px; margin-top: 11px; color: var(--success);">Trigger Protected</div>
                        </div>
                    </div>

                    <div class="charts-grid">
                        <div class="chart-box">
                            <h3>Anomaly Score Trend</h3>
                            <div style="height: 190px;"><canvas id="timelineChart"></canvas></div>
                        </div>
                        <div class="chart-box">
                            <h3>Attack Vectors</h3>
                            <div style="height: 190px; display: flex; justify-content: center;"><canvas id="vectorChart"></canvas></div>
                        </div>
                    </div>

                    <div class="sandbox-panel">
                        <div class="sandbox-title">Payload Evaluation Sandbox</div>
                        <div class="sandbox-controls">
                            <input type="text" id="sandboxInput" placeholder="Test an input string against the SQLi detector...">
                            <button class="sandbox-btn" onclick="testPayload()">Evaluate</button>
                        </div>
                        <div id="sandboxResult" class="sandbox-result"></div>
                        <div style="display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px;">
                            <button type="button" class="tab-btn" style="padding: 5px 12px; font-size: 12px;" onclick="fillSandbox(`' OR 1=1 --`)">Tautology</button>
                            <button type="button" class="tab-btn" style="padding: 5px 12px; font-size: 12px;" onclick="fillSandbox(`' UNION SELECT null, username, email FROM users --`)">UNION Select</button>
                            <button type="button" class="tab-btn" style="padding: 5px 12px; font-size: 12px;" onclick="fillSandbox(`1; DROP TABLE bookings; --`)">Stacked Query</button>
                            <button type="button" class="tab-btn" style="padding: 5px 12px; font-size: 12px;" onclick="fillSandbox(`Kempegowda International Airport`)">Benign Hub</button>
                        </div>
                    </div>

                    <div class="table-container">
                        <div class="table-header-bar">
                            <input type="text" class="search-filter" id="filterInput" placeholder="Filter by IP, endpoint, or payload..." onkeyup="filterLogs()">
                            <button class="btn-export" onclick="exportLogsToCSV()">Export CSV</button>
                        </div>
                        <table>
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Timestamp</th>
                                    <th>Client IP</th>
                                    <th>Endpoint</th>
                                    <th>Payload</th>
                                    <th>Score</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody id="auditTableBody">
                                <tr><td colspan="7" style="text-align: center; color: var(--muted);">Loading audit records...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <div id="bookingsTab" class="section">
                    <div class="table-container">
                        <div class="table-header-bar">
                            <input type="text" class="search-filter" id="bookingFilterInput" placeholder="Filter by PNR, account, passenger, or route..." onkeyup="renderBookingsTable()">
                            <button class="btn-export" onclick="loadAdminBookings()">Refresh</button>
                        </div>
                        <table>
                            <thead>
                                <tr>
                                    <th>PNR / Ticket</th>
                                    <th>Booked By</th>
                                    <th>Passenger</th>
                                    <th>Route &amp; Quota</th>
                                    <th>Seat</th>
                                    <th>Fare</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody id="adminBookingsBody">
                                <tr><td colspan="7" style="text-align: center; color: var(--muted);">Loading bookings...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <div id="dbTab" class="section">
                    <div class="form-grid">
                        <div class="db-card">
                            <h3>Add Terminal / Hub</h3>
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
                                <button type="submit" class="btn-db-submit">Save Hub</button>
                            </form>
                        </div>

                        <div class="db-card">
                            <h3>Register Vehicle</h3>
                            <form onsubmit="handleFormSubmit(event, '/api/admin/vehicle/create')">
                                <label>Registration / Flight / Rake</label>
                                <input type="text" name="reg_no" placeholder="e.g. KA-57-F-1122" required>
                                <label>Vehicle Type</label>
                                <input type="text" name="vehicle_type" placeholder="e.g. Volvo 9600 Sleeper" required>
                                <label>Transit Mode</label>
                                <select name="mode" id="vehicleModeSelect" onchange="updateDefaultCapacity()">
                                    <option value="BUS">BUS (45 Seats)</option>
                                    <option value="TRAIN">TRAIN (240 Seats)</option>
                                    <option value="FLIGHT">FLIGHT (180 Seats)</option>
                                </select>
                                <label>Seating Capacity</label>
                                <input type="number" name="seating_capacity" id="vehicleCapInput" value="45" min="1" required>
                                <button type="submit" class="btn-db-submit">Save Vehicle</button>
                            </form>
                        </div>

                        <div class="db-card">
                            <h3>Create Route</h3>
                            <form onsubmit="handleFormSubmit(event, '/api/admin/route/create')">
                                <label>Route Code</label>
                                <input type="text" name="code" placeholder="e.g. R-204" required>
                                <label>Origin Hub</label>
                                <select name="origin_id" id="routeOriginSelect" onchange="syncDestStationOptions()"></select>
                                <label>Destination Hub</label>
                                <select name="dest_id" id="routeDestSelect"></select>
                                <label>Distance (KM)</label>
                                <input type="number" step="0.1" name="distance" placeholder="e.g. 18.5" required>
                                <label>Base Fare (₹)</label>
                                <input type="number" step="0.5" name="fare" placeholder="e.g. 45.00" required>
                                <button type="submit" class="btn-db-submit">Save Route</button>
                            </form>
                        </div>

                        <div class="db-card">
                            <h3>Schedule Trip</h3>
                            <form onsubmit="handleFormSubmit(event, '/api/admin/trip/create')">
                                <label>Route</label>
                                <select name="route_id" id="tripRouteSelect" onchange="syncTripVehicles()"></select>
                                <label>Assigned Vehicle</label>
                                <select name="vehicle_id" id="tripVehicleSelect" onchange="syncTripSeats()"></select>
                                <label>Departure</label>
                                <input type="text" name="departure" placeholder="e.g. 11:30 AM" required>
                                <label>Arrival</label>
                                <input type="text" name="arrival" placeholder="e.g. 01:00 PM" required>
                                <label>Available Seats</label>
                                <input type="number" name="seats" id="tripSeatsInput" value="45" min="1" required>
                                <button type="submit" class="btn-db-submit">Publish Trip</button>
                            </form>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <script>
            let cachedLogs = [];
            let cachedBookings = [];
            let metaCache = { stations: [], vehicles: [], routes: [] };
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
                document.getElementById("adminIdentityLabel").innerText = `Signed in as ${adminInfo.username}`;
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
                if (tabId === "bookingsTab") loadAdminBookings();
                if (tabId === "dbTab") loadMetadata();
            }

            async function loadAdminBookings() {
                const res = await fetch("/api/admin/bookings");
                if (res.status === 401) { showLogin("Session expired."); return; }
                const data = await res.json();
                cachedBookings = data.bookings || [];
                renderBookingsTable();
            }

            function renderBookingsTable() {
                const filter = (document.getElementById("bookingFilterInput")?.value || "").toLowerCase();
                const tbody = document.getElementById("adminBookingsBody");
                const rows = cachedBookings.filter(b =>
                    String(b.pnr_number).toLowerCase().includes(filter) ||
                    String(b.ticket_number).toLowerCase().includes(filter) ||
                    String(b.booked_by_username).toLowerCase().includes(filter) ||
                    String(b.passenger_name).toLowerCase().includes(filter) ||
                    String(b.origin).toLowerCase().includes(filter) ||
                    String(b.destination).toLowerCase().includes(filter)
                );
                if (!rows.length) {
                    tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--muted);">No bookings found.</td></tr>';
                    return;
                }
                tbody.innerHTML = "";
                rows.forEach(b => {
                    const tr = document.createElement("tr");
                    const badgeClass = b.payment_status === "CONFIRMED" ? "badge-ok" : "badge-blocked";
                    tr.innerHTML = `
                        <td><strong>${escapeHtml(b.pnr_number)}</strong><br><small style="color:var(--muted);">${escapeHtml(b.ticket_number)}</small></td>
                        <td><strong>${escapeHtml(b.booked_by_username)}</strong><br><small style="color:var(--muted);">${escapeHtml(b.booked_by_email)}</small></td>
                        <td>${escapeHtml(b.passenger_name || "-")} (${escapeHtml(b.passenger_age || "-")}/${escapeHtml(b.passenger_gender || "-")})</td>
                        <td>${escapeHtml(b.origin)} &rarr; ${escapeHtml(b.destination)}<br><small style="color:var(--muted);">${escapeHtml(b.mode)} &middot; ${escapeHtml(b.quota_type)}</small></td>
                        <td><strong>${escapeHtml(b.seat_label)}</strong></td>
                        <td>&#8377;${Number(b.fare_paid).toFixed(2)}</td>
                        <td><span class="${badgeClass}">${escapeHtml(b.payment_status)}</span></td>
                    `;
                    tbody.appendChild(tr);
                });
            }

            function initCharts() {
                const ctxTimeline = document.getElementById("timelineChart").getContext("2d");
                timelineChart = new Chart(ctxTimeline, {
                    type: "line",
                    data: {
                        labels: [],
                        datasets: [{
                            label: "Anomaly %",
                            data: [],
                            borderColor: "#38bdf8",
                            backgroundColor: "rgba(56, 189, 248, 0.12)",
                            fill: true,
                            tension: 0.35
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            x: { ticks: { color: "#93a1b5" } },
                            y: { min: 0, max: 100, ticks: { color: "#93a1b5" } }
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
                            backgroundColor: ["#f87171", "#818cf8", "#38bdf8", "#e5a93c"],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { position: "right", labels: { color: "#93a1b5", font: { size: 11 } } } }
                    }
                });
            }

            async function fetchAuditLogs() {
                try {
                    const res = await fetch("/admin/logs");
                    if (res.status === 401) { showLogin("Session expired."); return; }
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
                    tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--muted);">No intercepted payloads recorded.</td></tr>';
                    return;
                }
                tbody.innerHTML = "";
                logs.forEach(log => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `
                        <td style="color: var(--accent); font-weight: 700;">#${escapeHtml(log.log_id)}</td>
                        <td style="color: var(--muted);">${escapeHtml(log.timestamp)}</td>
                        <td><code>${escapeHtml(log.client_ip)}</code></td>
                        <td><code>${escapeHtml(log.endpoint)}</code></td>
                        <td><span class="payload-text">${escapeHtml(log.suspicious_payload)}</span></td>
                        <td style="color: var(--danger); font-weight: 700;">${(Number(log.anomaly_score) * 100).toFixed(1)}%</td>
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
                const scoreNum = Number(data.anomaly_score);
                const scorePct = Number.isFinite(scoreNum) ? (scoreNum * 100).toFixed(2) : "0.00";
                const mlNum = Number(data.ml_probability);
                const mlPct = Number.isFinite(mlNum) ? (mlNum * 100).toFixed(1) : "0.0";
                const isBlocked = data.action === "BLOCK";
                document.getElementById("latencyVal").innerText = `${data.inference_ms ?? 0} ms`;
                box.innerHTML = `
                    <strong>Result:</strong>
                    Score: <span style="color:${isBlocked ? 'var(--danger)':'var(--success)'}">${scorePct}%</span> (ML: ${mlPct}%${data.heuristic_boosted ? ` + Rule: ${escapeHtml(data.matched_vector || "Heuristic")}` : ""}) &middot;
                    Latency: <span style="color:var(--accent)">${escapeHtml(data.inference_ms)} ms</span> &middot;
                    Level: <strong>${escapeHtml(data.threat_level || "N/A")}</strong> &middot;
                    Action: <strong>${escapeHtml(data.action || "N/A")}</strong>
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

            function updateDefaultCapacity() {
                const mode = document.getElementById("vehicleModeSelect").value;
                const capEl = document.getElementById("vehicleCapInput");
                if (mode === "BUS") capEl.value = 45;
                else if (mode === "TRAIN") capEl.value = 240;
                else if (mode === "FLIGHT") capEl.value = 180;
            }

            function syncDestStationOptions() {
                const origSel = document.getElementById("routeOriginSelect");
                const destSel = document.getElementById("routeDestSelect");
                const origId = Number(origSel.value);
                const origStation = metaCache.stations.find(s => Number(s.station_id) === origId);
                const targetMode = origStation ? origStation.category : null;

                destSel.innerHTML = "";
                metaCache.stations
                    .filter(s => (!targetMode || s.category === targetMode) && Number(s.station_id) !== origId)
                    .forEach(s => {
                        destSel.innerHTML += `<option value="${s.station_id}">${escapeHtml(s.station_name)} (${escapeHtml(s.category)})</option>`;
                    });
            }

            function syncTripVehicles() {
                const rSel = document.getElementById("tripRouteSelect");
                const vSel = document.getElementById("tripVehicleSelect");
                const routeId = Number(rSel.value);
                const routeObj = metaCache.routes.find(r => Number(r.route_id) === routeId);
                const targetMode = routeObj ? routeObj.mode : null;

                vSel.innerHTML = "";
                metaCache.vehicles
                    .filter(v => !targetMode || v.mode === targetMode)
                    .forEach(v => {
                        vSel.innerHTML += `<option value="${v.vehicle_id}" data-cap="${v.seating_capacity}">${escapeHtml(v.vehicle_type)} (${escapeHtml(v.vehicle_reg_no)} &middot; ${v.seating_capacity} seats)</option>`;
                    });
                syncTripSeats();
            }

            function syncTripSeats() {
                const vSel = document.getElementById("tripVehicleSelect");
                const opt = vSel.options[vSel.selectedIndex];
                if (opt && opt.dataset.cap) {
                    document.getElementById("tripSeatsInput").value = opt.dataset.cap;
                }
            }

            async function loadMetadata() {
                const res = await fetch("/api/admin/metadata");
                if (res.status === 401) { showLogin("Session expired."); return; }
                const data = await res.json();
                metaCache = {
                    stations: data.stations || [],
                    vehicles: data.vehicles || [],
                    routes: data.routes || [],
                };

                const orig = document.getElementById("routeOriginSelect");
                orig.innerHTML = "";
                metaCache.stations.forEach(s => {
                    orig.innerHTML += `<option value="${s.station_id}">${escapeHtml(s.station_name)} (${escapeHtml(s.category)})</option>`;
                });
                syncDestStationOptions();

                const rSel = document.getElementById("tripRouteSelect");
                rSel.innerHTML = "";
                metaCache.routes.forEach(r => {
                    rSel.innerHTML += `<option value="${r.route_id}">${escapeHtml(r.route_code)} [${escapeHtml(r.mode)}]: ${escapeHtml(r.orig)} &rarr; ${escapeHtml(r.dest)}</option>`;
                });
                syncTripVehicles();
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