# main.py
import sqlite3
import random
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Query, Form
from fastapi.responses import FileResponse, JSONResponse
from database import init_db, get_db
from middleware import SQLiShieldMiddleware
from ai_engine import detector

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(title="Transport SQLi Shield", lifespan=lifespan)
app.add_middleware(SQLiShieldMiddleware)

# --- Frontend Portal Endpoints (Served as Separate Templates) ---

@app.get("/", response_class=FileResponse)
def commuter_portal():
    """Serves the separate Commuter Booking Portal."""
    return FileResponse(TEMPLATES_DIR / "commuter.html")

@app.get("/dashboard", response_class=FileResponse)
def get_dashboard():
    """Serves the separate NextGen SOC Security Dashboard."""
    return FileResponse(TEMPLATES_DIR / "dashboard.html")

# --- Transit Core APIs ---

@app.get("/api/v1/trips/search")
def search_trips(
    origin: str = Query("", description="Departure station/airport"),
    destination: str = Query("", description="Destination station/airport"),
    mode: str = Query("ALL", description="ALL, FLIGHT, BUS, or TRAIN"),
    db: sqlite3.Connection = Depends(get_db)
):
    cursor = db.cursor()
    query = """
    SELECT 
        t.trip_id,
        r.route_code,
        s_orig.station_name AS origin,
        s_dest.station_name AS destination,
        v.vehicle_type,
        v.mode,
        v.vehicle_reg_no,
        t.departure_time,
        t.arrival_time,
        t.available_seats,
        t.status,
        r.base_fare
    FROM trips t
    JOIN routes r ON t.route_id = r.route_id
    JOIN stations s_orig ON r.origin_station_id = s_orig.station_id
    JOIN stations s_dest ON r.dest_station_id = s_dest.station_id
    JOIN vehicles v ON t.vehicle_id = v.vehicle_id
    WHERE (s_orig.station_name LIKE ? OR ? = '')
      AND (s_dest.station_name LIKE ? OR ? = '')
      AND (v.mode = ? OR ? = 'ALL');
    """
    cursor.execute(query, (
        f"%{origin}%", origin,
        f"%{destination}%", destination,
        mode, mode
    ))
    results = [dict(row) for row in cursor.fetchall()]
    return {"status": "success", "count": len(results), "trips": results}

@app.post("/api/v1/tickets/book")
def book_ticket(trip_id: int = Form(...), user_id: int = Form(...), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("""
        SELECT t.available_seats, r.base_fare, v.mode 
        FROM trips t 
        JOIN routes r ON t.route_id = r.route_id 
        JOIN vehicles v ON t.vehicle_id = v.vehicle_id
        WHERE t.trip_id = ?
    """, (trip_id,))
    trip = cursor.fetchone()
    
    if not trip or trip["available_seats"] <= 0:
        return JSONResponse(status_code=400, content={"error": "Trip fully booked or invalid."})

    ticket_prefix = {"FLIGHT": "FL-ETKT-", "TRAIN": "TRN-PNR-", "BUS": "BUS-TKT-"}.get(trip["mode"], "TKT-")
    ticket_number = f"{ticket_prefix}{random.randint(100000, 999999)}"
    seat_num = random.randint(1, 60)

    cursor.execute("""
    INSERT INTO bookings (ticket_number, trip_id, user_id, seat_number, fare_paid)
    VALUES (?, ?, ?, ?, ?);
    """, (ticket_number, trip_id, user_id, seat_num, trip["base_fare"]))

    cursor.execute("UPDATE trips SET available_seats = available_seats - 1 WHERE trip_id = ?", (trip_id,))
    db.commit()

    return {
        "status": "confirmed", 
        "ticket_number": ticket_number, 
        "seat": seat_num, 
        "fare": trip["base_fare"],
        "mode": trip["mode"]
    }

@app.get("/api/v1/commuter/bookings")
def get_user_bookings(user_id: int = Query(...), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("""
    SELECT 
        b.ticket_number,
        b.seat_number,
        b.fare_paid,
        b.booking_timestamp,
        b.payment_status,
        s_orig.station_name AS origin,
        s_dest.station_name AS destination,
        v.mode,
        v.vehicle_type,
        t.departure_time
    FROM bookings b
    JOIN trips t ON b.trip_id = t.trip_id
    JOIN routes r ON t.route_id = r.route_id
    JOIN stations s_orig ON r.origin_station_id = s_orig.station_id
    JOIN stations s_dest ON r.dest_station_id = s_dest.station_id
    JOIN vehicles v ON t.vehicle_id = v.vehicle_id
    WHERE b.user_id = ?
    ORDER BY b.booking_timestamp DESC;
    """, (user_id,))
    return {"bookings": [dict(r) for r in cursor.fetchall()]}

# --- Security APIs ---

@app.get("/admin/logs")
def view_security_logs(db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM attack_logs ORDER BY timestamp DESC LIMIT 50;")
    logs = [dict(row) for row in cursor.fetchall()]
    return {"total_intercepted": len(logs), "logs": logs}

@app.get("/admin/test-payload")
def test_payload_ai(payload: str = Query(...)):
    score = detector.predict_anomaly(payload)
    return {
        "payload": payload,
        "anomaly_score": round(score, 4),
        "threat_level": "CRITICAL" if score >= 0.70 else ("SUSPICIOUS" if score >= 0.50 else "BENIGN"),
        "action": "BLOCK" if score >= 0.50 else "ALLOW"
    }