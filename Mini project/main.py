from contextlib import asynccontextmanager
import json
from pathlib import Path
import sqlite3
import uuid
from fastapi import FastAPI, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from database import (
    init_db,
    yield_db,
    hash_password,
    verify_password,
    create_session_token,
    verify_session_token,
    ist_now_str,
    format_seat_label,
)
from middleware import SQLiShieldMiddleware

BASE_DIR = Path(__file__).resolve().parent
COMMUTER_COOKIE = "commuter_session"

QUOTA_RULES = {
    "GENERAL": {"max_pax": 6, "multiplier": 1.00, "label": "General Quota"},
    "TATKAL": {"max_pax": 4, "multiplier": 1.25, "label": "Tatkal (+25%)"},
    "SENIOR": {"max_pax": 4, "multiplier": 0.80, "label": "Senior Citizen (-20%)"},
}

PAYMENT_METHODS = {"UPI", "CARD", "NETBANKING"}


def _compute_fare_breakdown(mode: str, base_fare: float, quota: str, qty: int) -> dict:
    clean_mode = (mode or "BUS").upper()
    mult = QUOTA_RULES[quota]["multiplier"]
    unit_fare = round(float(base_fare) * mult, 2)
    subtotal = round(unit_fare * qty, 2)
    convenience_fee = 250.0 if clean_mode == "FLIGHT" else 15.0
    gst = round(subtotal * 0.05, 2) if clean_mode == "FLIGHT" else 0.0
    total_fare = round(subtotal + convenience_fee + gst, 2)
    return {
        "unit_fare": unit_fare,
        "subtotal": subtotal,
        "convenience_fee": convenience_fee,
        "gst": gst,
        "total_fare": total_fare,
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Transport SQLi Shield - Commuter Portal", lifespan=lifespan)
app.add_middleware(SQLiShieldMiddleware)

templates_dir = BASE_DIR / "templates" if (BASE_DIR / "templates").is_dir() else BASE_DIR
templates = Jinja2Templates(directory=str(templates_dir))


def get_current_commuter(request: Request, db: sqlite3.Connection = Depends(yield_db)):
    token = request.cookies.get(COMMUTER_COOKIE)
    claims = verify_session_token(token)
    if not claims or not claims.get("user_id"):
        return None
    cur = db.cursor()
    cur.execute(
        "SELECT user_id, username, full_name, email, role FROM users WHERE user_id = ?;",
        (claims["user_id"],),
    )
    row = cur.fetchone()
    if not row:
        return None
    return dict(row)


@app.get("/", response_class=HTMLResponse)
def commuter_portal(request: Request):
    target_name = "commuter.html"
    if not (templates_dir / target_name).exists() and (BASE_DIR / target_name).exists():
        html_text = (BASE_DIR / target_name).read_text(encoding="utf-8")
        return HTMLResponse(content=html_text)
    return templates.TemplateResponse(request, target_name, {})


@app.get("/api/v1/auth/session")
def commuter_session(user: dict | None = Depends(get_current_commuter)):
    return {"authenticated": bool(user), "user": user}


@app.post("/api/v1/auth/register")
def commuter_register(
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(""),
    db: sqlite3.Connection = Depends(yield_db),
):
    try:
        clean_user = username.strip()
        clean_email = email.strip().lower()
        clean_name = full_name.strip() or clean_user

        if len(clean_user) < 3 or "@" not in clean_email or "." not in clean_email or len(password) < 6:
            return JSONResponse(
                status_code=400,
                content={"error": "Provide a valid username (min 3 chars), email, and password (min 6 chars)."},
            )

        cur = db.cursor()
        cur.execute(
            "SELECT user_id FROM users WHERE lower(username) = lower(?) OR lower(email) = lower(?);",
            (clean_user, clean_email),
        )
        if cur.fetchone():
            return JSONResponse(status_code=409, content={"error": "Username or email is already registered."})

        pw_hash = hash_password(password)
        now_str = ist_now_str()
        cur.execute(
            """
            INSERT INTO users (username, full_name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, 'commuter', ?);
            """,
            (clean_user, clean_name, clean_email, pw_hash, now_str),
        )
        db.commit()
        user_id = cur.lastrowid

        token = create_session_token({"user_id": user_id, "role": "commuter"})
        resp = JSONResponse(
            content={
                "status": "registered",
                "user": {
                    "user_id": user_id,
                    "username": clean_user,
                    "full_name": clean_name,
                    "email": clean_email,
                    "role": "commuter",
                },
            }
        )
        resp.set_cookie(key=COMMUTER_COOKIE, value=token, httponly=True, samesite="lax")
        return resp
    except Exception as exc:
        return JSONResponse(status_code=500, content={"error": f"Registration failed: {exc}"})


@app.post("/api/v1/auth/login")
def commuter_login(
    identifier: str = Form(...),
    password: str = Form(...),
    db: sqlite3.Connection = Depends(yield_db),
):
    clean_id = identifier.strip()
    cur = db.cursor()
    cur.execute(
        """
        SELECT user_id, username, full_name, email, password_hash, role
        FROM users
        WHERE lower(username) = lower(?) OR lower(email) = lower(?);
        """,
        (clean_id, clean_id),
    )
    row = cur.fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return JSONResponse(status_code=401, content={"error": "Invalid credentials."})

    token = create_session_token({"user_id": row["user_id"], "role": row["role"]})
    resp = JSONResponse(
        content={
            "status": "authenticated",
            "user": {
                "user_id": row["user_id"],
                "username": row["username"],
                "full_name": row["full_name"],
                "email": row["email"],
                "role": row["role"],
            },
        }
    )
    resp.set_cookie(key=COMMUTER_COOKIE, value=token, httponly=True, samesite="lax")
    return resp


@app.post("/api/v1/auth/logout")
def commuter_logout():
    resp = JSONResponse(content={"status": "logged_out"})
    resp.delete_cookie(key=COMMUTER_COOKIE)
    return resp


@app.get("/api/v1/trips/search")
def search_trips(
    origin: str = Query(""),
    destination: str = Query(""),
    mode: str = Query("ALL"),
    db: sqlite3.Connection = Depends(yield_db),
):
    clean_mode = mode.strip().upper()
    sql = """
        SELECT
            t.trip_id,
            t.departure_time,
            t.arrival_time,
            t.available_seats,
            t.status,
            r.route_code,
            r.distance_km,
            r.base_fare,
            s_orig.station_name AS origin,
            s_orig.city AS origin_city,
            s_dest.station_name AS destination,
            s_dest.city AS destination_city,
            v.vehicle_reg_no,
            v.vehicle_type,
            v.mode,
            v.seating_capacity
        FROM trips t
        JOIN routes r ON t.route_id = r.route_id
        JOIN stations s_orig ON r.origin_station_id = s_orig.station_id
        JOIN stations s_dest ON r.dest_station_id = s_dest.station_id
        JOIN vehicles v ON t.vehicle_id = v.vehicle_id
        WHERE 1=1
    """
    params = []

    if clean_mode in {"BUS", "TRAIN", "FLIGHT"}:
        sql += " AND v.mode = ?"
        params.append(clean_mode)

    if origin.strip():
        sql += " AND (lower(s_orig.station_name) LIKE lower(?) OR lower(s_orig.city) LIKE lower(?) OR lower(s_orig.station_code) LIKE lower(?))"
        pat = f"%{origin.strip()}%"
        params.extend([pat, pat, pat])

    if destination.strip():
        sql += " AND (lower(s_dest.station_name) LIKE lower(?) OR lower(s_dest.city) LIKE lower(?) OR lower(s_dest.station_code) LIKE lower(?))"
        pat = f"%{destination.strip()}%"
        params.extend([pat, pat, pat])

    sql += " ORDER BY t.trip_id ASC;"

    cur = db.cursor()
    cur.execute(sql, params)
    rows = [dict(r) for r in cur.fetchall()]
    return {"count": len(rows), "trips": rows}


@app.post("/api/v1/tickets/book")
def book_ticket(
    trip_id: int = Form(...),
    quota: str = Form("GENERAL"),
    payment_method: str = Form("UPI"),
    payment_ref: str = Form(""),
    passengers_json: str = Form("[]"),
    user: dict | None = Depends(get_current_commuter),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not user:
        return JSONResponse(status_code=401, content={"error": "Please sign in to book tickets."})

    clean_quota = quota.strip().upper()
    if clean_quota not in QUOTA_RULES:
        return JSONResponse(status_code=400, content={"error": "Invalid quota selected."})

    clean_method = payment_method.strip().upper()
    if clean_method not in PAYMENT_METHODS:
        return JSONResponse(status_code=400, content={"error": "Select UPI, CARD, or NETBANKING."})

    try:
        raw_passengers = json.loads(passengers_json)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "Invalid passenger manifest format."})

    if not isinstance(raw_passengers, list) or len(raw_passengers) == 0:
        return JSONResponse(status_code=400, content={"error": "Add at least 1 passenger."})

    max_allowed = QUOTA_RULES[clean_quota]["max_pax"]
    if len(raw_passengers) > max_allowed:
        return JSONResponse(
            status_code=400,
            content={"error": f"{QUOTA_RULES[clean_quota]['label']} allows at most {max_allowed} passengers per PNR."},
        )

    cleaned_pax = []
    for idx, p in enumerate(raw_passengers, start=1):
        name = str(p.get("name", "")).strip()
        gender = str(p.get("gender", "M")).strip().upper()
        try:
            age = int(p.get("age", 0))
        except Exception:
            age = 0
        if len(name) < 2:
            return JSONResponse(status_code=400, content={"error": f"Enter full name for Passenger #{idx}."})
        if age < 1 or age > 120:
            return JSONResponse(status_code=400, content={"error": f"Enter valid age (1-120) for {name}."})
        if clean_quota == "SENIOR" and age < 58:
            return JSONResponse(status_code=400, content={"error": f"Senior Citizen quota requires age 58+ ({name} is {age})."})
        if gender not in {"M", "F", "O"}:
            gender = "M"
        cleaned_pax.append({"name": name, "age": age, "gender": gender})

    cur = db.cursor()
    cur.execute(
        """
        SELECT t.trip_id, t.available_seats, r.base_fare, v.seating_capacity, v.mode
        FROM trips t
        JOIN routes r ON t.route_id = r.route_id
        JOIN vehicles v ON t.vehicle_id = v.vehicle_id
        WHERE t.trip_id = ?;
        """,
        (trip_id,),
    )
    trip = cur.fetchone()
    if not trip:
        return JSONResponse(status_code=404, content={"error": "Trip not found."})

    qty = len(cleaned_pax)
    if trip["available_seats"] < qty:
        return JSONResponse(
            status_code=400,
            content={"error": f"Only {trip['available_seats']} seat(s) left on this schedule."},
        )

    cur.execute("SELECT seat_number FROM bookings WHERE trip_id = ? AND payment_status = 'CONFIRMED';", (trip_id,))
    taken_seats = {int(r["seat_number"]) for r in cur.fetchall()}
    free_seats = [s for s in range(1, int(trip["seating_capacity"]) + 1) if s not in taken_seats]
    if len(free_seats) < qty:
        return JSONResponse(status_code=400, content={"error": "Not enough available seats on this vehicle."})

    breakdown = _compute_fare_breakdown(trip["mode"], float(trip["base_fare"]), clean_quota, qty)
    per_seat_charge = round(breakdown["total_fare"] / qty, 2)
    assigned_seats = free_seats[:qty]
    pnr_number = f"PNR-{uuid.uuid4().hex[:6].upper()}"
    txn_id = payment_ref.strip() or f"TXN-{uuid.uuid4().hex[:10].upper()}"
    now_str = ist_now_str()
    issued = []

    for pax, seat_num in zip(cleaned_pax, assigned_seats):
        tkt_no = f"TKT-{uuid.uuid4().hex[:8].upper()}"
        seat_lbl = format_seat_label(trip["mode"], seat_num)
        cur.execute(
            """
            INSERT INTO bookings (
                ticket_number, pnr_number, trip_id, user_id,
                passenger_name, passenger_age, passenger_gender, quota_type,
                seat_number, seat_label, booking_timestamp, fare_paid, payment_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMED');
            """,
            (
                tkt_no,
                pnr_number,
                trip_id,
                user["user_id"],
                pax["name"],
                pax["age"],
                pax["gender"],
                clean_quota,
                seat_num,
                seat_lbl,
                now_str,
                per_seat_charge,
            ),
        )
        issued.append({
            "ticket_number": tkt_no,
            "passenger_name": pax["name"],
            "age": pax["age"],
            "gender": pax["gender"],
            "seat": seat_lbl,
            "fare": per_seat_charge,
        })

    cur.execute(
        "UPDATE trips SET available_seats = available_seats - ? WHERE trip_id = ? AND available_seats >= ?;",
        (qty, trip_id, qty),
    )
    db.commit()

    return {
        "status": "confirmed",
        "pnr_number": pnr_number,
        "txn_id": txn_id,
        "payment_method": clean_method,
        "quota": clean_quota,
        "quantity": qty,
        "passengers": issued,
        "breakdown": breakdown,
        "total_fare": breakdown["total_fare"],
        "booked_at": now_str,
    }


@app.post("/api/v1/tickets/cancel")
def cancel_pnr(
    pnr_number: str = Form(...),
    user: dict | None = Depends(get_current_commuter),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not user:
        return JSONResponse(status_code=401, content={"error": "Authentication required."})

    clean_pnr = pnr_number.strip().upper()
    cur = db.cursor()
    cur.execute(
        """
        SELECT booking_id, trip_id
        FROM bookings
        WHERE upper(pnr_number) = ? AND user_id = ? AND payment_status = 'CONFIRMED';
        """,
        (clean_pnr, user["user_id"]),
    )
    rows = cur.fetchall()
    if not rows:
        return JSONResponse(status_code=404, content={"error": "No active confirmed booking found for this PNR."})

    trip_id = rows[0]["trip_id"]
    seat_count = len(rows)
    cur.execute(
        "UPDATE bookings SET payment_status = 'CANCELLED' WHERE upper(pnr_number) = ? AND user_id = ? AND payment_status = 'CONFIRMED';",
        (clean_pnr, user["user_id"]),
    )
    cur.execute(
        "UPDATE trips SET available_seats = available_seats + ? WHERE trip_id = ?;",
        (seat_count, trip_id),
    )
    db.commit()
    return {"status": "cancelled", "pnr_number": clean_pnr, "released_seats": seat_count}


@app.get("/api/v1/pnr/{pnr_number}")
def lookup_pnr(pnr_number: str, db: sqlite3.Connection = Depends(yield_db)):
    clean_code = pnr_number.strip().upper()
    cur = db.cursor()
    cur.execute(
        """
        SELECT pnr_number, ticket_number
        FROM bookings
        WHERE upper(pnr_number) = ? OR upper(ticket_number) = ?
        LIMIT 1;
        """,
        (clean_code, clean_code),
    )
    match = cur.fetchone()
    if not match:
        return JSONResponse(status_code=404, content={"error": f"No booking found for '{clean_code}'."})

    resolved_pnr = (match["pnr_number"] or "").strip()
    resolved_tkt = (match["ticket_number"] or "").strip()
    cur.execute(
        """
        SELECT
            COALESCE(NULLIF(b.pnr_number, ''), b.ticket_number) AS pnr_number,
            b.ticket_number,
            b.passenger_name,
            b.passenger_age,
            b.passenger_gender,
            b.quota_type,
            b.seat_label,
            b.fare_paid,
            b.payment_status,
            b.booking_timestamp,
            t.departure_time,
            t.arrival_time,
            r.route_code,
            s_orig.station_name AS origin,
            s_dest.station_name AS destination,
            v.mode,
            v.vehicle_type,
            v.vehicle_reg_no
        FROM bookings b
        JOIN trips t ON b.trip_id = t.trip_id
        JOIN routes r ON t.route_id = r.route_id
        JOIN stations s_orig ON r.origin_station_id = s_orig.station_id
        JOIN stations s_dest ON r.dest_station_id = s_dest.station_id
        JOIN vehicles v ON t.vehicle_id = v.vehicle_id
        WHERE (? != '' AND upper(b.pnr_number) = upper(?))
           OR upper(b.ticket_number) = upper(?)
        ORDER BY b.booking_id ASC;
        """,
        (resolved_pnr, resolved_pnr, resolved_tkt),
    )
    rows = [dict(r) for r in cur.fetchall()]
    return {"pnr_number": resolved_pnr or resolved_tkt, "passengers": rows}


@app.get("/api/v1/commuter/bookings")
def list_commuter_bookings(
    user: dict | None = Depends(get_current_commuter),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not user:
        return JSONResponse(status_code=401, content={"error": "Authentication required."})

    cur = db.cursor()
    cur.execute(
        """
        SELECT
            b.booking_id,
            COALESCE(NULLIF(b.pnr_number, ''), b.ticket_number) AS pnr_number,
            b.ticket_number,
            b.passenger_name,
            b.passenger_age,
            b.passenger_gender,
            b.quota_type,
            b.seat_number,
            b.seat_label,
            b.booking_timestamp,
            b.fare_paid,
            b.payment_status,
            t.departure_time,
            t.arrival_time,
            r.route_code,
            s_orig.station_name AS origin,
            s_dest.station_name AS destination,
            v.mode,
            v.vehicle_type
        FROM bookings b
        JOIN trips t ON b.trip_id = t.trip_id
        JOIN routes r ON t.route_id = r.route_id
        JOIN stations s_orig ON r.origin_station_id = s_orig.station_id
        JOIN stations s_dest ON r.dest_station_id = s_dest.station_id
        JOIN vehicles v ON t.vehicle_id = v.vehicle_id
        WHERE b.user_id = ?
        ORDER BY b.booking_id DESC;
        """,
        (user["user_id"],),
    )
    bookings = [dict(r) for r in cur.fetchall()]
    return {"count": len(bookings), "bookings": bookings}