from contextlib import asynccontextmanager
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
)
from middleware import SQLiShieldMiddleware

BASE_DIR = Path(__file__).resolve().parent
COMMUTER_COOKIE = "commuter_session"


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
            v.mode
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
    user: dict | None = Depends(get_current_commuter),
    db: sqlite3.Connection = Depends(yield_db),
):
    if not user:
        return JSONResponse(status_code=401, content={"error": "Please sign in to book a ticket."})

    cur = db.cursor()
    cur.execute(
        """
        SELECT t.trip_id, t.available_seats, r.base_fare, v.seating_capacity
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

    if trip["available_seats"] <= 0:
        return JSONResponse(status_code=400, content={"error": "No seats available on this trip."})

    cur.execute("SELECT COALESCE(MAX(seat_number), 0) + 1 AS next_seat FROM bookings WHERE trip_id = ?;", (trip_id,))
    next_seat = int(cur.fetchone()["next_seat"])
    if next_seat > trip["seating_capacity"]:
        return JSONResponse(status_code=400, content={"error": "Vehicle seating capacity reached."})

    ticket_number = f"TKT-{uuid.uuid4().hex[:8].upper()}"
    now_str = ist_now_str()
    fare_paid = float(trip["base_fare"])

    cur.execute(
        """
        INSERT INTO bookings (ticket_number, trip_id, user_id, seat_number, booking_timestamp, fare_paid, payment_status)
        VALUES (?, ?, ?, ?, ?, ?, 'CONFIRMED');
        """,
        (ticket_number, trip_id, user["user_id"], next_seat, now_str, fare_paid),
    )
    cur.execute(
        "UPDATE trips SET available_seats = available_seats - 1 WHERE trip_id = ? AND available_seats > 0;",
        (trip_id,),
    )
    db.commit()

    return {
        "status": "confirmed",
        "ticket_number": ticket_number,
        "trip_id": trip_id,
        "seat": next_seat,
        "fare": fare_paid,
        "booked_at": now_str,
    }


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
            b.ticket_number,
            b.seat_number,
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