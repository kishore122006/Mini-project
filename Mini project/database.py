import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "transit_shield.db"
AUTH_SECRET = b"transport-sqli-shield-local-secret-change-in-prod"
IST = timezone(timedelta(hours=5, minutes=30))


def ist_now_str() -> str:
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")


def format_seat_label(mode: str, seat_index: int) -> str:
    clean_mode = (mode or "BUS").upper()
    if clean_mode == "FLIGHT":
        row = ((seat_index - 1) // 6) + 1
        col = "ABCDEF"[(seat_index - 1) % 6]
        return f"{row}{col}"
    if clean_mode == "TRAIN":
        coach = ((seat_index - 1) // 72) + 1
        berth = ((seat_index - 1) % 72) + 1
        return f"C{coach}-{berth:02d}"
    return f"S-{seat_index:02d}"


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, expected_digest = stored_hash.split("$", 1)
    actual_digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return hmac.compare_digest(actual_digest, expected_digest)


def create_session_token(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(AUTH_SECRET, raw, hashlib.sha256).hexdigest()
    return f"{base64.urlsafe_b64encode(raw).decode('ascii')}.{sig}"


def verify_session_token(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    encoded_raw, sig = token.split(".", 1)
    try:
        raw = base64.urlsafe_b64decode(encoded_raw.encode("ascii"))
        expected_sig = hmac.new(AUTH_SECRET, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def yield_db():
    conn = get_db()
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL DEFAULT '',
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL DEFAULT 'commuter',
        created_at TEXT NOT NULL DEFAULT ''
    );
    """)

    cursor.execute("PRAGMA table_info(users);")
    user_cols = {row["name"] for row in cursor.fetchall()}
    if "full_name" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN full_name TEXT NOT NULL DEFAULT '';")
    if "password_hash" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT '';")
    if "role" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'commuter';")
    if "created_at" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN created_at TEXT NOT NULL DEFAULT '';")

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS stations (
        station_id INTEGER PRIMARY KEY AUTOINCREMENT,
        station_code TEXT UNIQUE NOT NULL,
        station_name TEXT NOT NULL,
        city TEXT NOT NULL,
        category TEXT NOT NULL CHECK(category IN ('BUS', 'TRAIN', 'FLIGHT'))
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS vehicles (
        vehicle_id INTEGER PRIMARY KEY AUTOINCREMENT,
        vehicle_reg_no TEXT UNIQUE NOT NULL,
        vehicle_type TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('BUS', 'TRAIN', 'FLIGHT')),
        seating_capacity INTEGER NOT NULL CHECK(seating_capacity > 0)
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS routes (
        route_id INTEGER PRIMARY KEY AUTOINCREMENT,
        route_code TEXT UNIQUE NOT NULL,
        origin_station_id INTEGER NOT NULL,
        dest_station_id INTEGER NOT NULL,
        distance_km REAL NOT NULL CHECK(distance_km > 0),
        base_fare REAL NOT NULL CHECK(base_fare >= 0),
        FOREIGN KEY (origin_station_id) REFERENCES stations(station_id),
        FOREIGN KEY (dest_station_id) REFERENCES stations(station_id)
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS trips (
        trip_id INTEGER PRIMARY KEY AUTOINCREMENT,
        route_id INTEGER NOT NULL,
        vehicle_id INTEGER NOT NULL,
        departure_time TEXT NOT NULL,
        arrival_time TEXT NOT NULL,
        available_seats INTEGER NOT NULL CHECK(available_seats >= 0),
        status TEXT NOT NULL DEFAULT 'SCHEDULED',
        FOREIGN KEY (route_id) REFERENCES routes(route_id),
        FOREIGN KEY (vehicle_id) REFERENCES vehicles(vehicle_id)
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS bookings (
        booking_id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_number TEXT UNIQUE NOT NULL,
        pnr_number TEXT NOT NULL DEFAULT '',
        trip_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        passenger_name TEXT NOT NULL DEFAULT '',
        passenger_age INTEGER NOT NULL DEFAULT 25,
        passenger_gender TEXT NOT NULL DEFAULT 'M',
        quota_type TEXT NOT NULL DEFAULT 'GENERAL',
        seat_number INTEGER NOT NULL,
        seat_label TEXT NOT NULL DEFAULT '',
        booking_timestamp TEXT NOT NULL DEFAULT '',
        fare_paid REAL NOT NULL,
        payment_status TEXT NOT NULL DEFAULT 'CONFIRMED',
        FOREIGN KEY (trip_id) REFERENCES trips(trip_id),
        FOREIGN KEY (user_id) REFERENCES users(user_id)
    );
    """)

    cursor.execute("PRAGMA table_info(bookings);")
    booking_cols = {row["name"] for row in cursor.fetchall()}
    if "pnr_number" not in booking_cols:
        cursor.execute("ALTER TABLE bookings ADD COLUMN pnr_number TEXT NOT NULL DEFAULT '';")
    if "passenger_name" not in booking_cols:
        cursor.execute("ALTER TABLE bookings ADD COLUMN passenger_name TEXT NOT NULL DEFAULT '';")
    if "passenger_age" not in booking_cols:
        cursor.execute("ALTER TABLE bookings ADD COLUMN passenger_age INTEGER NOT NULL DEFAULT 25;")
    if "passenger_gender" not in booking_cols:
        cursor.execute("ALTER TABLE bookings ADD COLUMN passenger_gender TEXT NOT NULL DEFAULT 'M';")
    if "quota_type" not in booking_cols:
        cursor.execute("ALTER TABLE bookings ADD COLUMN quota_type TEXT NOT NULL DEFAULT 'GENERAL';")
    if "seat_label" not in booking_cols:
        cursor.execute("ALTER TABLE bookings ADD COLUMN seat_label TEXT NOT NULL DEFAULT '';")

    cursor.execute("UPDATE bookings SET pnr_number = ticket_number WHERE pnr_number = '';")
    cursor.execute("UPDATE bookings SET seat_label = 'S-' || seat_number WHERE seat_label = '';")

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS attack_logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL DEFAULT '',
        client_ip TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        parameter_name TEXT NOT NULL,
        suspicious_payload TEXT NOT NULL,
        anomaly_score REAL NOT NULL,
        action_taken TEXT NOT NULL DEFAULT 'BLOCKED'
    );
    """)

    cursor.execute("PRAGMA table_info(attack_logs);")
    log_cols = {row["name"] for row in cursor.fetchall()}
    expected_log_cols = {
        "log_id",
        "timestamp",
        "client_ip",
        "endpoint",
        "parameter_name",
        "suspicious_payload",
        "anomaly_score",
        "action_taken",
    }
    if not expected_log_cols.issubset(log_cols):
        cursor.execute("DROP TRIGGER IF EXISTS prevent_attack_log_update;")
        cursor.execute("DROP TRIGGER IF EXISTS prevent_attack_log_delete;")
        cursor.execute("DROP TABLE IF EXISTS attack_logs;")
        cursor.execute("""
        CREATE TABLE attack_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT '',
            client_ip TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            parameter_name TEXT NOT NULL,
            suspicious_payload TEXT NOT NULL,
            anomaly_score REAL NOT NULL,
            action_taken TEXT NOT NULL DEFAULT 'BLOCKED'
        );
        """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS prevent_attack_log_update
    BEFORE UPDATE ON attack_logs
    BEGIN
        SELECT RAISE(ABORT, 'Audit logs are immutable: UPDATE denied.');
    END;
    """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS prevent_attack_log_delete
    BEFORE DELETE ON attack_logs
    BEGIN
        SELECT RAISE(ABORT, 'Audit logs are immutable: DELETE denied.');
    END;
    """)

    now_str = ist_now_str()

    cursor.execute("SELECT user_id, password_hash FROM users WHERE username = 'admin';")
    admin_row = cursor.fetchone()
    if not admin_row:
        cursor.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, 'admin', ?);",
            ("admin", "System Administrator", "admin@transportsqlshield.local", hash_password("admin123"), now_str)
        )
    elif not admin_row["password_hash"]:
        cursor.execute(
            "UPDATE users SET password_hash = ?, role = 'admin' WHERE user_id = ?;",
            (hash_password("admin123"), admin_row["user_id"])
        )

    cursor.execute("SELECT user_id, password_hash FROM users WHERE username = 'ravi_kumar';")
    ravi_row = cursor.fetchone()
    if not ravi_row:
        cursor.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, 'commuter', ?);",
            ("ravi_kumar", "Ravi Kumar", "ravi.commuter@example.com", hash_password("commuter123"), now_str)
        )
    elif not ravi_row["password_hash"]:
        cursor.execute(
            "UPDATE users SET password_hash = ?, role = 'commuter' WHERE user_id = ?;",
            (hash_password("commuter123"), ravi_row["user_id"])
        )

    cursor.execute("SELECT COUNT(*) AS cnt FROM stations;")
    if cursor.fetchone()["cnt"] == 0:
        cursor.executemany(
            "INSERT INTO stations (station_code, station_name, city, category) VALUES (?, ?, ?, ?);",
            [
                ("MAJ-BUS", "Majestic Central Bus Station", "Bengaluru", "BUS"),
                ("KIA-AIR", "Kempegowda International Airport (BLR)", "Bengaluru", "FLIGHT"),
                ("EC-BUS", "Electronic City Expressway Terminal", "Bengaluru", "BUS"),
                ("DEL-AIR", "Indira Gandhi International Airport (DEL)", "New Delhi", "FLIGHT"),
                ("BOM-AIR", "Chhatrapati Shivaji Maharaj Airport (BOM)", "Mumbai", "FLIGHT"),
                ("YPR-TRN", "Yeshwanthpur Metro & Rail Hub", "Bengaluru", "TRAIN"),
                ("MAS-TRN", "Chennai Central Railway Station", "Chennai", "TRAIN"),
            ]
        )

    cursor.execute("SELECT COUNT(*) AS cnt FROM vehicles;")
    if cursor.fetchone()["cnt"] == 0:
        cursor.executemany(
            "INSERT INTO vehicles (vehicle_reg_no, vehicle_type, mode, seating_capacity) VALUES (?, ?, ?, ?);",
            [
                ("KA-01-F-1024", "Volvo 9600 Multi-Axle Intercity", "BUS", 45),
                ("6E-204", "Airbus A320neo", "FLIGHT", 180),
                ("AI-809", "Boeing 737 MAX", "FLIGHT", 162),
                ("VB-20607", "Vande Bharat Express Rake", "TRAIN", 240),
            ]
        )

    cursor.execute("SELECT COUNT(*) AS cnt FROM routes;")
    if cursor.fetchone()["cnt"] == 0:
        cursor.execute("SELECT station_id, station_code FROM stations;")
        st_map = {r["station_code"]: r["station_id"] for r in cursor.fetchall()}
        if {"MAJ-BUS", "EC-BUS", "KIA-AIR", "DEL-AIR", "BOM-AIR", "YPR-TRN", "MAS-TRN"}.issubset(st_map.keys()):
            cursor.executemany(
                "INSERT INTO routes (route_code, origin_station_id, dest_station_id, distance_km, base_fare) VALUES (?, ?, ?, ?, ?);",
                [
                    ("BS-301", st_map["MAJ-BUS"], st_map["EC-BUS"], 22.0, 75.0),
                    ("FL-101", st_map["KIA-AIR"], st_map["DEL-AIR"], 1740.0, 4850.0),
                    ("FL-102", st_map["KIA-AIR"], st_map["BOM-AIR"], 845.0, 3200.0),
                    ("TR-201", st_map["YPR-TRN"], st_map["MAS-TRN"], 358.0, 950.0),
                ]
            )

    cursor.execute("SELECT COUNT(*) AS cnt FROM trips;")
    if cursor.fetchone()["cnt"] == 0:
        cursor.execute("SELECT route_id, route_code FROM routes;")
        rt_map = {r["route_code"]: r["route_id"] for r in cursor.fetchall()}
        cursor.execute("SELECT vehicle_id, vehicle_reg_no, seating_capacity FROM vehicles;")
        vh_map = {r["vehicle_reg_no"]: (r["vehicle_id"], r["seating_capacity"]) for r in cursor.fetchall()}
        seeds = [
            ("BS-301", "KA-01-F-1024", "08:30 AM", "09:45 AM"),
            ("FL-101", "6E-204", "06:15 AM", "09:05 AM"),
            ("FL-102", "AI-809", "08:00 AM", "09:45 AM"),
            ("TR-201", "VB-20607", "05:45 AM", "10:15 AM"),
        ]
        for rcode, vreg, dep, arr in seeds:
            if rcode in rt_map and vreg in vh_map:
                vid, cap = vh_map[vreg]
                cursor.execute(
                    "INSERT INTO trips (route_id, vehicle_id, departure_time, arrival_time, available_seats) VALUES (?, ?, ?, ?, ?);",
                    (rt_map[rcode], vid, dep, arr, cap)
                )

    conn.commit()
    conn.close()


def admin_add_station(code: str, name: str, city: str, category: str):
    clean_code = code.strip().upper()
    clean_name = name.strip()
    clean_city = city.strip()
    clean_cat = category.strip().upper()
    if not clean_code or not clean_name or not clean_city or clean_cat not in {"BUS", "TRAIN", "FLIGHT"}:
        raise ValueError("Valid station code, name, city, and category are required.")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO stations (station_code, station_name, city, category) VALUES (?, ?, ?, ?);",
            (clean_code, clean_name, clean_city, clean_cat)
        )
        conn.commit()
        return cur.lastrowid
    except sqlite3.IntegrityError:
        raise ValueError(f"Station code '{clean_code}' already exists.")
    finally:
        conn.close()


def admin_add_vehicle(reg_no: str, vehicle_type: str, mode: str, seating_capacity: int):
    clean_reg = reg_no.strip().upper()
    clean_type = vehicle_type.strip()
    clean_mode = mode.strip().upper()
    if not clean_reg or not clean_type or clean_mode not in {"BUS", "TRAIN", "FLIGHT"}:
        raise ValueError("Valid registration number, vehicle type, and mode are required.")
    if seating_capacity <= 0:
        raise ValueError("Seating capacity must be greater than 0.")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO vehicles (vehicle_reg_no, vehicle_type, mode, seating_capacity) VALUES (?, ?, ?, ?);",
            (clean_reg, clean_type, clean_mode, seating_capacity)
        )
        conn.commit()
        return cur.lastrowid
    except sqlite3.IntegrityError:
        raise ValueError(f"Vehicle registration '{clean_reg}' already exists.")
    finally:
        conn.close()


def admin_add_route(code: str, origin_id: int, dest_id: int, distance: float, fare: float):
    clean_code = code.strip().upper()
    if not clean_code:
        raise ValueError("Route code is required.")
    if origin_id == dest_id:
        raise ValueError("Origin and destination stations must be different.")
    if distance <= 0 or fare < 0:
        raise ValueError("Distance must be positive and fare cannot be negative.")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT station_id, category FROM stations WHERE station_id = ?;", (origin_id,))
        orig = cur.fetchone()
        if not orig:
            raise ValueError("Selected origin station does not exist.")
        cur.execute("SELECT station_id, category FROM stations WHERE station_id = ?;", (dest_id,))
        dest = cur.fetchone()
        if not dest:
            raise ValueError("Selected destination station does not exist.")
        if orig["category"] != dest["category"]:
            raise ValueError(f"Origin ({orig['category']}) and destination ({dest['category']}) must share the same transit mode.")
        cur.execute(
            "INSERT INTO routes (route_code, origin_station_id, dest_station_id, distance_km, base_fare) VALUES (?, ?, ?, ?, ?);",
            (clean_code, origin_id, dest_id, distance, fare)
        )
        conn.commit()
        return cur.lastrowid
    except sqlite3.IntegrityError:
        raise ValueError(f"Route code '{clean_code}' already exists.")
    finally:
        conn.close()


def admin_add_trip(route_id: int, vehicle_id: int, departure: str, arrival: str, seats: int):
    clean_dep = departure.strip()
    clean_arr = arrival.strip()
    if not clean_dep or not clean_arr:
        raise ValueError("Departure and arrival times are required.")
    if seats <= 0:
        raise ValueError("Available seats must be greater than 0.")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT r.route_id, s.category AS route_mode
            FROM routes r
            JOIN stations s ON r.origin_station_id = s.station_id
            WHERE r.route_id = ?;
        """, (route_id,))
        rt = cur.fetchone()
        if not rt:
            raise ValueError("Selected route does not exist.")
        cur.execute("SELECT seating_capacity, mode FROM vehicles WHERE vehicle_id = ?;", (vehicle_id,))
        veh = cur.fetchone()
        if not veh:
            raise ValueError("Selected vehicle does not exist.")
        if rt["route_mode"] != veh["mode"]:
            raise ValueError(f"Mode mismatch: route is {rt['route_mode']} but vehicle is {veh['mode']}.")
        if seats > veh["seating_capacity"]:
            raise ValueError(f"Available seats ({seats}) cannot exceed vehicle capacity ({veh['seating_capacity']}).")
        cur.execute(
            "INSERT INTO trips (route_id, vehicle_id, departure_time, arrival_time, available_seats) VALUES (?, ?, ?, ?, ?);",
            (route_id, vehicle_id, clean_dep, clean_arr, seats)
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()