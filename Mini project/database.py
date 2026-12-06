# database.py
import sqlite3

DB_NAME = "transit_shield.db"

def get_db():
    conn = sqlite3.connect(DB_NAME, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # 1. Users Entity (3NF)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL DEFAULT 'commuter'
    );
    """)

    # 2. Stations / Terminals Entity (3NF)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS stations (
        station_id INTEGER PRIMARY KEY AUTOINCREMENT,
        station_code TEXT UNIQUE NOT NULL,
        station_name TEXT NOT NULL,
        city TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'BUS'
    );
    """)

    # 3. Fleet / Vehicles Entity (3NF)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS vehicles (
        vehicle_id INTEGER PRIMARY KEY AUTOINCREMENT,
        vehicle_reg_no TEXT UNIQUE NOT NULL,
        vehicle_type TEXT NOT NULL,
        mode TEXT NOT NULL,
        seating_capacity INTEGER NOT NULL
    );
    """)

    # 4. Routes Entity (3NF)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS routes (
        route_id INTEGER PRIMARY KEY AUTOINCREMENT,
        route_code TEXT UNIQUE NOT NULL,
        origin_station_id INTEGER NOT NULL,
        dest_station_id INTEGER NOT NULL,
        distance_km REAL NOT NULL,
        base_fare REAL NOT NULL,
        FOREIGN KEY (origin_station_id) REFERENCES stations(station_id),
        FOREIGN KEY (dest_station_id) REFERENCES stations(station_id)
    );
    """)

    # 5. Trips / Schedules Entity (3NF)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS trips (
        trip_id INTEGER PRIMARY KEY AUTOINCREMENT,
        route_id INTEGER NOT NULL,
        vehicle_id INTEGER NOT NULL,
        departure_time TEXT NOT NULL,
        arrival_time TEXT NOT NULL,
        available_seats INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'ON_TIME',
        FOREIGN KEY (route_id) REFERENCES routes(route_id),
        FOREIGN KEY (vehicle_id) REFERENCES vehicles(vehicle_id)
    );
    """)

    # 6. Bookings / Ticketing Entity (3NF)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS bookings (
        booking_id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_number TEXT UNIQUE NOT NULL,
        trip_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        seat_number INTEGER NOT NULL,
        booking_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        fare_paid REAL NOT NULL,
        payment_status TEXT NOT NULL DEFAULT 'CONFIRMED',
        FOREIGN KEY (trip_id) REFERENCES trips(trip_id),
        FOREIGN KEY (user_id) REFERENCES users(user_id)
    );
    """)

    # 7. Immutable Security Audit Trail
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS attack_logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        client_ip TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        suspicious_payload TEXT NOT NULL,
        anomaly_score REAL NOT NULL,
        action_taken TEXT NOT NULL
    );
    """)

    # 8. Database Triggers: Enforce Append-Only / Immutable Audit Logs
    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS prevent_log_updates
    BEFORE UPDATE ON attack_logs
    BEGIN
        SELECT RAISE(FAIL, 'Security Audit Logs are immutable and cannot be updated.');
    END;
    """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS prevent_log_deletions
    BEFORE DELETE ON attack_logs
    BEGIN
        SELECT RAISE(FAIL, 'Security Audit Logs are immutable and cannot be deleted.');
    END;
    """)

    # Seed initial multi-modal transit data
    cursor.execute("SELECT COUNT(*) FROM stations;")
    if cursor.fetchone()[0] == 0:
        # Multi-modal Stations
        cursor.executemany("""
        INSERT INTO stations (station_code, station_name, city, category) VALUES (?, ?, ?, ?);
        """, [
            ("SBN", "Majestic Central Bus Station", "Bengaluru", "BUS"),
            ("BLR-AIR", "Kempegowda International Airport (BLR)", "Bengaluru", "FLIGHT"),
            ("DEL-AIR", "Indira Gandhi International Airport (DEL)", "New Delhi", "FLIGHT"),
            ("BOM-AIR", "Chhatrapati Shivaji Maharaj Airport (BOM)", "Mumbai", "FLIGHT"),
            ("YPR-METRO", "Yeshwanthpur Metro Hub", "Bengaluru", "TRAIN"),
            ("ELC-BUS", "Electronic City Expressway Terminal", "Bengaluru", "BUS"),
            ("MAS-TRAIN", "Chennai Central Railway Station", "Chennai", "TRAIN")
        ])

        # Multi-modal Vehicles
        cursor.executemany("""
        INSERT INTO vehicles (vehicle_reg_no, vehicle_type, mode, seating_capacity) VALUES (?, ?, ?, ?);
        """, [
            ("KA-01-F-1024", "Volvo 9600 Multi-Axle Intercity", "BUS", 45),
            ("6E-2048", "Airbus A320neo", "FLIGHT", 180),
            ("AI-3072", "Boeing 737 MAX", "FLIGHT", 162),
            ("NMP-804", "Alstom Rapid Metro Rake", "TRAIN", 300),
            ("MAS-EXP", "Vande Bharat Express Rake", "TRAIN", 250)
        ])

        # Routes (Origin -> Dest)
        cursor.executemany("""
        INSERT INTO routes (route_code, origin_station_id, dest_station_id, distance_km, base_fare) VALUES (?, ?, ?, ?, ?);
        """, [
            ("FL-101", 2, 3, 1740.0, 4850.00), # BLR -> DEL (Flight)
            ("FL-102", 2, 4, 840.0, 3200.00),  # BLR -> BOM (Flight)
            ("TR-201", 5, 7, 360.0, 950.00),   # Yeshwanthpur -> Chennai (Train)
            ("BS-301", 1, 6, 24.5, 75.00),     # Majestic -> Electronic City (Bus)
            ("BS-302", 1, 2, 38.0, 260.00)     # Majestic -> Airport Volvo (Bus)
        ])

        # Scheduled Trips
        cursor.executemany("""
        INSERT INTO trips (route_id, vehicle_id, departure_time, arrival_time, available_seats, status) VALUES (?, ?, ?, ?, ?, ?);
        """, [
            (1, 2, "06:15 AM", "09:05 AM", 48, "ON_TIME"),
            (1, 2, "02:30 PM", "05:20 PM", 12, "ON_TIME"),
            (2, 3, "08:00 AM", "09:45 AM", 34, "ON_TIME"),
            (3, 5, "05:45 AM", "10:15 AM", 110, "BOARDING"),
            (4, 1, "08:30 AM", "09:45 AM", 22, "ON_TIME"),
            (5, 1, "09:15 AM", "10:45 AM", 19, "ON_TIME")
        ])

        # Demo Users
        cursor.executemany("""
        INSERT INTO users (username, full_name, email, role) VALUES (?, ?, ?, ?);
        """, [
            ("kishore_v", "Vadlamudi Kishore", "kishore@transit.internal", "admin"),
            ("commuter_ravi", "Ravi Kumar", "ravi.k@example.com", "commuter")
        ])
        conn.commit()

    conn.close()

if __name__ == "__main__":
    init_db()
    print("[+] Database updated with multi-modal fleet, routes, and schedules.")
# database.py (Add to bottom)

def admin_add_station(code: str, name: str, city: str, category: str):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO stations (station_code, station_name, city, category) VALUES (?, ?, ?, ?);",
        (code.upper().strip(), name.strip(), city.strip(), category.upper().strip())
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id

def admin_add_route(code: str, origin_id: int, dest_id: int, distance: float, fare: float):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO routes (route_code, origin_station_id, dest_station_id, distance_km, base_fare) VALUES (?, ?, ?, ?, ?);",
        (code.upper().strip(), origin_id, dest_id, distance, fare)
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id

def admin_add_trip(route_id: int, vehicle_id: int, dep_time: str, arr_time: str, seats: int):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO trips (route_id, vehicle_id, departure_time, arrival_time, available_seats, status) VALUES (?, ?, ?, ?, ?, 'ON_TIME');",
        (route_id, vehicle_id, dep_time, arr_time, seats)
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id