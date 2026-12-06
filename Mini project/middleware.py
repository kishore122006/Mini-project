import json
from pathlib import Path
import sqlite3
import time
from urllib.parse import unquote_plus
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from ai_engine import detector
from database import DB_PATH, ist_now_str

BASE_DIR = Path(__file__).resolve().parent
DEBUG_LOG = BASE_DIR / "middleware_debug.log"
THRESHOLD = 0.50

EXEMPT_PATHS = {
    "/api/admin/login",
    "/api/admin/logout",
    "/api/admin/session",
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/auth/logout",
    "/api/v1/auth/session",
}


class SQLiShieldMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        try:
            if request.url.path in EXEMPT_PATHS:
                return await call_next(request)

            client_ip = request.client.host if request.client else "127.0.0.1"
            endpoint = request.url.path
            candidates = []

            for k, v in request.query_params.multi_items():
                candidates.append((f"query:{k}", v))

            raw_query = request.url.query
            if raw_query:
                candidates.append(("raw_query", unquote_plus(raw_query)))

            body_bytes = b""
            if request.method in {"POST", "PUT", "PATCH"}:
                try:
                    body_bytes = await request.body()
                except Exception:
                    body_bytes = b""

            if body_bytes:
                content_type = (request.headers.get("content-type") or "").lower()
                text_body = body_bytes.decode("utf-8", errors="replace")
                if "application/json" in content_type:
                    try:
                        parsed = json.loads(text_body)
                        self._extract_strings(parsed, "json", candidates)
                    except Exception:
                        candidates.append(("json_raw", text_body))
                elif "application/x-www-form-urlencoded" in content_type:
                    for pair in text_body.split("&"):
                        if "=" in pair:
                            fk, fv = pair.split("=", 1)
                            candidates.append((f"form:{unquote_plus(fk)}", unquote_plus(fv)))
                        elif pair.strip():
                            candidates.append(("form_raw", unquote_plus(pair)))
                elif "multipart/form-data" in content_type:
                    candidates.append(("multipart_body", text_body))
                else:
                    candidates.append(("body", text_body))

            start_t = time.perf_counter()
            highest_score = 0.0
            flagged_label = ""
            flagged_value = ""

            for label, val in candidates:
                if not isinstance(val, str) or not val.strip():
                    continue
                try:
                    score = float(detector.predict_anomaly(val))
                except Exception:
                    score = 0.0
                if score > highest_score:
                    highest_score = score
                    flagged_label = label
                    flagged_value = val

            latency_ms = round((time.perf_counter() - start_t) * 1000.0, 2)

            if highest_score >= THRESHOLD:
                self._log_attack(
                    client_ip=client_ip,
                    endpoint=endpoint,
                    parameter_name=flagged_label or "input",
                    suspicious_payload=flagged_value,
                    anomaly_score=round(highest_score, 4),
                )
                return JSONResponse(
                    status_code=403,
                    content={
                        "status": "Blocked by Transport SQLi Shield",
                        "reason": "SQL Injection pattern identified by Middleware Tokenizer & AI Detector",
                        "anomaly_confidence": round(highest_score, 4),
                        "inference_ms": latency_ms,
                        "flagged_input": f"[{flagged_label}] {flagged_value}",
                    },
                )

            return await call_next(request)
        except Exception as exc:
            try:
                with open(DEBUG_LOG, "a", encoding="utf-8") as f:
                    f.write(f"{ist_now_str()} | dispatch error on {request.url.path}: {exc}\n")
            except Exception:
                pass
            return JSONResponse(status_code=500, content={"error": f"Middleware error: {exc}"})

    def _extract_strings(self, obj, prefix: str, out: list):
        if isinstance(obj, str):
            out.append((prefix, obj))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                self._extract_strings(v, f"{prefix}.{k}", out)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                self._extract_strings(item, f"{prefix}[{idx}]", out)

    def _ensure_audit_table(self, conn: sqlite3.Connection):
        conn.execute("""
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
        cols = {row[1] for row in conn.execute("PRAGMA table_info(attack_logs);").fetchall()}
        expected = {
            "log_id",
            "timestamp",
            "client_ip",
            "endpoint",
            "parameter_name",
            "suspicious_payload",
            "anomaly_score",
            "action_taken",
        }
        if not expected.issubset(cols):
            conn.execute("DROP TRIGGER IF EXISTS prevent_attack_log_update;")
            conn.execute("DROP TRIGGER IF EXISTS prevent_attack_log_delete;")
            conn.execute("DROP TABLE IF EXISTS attack_logs;")
            conn.execute("""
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
        conn.execute("""
        CREATE TRIGGER IF NOT EXISTS prevent_attack_log_update
        BEFORE UPDATE ON attack_logs
        BEGIN
            SELECT RAISE(ABORT, 'Audit logs are immutable: UPDATE denied.');
        END;
        """)
        conn.execute("""
        CREATE TRIGGER IF NOT EXISTS prevent_attack_log_delete
        BEFORE DELETE ON attack_logs
        BEGIN
            SELECT RAISE(ABORT, 'Audit logs are immutable: DELETE denied.');
        END;
        """)

    def _log_attack(
        self,
        client_ip: str,
        endpoint: str,
        parameter_name: str,
        suspicious_payload: str,
        anomaly_score: float,
    ):
        try:
            conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            self._ensure_audit_table(conn)
            conn.execute(
                """
                INSERT INTO attack_logs (
                    timestamp, client_ip, endpoint, parameter_name, suspicious_payload, anomaly_score, action_taken
                ) VALUES (?, ?, ?, ?, ?, ?, 'BLOCKED');
                """,
                (ist_now_str(), client_ip, endpoint, parameter_name, suspicious_payload[:1000], anomaly_score),
            )
            conn.commit()
            conn.close()
        except Exception as exc:
            try:
                with open(DEBUG_LOG, "a", encoding="utf-8") as f:
                    f.write(f"{ist_now_str()} | DB_PATH={DB_PATH} | {exc}\n")
            except Exception:
                pass