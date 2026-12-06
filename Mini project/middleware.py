import json
from pathlib import Path
import re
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
FORM_THRESHOLD = 0.75

EXEMPT_PATHS = {
    "/api/admin/login",
    "/api/admin/logout",
    "/api/admin/session",
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/auth/logout",
    "/api/v1/auth/session",
    "/api/v1/tickets/book",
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
                candidates.append((f"query:{k}", v, THRESHOLD))

            raw_query = request.url.query
            if raw_query:
                candidates.append(("raw_query", unquote_plus(raw_query), THRESHOLD))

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
                        self._extract_strings(parsed, "json", candidates, THRESHOLD)
                    except Exception:
                        candidates.append(("json_raw", text_body, THRESHOLD))
                elif "application/x-www-form-urlencoded" in content_type:
                    for pair in text_body.split("&"):
                        if "=" in pair:
                            fk, fv = pair.split("=", 1)
                            candidates.append((f"form:{unquote_plus(fk)}", unquote_plus(fv), FORM_THRESHOLD))
                        elif pair.strip():
                            candidates.append(("form_raw", unquote_plus(pair), FORM_THRESHOLD))
                elif "multipart/form-data" in content_type:
                    extracted = self._extract_multipart_fields(text_body)
                    if extracted:
                        for fk, fv in extracted:
                            candidates.append((f"multipart:{fk}", fv, FORM_THRESHOLD))
                else:
                    candidates.append(("body", text_body, THRESHOLD))

            start_t = time.perf_counter()
            highest_score = 0.0
            flagged_label = ""
            flagged_value = ""
            flagged_threshold = THRESHOLD
            flagged_vector = None

            for label, val, req_thresh in candidates:
                if not isinstance(val, str) or not val.strip():
                    continue
                if label.startswith(("form:", "multipart:")) and val.strip().isdigit():
                    continue
                try:
                    verdict = detector.inspect_payload(val)
                    score = float(verdict["score"])
                except Exception:
                    score = 0.0
                    verdict = {}
                if score > highest_score:
                    highest_score = score
                    flagged_label = label
                    flagged_value = val
                    flagged_threshold = req_thresh
                    flagged_vector = verdict.get("matched_vector")

            latency_ms = round((time.perf_counter() - start_t) * 1000.0, 2)

            if flagged_value and highest_score >= flagged_threshold:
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
                        "attack_vector": flagged_vector or "ML Anomaly",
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

    def _extract_multipart_fields(self, raw_body: str) -> list[tuple[str, str]]:
        fields = []
        parts = re.split(r"Content-Disposition:\s*form-data;", raw_body, flags=re.IGNORECASE)
        for part in parts[1:]:
            name_match = re.search(r'name="([^"]+)"', part)
            field_name = name_match.group(1) if name_match else "field"
            split_body = re.split(r"\r?\n\r?\n", part, maxsplit=1)
            if len(split_body) == 2:
                val = re.sub(r"\r?\n--[^\r\n]*--?\s*$", "", split_body[1]).strip()
                fields.append((field_name, val))
        return fields

    def _extract_strings(self, obj, prefix: str, out: list, req_thresh: float):
        if isinstance(obj, str):
            out.append((prefix, obj, req_thresh))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                self._extract_strings(v, f"{prefix}.{k}", out, req_thresh)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                self._extract_strings(item, f"{prefix}[{idx}]", out, req_thresh)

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