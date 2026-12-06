# middleware.py
import json
import urllib.parse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from database import get_db
from ai_engine import detector

THRESHOLD = 0.50  # Lowered slightly for sharper interception

class SQLiShieldMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Allow internal admin monitoring logs and dashboard to pass through
        if request.url.path.startswith("/admin") or request.url.path == "/dashboard":
            return await call_next(request)

        inputs_to_inspect = []

        # 1. Collect Query Parameters (with URL decoding)
        for key, value in request.query_params.items():
            decoded_val = urllib.parse.unquote(value)
            inputs_to_inspect.append((f"query:{key}", decoded_val))

        # 2. Also inspect raw unquoted query string itself
        if request.url.query:
            decoded_raw_query = urllib.parse.unquote(request.url.query)
            inputs_to_inspect.append(("raw_query", decoded_raw_query))

        # 3. Collect JSON Body Parameters
        if request.method in ["POST", "PUT", "PATCH"]:
            try:
                body_bytes = await request.body()
                if body_bytes:
                    body_json = json.loads(body_bytes.decode())
                    if isinstance(body_json, dict):
                        for k, v in body_json.items():
                            inputs_to_inspect.append((f"body:{k}", str(v)))
            except Exception:
                pass

        # 4. Anomaly Evaluation
        highest_score = 0.0
        flagged_payload = ""

        for source, raw_value in inputs_to_inspect:
            score = detector.predict_anomaly(raw_value)
            print(f"[SHIELD DEBUG] Inspected: '{raw_value}' -> Score: {score:.4f}")
            if score > highest_score:
                highest_score = score
                flagged_payload = f"[{source}] {raw_value}"

        # 5. Enforce Action if Attack Detected
        if highest_score >= THRESHOLD:
            client_ip = request.client.host if request.client else "unknown"
            
            # Log into database
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO attack_logs (client_ip, endpoint, suspicious_payload, anomaly_score, action_taken)
                VALUES (?, ?, ?, ?, ?);
            """, (client_ip, request.url.path, flagged_payload, round(highest_score, 4), "BLOCKED"))
            conn.commit()
            conn.close()

            return JSONResponse(
                status_code=403,
                content={
                    "status": "Blocked by Transport SQLi Shield",
                    "reason": "SQL Injection pattern identified by AI Middleware",
                    "anomaly_confidence": round(highest_score, 4),
                    "flagged_input": flagged_payload
                }
            )

        return await call_next(request)