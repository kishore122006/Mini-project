from pathlib import Path
import re
import time
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

MODEL_PATH = Path(__file__).resolve().parent / "sqli_detector_model.joblib"

BENIGN_SAMPLES = [
    "Majestic",
    "Majestic Central Bus Station",
    "Yeshwanthpur Transit Terminal",
    "Electronic City",
    "Electronic City Phase 1",
    "Kempegowda International Airport",
    "Indira Gandhi International Airport",
    "Hebbal Flyover Junction",
    "Whitefield ITPL",
    "Banashankari TTMC",
    "Bengaluru",
    "New Delhi",
    "Chennai",
    "Hyderabad",
    "Mumbai",
    "Pune",
    "Mysuru",
    "Mangaluru",
    "Hubballi",
    "BUS",
    "TRAIN",
    "FLIGHT",
    "ALL",
    "Volvo 9600 Multi-Axle Intercity",
    "Vande Bharat Express Rake",
    "Airbus A320neo",
    "Metro Express Rake",
    "R-101",
    "R-204",
    "FL-101",
    "FL-102",
    "TR-201",
    "BS-301",
    "BS-302",
    "ravi_kumar",
    "Ravi Kumar",
    "Vadlamudi Kishore",
    "ravi.commuter@example.com",
    "commuter123",
    "08:30 AM",
    "09:20 AM",
    "10:15 AM",
    "01:00 PM",
    "45",
    "180",
    "300",
    "75.0",
    "4850.0",
    "24.5",
    "1740.0",
    "KA-01-F-1024",
    "KA-04-E-2048",
    "KA-57-F-1122",
    "HBL-BUS",
]

MALICIOUS_SAMPLES = [
    "' OR 1=1 --",
    "' OR '1'='1",
    "' OR 'a'='a",
    "1' OR '1'='1' --",
    "')) OR ((('1'='1",
    "' OR 2>1 --",
    "' OR true --",
    "OR 1=1",
    "'OR 1=1--",
    "\" OR 1=1 --",
    "admin' --",
    "admin' #",
    "' OR 1=1#",
    "' OR 1=1/*",
    "admin'/**/OR/**/'1'='1",
    "'--",
    "')/*",
    "1' OR 1=1#",
    "' UNION SELECT null, username, email FROM users --",
    "' UNION ALL SELECT NULL, NULL, NULL, NULL --",
    "' UNION ALL SELECT 1, sqlite_version(), 3 --",
    "1' UNION SELECT 1, table_name FROM information_schema.tables --",
    "UNION SELECT table_name FROM information_schema.tables --",
    "' UNION SELECT null, vehicle_reg_no, seating_capacity FROM vehicles --",
    "x' UNION SELECT 1, column_name FROM information_schema.columns --",
    "' UNION SELECT 1, sqlite_version() --",
    "' UNION SELECT 1, name, sql FROM sqlite_master --",
    "1; DROP TABLE routes; --",
    "1; DROP TABLE bookings; --",
    "1; DROP TABLE attack_logs; --",
    "1; DROP TABLE users; --",
    "1; DELETE FROM trips; --",
    "'; DELETE FROM trips; --",
    "1; UPDATE users SET role='admin' WHERE user_id=2; --",
    "'; UPDATE users SET role='admin' WHERE username='ravi_kumar'; --",
    "'; INSERT INTO users (username, email) VALUES ('hacker', 'h@evil.com'); --",
    "admin'; SHUTDOWN; --",
    "1' AND SLEEP(5) --",
    "' AND SLEEP(5) --",
    "1' WAITFOR DELAY '0:0:5' --",
    "'; WAITFOR DELAY '0:0:5' --",
    "1' AND BENCHMARK(1000000,MD5(1)) --",
    "1' ORDER BY 1--+",
    "1' ORDER BY 10--+",
    "' ORDER BY 10 --",
    "' GROUP BY 1,2,3 --",
    "' GROUP BY route_id HAVING 1=1 --",
    "' HAVING 1=1 --",
    "' AND CHAR(65)='A' --",
    "' AND 0x41='A' --",
    "SELECT * FROM users WHERE username = '' OR 1=1",
    "1 UNION SELECT 1,2,3",
]

HEURISTIC_RULES: list[tuple[str, str]] = [
    ("UNION Select", r"\bUNION\b\s+(ALL\s+)?\bSELECT\b"),
    ("Batch/Stacked", r"\b(DROP|TRUNCATE|ALTER|DELETE|INSERT|UPDATE|SHUTDOWN)\b\s+\b(TABLE|DATABASE|FROM|INTO|USERS|BOOKINGS|TRIPS|ROUTES)\b|;\s*(DROP|DELETE|UPDATE|INSERT|SELECT|ALTER|SHUTDOWN)\b"),
    ("Schema Probes", r"\b(INFORMATION_SCHEMA|SQLITE_MASTER|SQLITE_VERSION|ORDER\s+BY\s+\d+|GROUP\s+BY\b|HAVING\s+|SLEEP\s*\(|WAITFOR\s+DELAY|BENCHMARK\s*\()"),
    ("Tautology", r"'\s*(OR|AND)\s+['\w\d]+\s*=\s*['\w\d]+|(\bOR\b|\bAND\b)\s+1\s*=\s*1|(--|/\*|\*/)\s*$"),
]


class SQLiAnomalyDetector:
    def __init__(self):
        self.model_source = "TF-IDF + LogisticRegression (In-Memory)"
        self._pipeline = None
        self._vectorizer = None
        self._classifier = None
        self._load_or_fit()

    def _load_or_fit(self):
        if MODEL_PATH.exists():
            try:
                loaded = joblib.load(MODEL_PATH)
                if hasattr(loaded, "predict_proba"):
                    self._pipeline = loaded
                    self.model_source = "TF-IDF + LR (sqli_detector_model.joblib)"
                    return
            except Exception:
                pass

        self._vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(2, 5),
            lowercase=True,
            max_features=4000,
        )
        self._classifier = LogisticRegression(max_iter=1000, C=3.0)
        texts = BENIGN_SAMPLES + MALICIOUS_SAMPLES
        labels = [0] * len(BENIGN_SAMPLES) + [1] * len(MALICIOUS_SAMPLES)
        features = self._vectorizer.fit_transform(texts)
        self._classifier.fit(features, labels)

    def _ml_probability(self, text: str) -> float:
        if self._pipeline is not None:
            return float(self._pipeline.predict_proba([text])[0][1])
        vec = self._vectorizer.transform([text])
        return float(self._classifier.predict_proba(vec)[0][1])

    def _heuristic_check(self, text: str) -> tuple[float, str | None]:
        upper = text.upper()
        for vector_name, pat in HEURISTIC_RULES:
            if re.search(pat, upper):
                return 0.88, vector_name
        return 0.0, None

    def inspect_payload(self, payload: str) -> dict:
        t0 = time.perf_counter()
        if not payload or not payload.strip():
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "score": 0.0,
                "ml_probability": 0.0,
                "heuristic_boosted": False,
                "matched_vector": None,
                "model_source": self.model_source,
                "inference_ms": latency_ms,
            }

        ml_prob = self._ml_probability(payload)
        boost_val, matched_vec = self._heuristic_check(payload)
        final_score = max(ml_prob, boost_val)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "score": round(final_score, 4),
            "ml_probability": round(ml_prob, 4),
            "heuristic_boosted": boost_val > ml_prob,
            "matched_vector": matched_vec,
            "model_source": self.model_source,
            "inference_ms": latency_ms,
        }

    def predict_anomaly(self, payload: str) -> float:
        return float(self.inspect_payload(payload)["score"])


detector = SQLiAnomalyDetector()