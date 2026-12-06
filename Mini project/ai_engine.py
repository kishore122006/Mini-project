import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression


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


class SQLiAnomalyDetector:
    def __init__(self):
        self.vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(2, 5),
            lowercase=True,
            max_features=4000,
        )
        self.classifier = LogisticRegression(max_iter=1000, C=3.0)
        self._fit()

    def _fit(self):
        texts = BENIGN_SAMPLES + MALICIOUS_SAMPLES
        labels = [0] * len(BENIGN_SAMPLES) + [1] * len(MALICIOUS_SAMPLES)
        features = self.vectorizer.fit_transform(texts)
        self.classifier.fit(features, labels)

    def _heuristic_boost(self, text: str) -> float:
        upper = text.upper()
        patterns = [
            r"\bUNION\b\s+(ALL\s+)?\bSELECT\b",
            r"\b(DROP|TRUNCATE|ALTER|DELETE|INSERT|UPDATE)\b\s+\b(TABLE|DATABASE|FROM|INTO)\b",
            r"(--|/\*|\*/)\s*$",
            r"'\s*(OR|AND)\s+['\w\d]+\s*=\s*['\w\d]+",
            r"\b(SLEEP\s*\(|WAITFOR\s+DELAY|BENCHMARK\s*\()",
            r"\b(INFORMATION_SCHEMA|SQLITE_MASTER|SQLITE_VERSION)\b",
        ]
        for pat in patterns:
            if re.search(pat, upper):
                return 0.88
        return 0.0

    def predict_anomaly(self, payload: str) -> float:
        if not payload or not payload.strip():
            return 0.0
        vec = self.vectorizer.transform([payload])
        ml_prob = float(self.classifier.predict_proba(vec)[0][1])
        boost = self._heuristic_boost(payload)
        return max(ml_prob, boost)


detector = SQLiAnomalyDetector()