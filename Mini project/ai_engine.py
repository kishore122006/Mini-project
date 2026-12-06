# ai_engine.py
import joblib
import os

MODEL_PATH = "sqli_detector_model.joblib"

class SQLiDetector:
    def __init__(self):
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(f"Model file '{MODEL_PATH}' not found. Run train_model.py first.")
        self.model = joblib.load(MODEL_PATH)

    def predict_anomaly(self, payload: str) -> float:
        if not payload or not payload.strip():
            return 0.0
        
        # Predict probability for class 1 (SQL Injection)
        probs = self.model.predict_proba([payload])[0]
        return float(probs[1])

# Global instance
detector = SQLiDetector()