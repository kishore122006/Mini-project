# train_model.py
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

# 1. Dataset: Benign Transit Traffic (Label: 0) vs SQL Injection Attacks (Label: 1)
dataset = [
    # --- Benign Transit Inputs (Label 0) ---
    ("Majestic Central Bus Station", 0),
    ("Yeshwanthpur Transit Terminal", 0),
    ("Kempegowda International Airport", 0),
    ("KR Puram Metro Station", 0),
    ("Electronic City Phase 1", 0),
    ("Hebbal Flyover Junction", 0),
    ("Whitefield ITPL", 0),
    ("Banashankari TTMC", 0),
    ("Shivajinagar Bus Stand", 0),
    ("Kengeri Satellite Town", 0),
    ("R-101", 0),
    ("R-102", 0),
    ("KA-01-F-1024", 0),
    ("KA-04-E-2048", 0),
    ("Vayu Vajra AC Volvo", 0),
    ("08:30 AM", 0),
    ("10:15 AM", 0),
    ("seat_12", 0),
    ("passenger_bob", 0),
    ("Vadlamudi Kishore", 0),
    ("Ravi Kumar", 0),
    ("Terminal 2 Departures", 0),
    ("Platform 4", 0),
    ("route_id=5", 0),
    ("ticket_status=confirmed", 0),
    ("Bengaluru", 0),
    ("Downtown", 0),
    ("Suburbs East", 0),
    ("express_bus", 0),

    # --- SQL Injection Attack Vectors (Label 1) ---
    # Tautology / Boolean-based
    ("' OR 1=1 --", 1),
    ("' OR '1'='1", 1),
    ("admin' --", 1),
    ("' OR 'a'='a", 1),
    ("1' OR '1'='1' --", 1),
    ("')) OR ((('1'='1", 1),
    ("' OR 1=1#", 1),
    ("' OR 1=1/*", 1),
    
    # UNION-based Exfiltration
    ("' UNION SELECT null, username, email FROM users --", 1),
    ("' UNION ALL SELECT NULL, NULL, NULL, NULL --", 1),
    ("1' UNION SELECT 1, table_name FROM information_schema.tables --", 1),
    ("' UNION SELECT null, vehicle_reg_no, seating_capacity FROM vehicles --", 1),
    ("x' UNION SELECT 1, column_name FROM information_schema.columns --", 1),
    
    # Piggybacked / Batched Queries
    ("1; DROP TABLE routes; --", 1),
    ("1; DROP TABLE attack_logs; --", 1),
    ("1; DELETE FROM trips; --", 1),
    ("admin'; SHUTDOWN; --", 1),
    
    # Time-based & Blind Attacks
    ("1' AND SLEEP(5) --", 1),
    ("1' WAITFOR DELAY '0:0:5' --", 1),
    ("' AND (SELECT 1 FROM (SELECT COUNT(*), CONCAT((SELECT DATABASE()), 0x3a, FLOOR(RAND(0)*2)) x FROM information_schema.tables GROUP BY x) a) --", 1),
    
    # Order By / Clause Probing
    ("1' ORDER BY 1--+", 1),
    ("1' ORDER BY 10--+", 1),
    ("' HAVING 1=1 --", 1),
    ("' GROUP BY route_id HAVING 1=1 --", 1)
]

def train_and_evaluate():
    texts, labels = zip(*dataset)

    # 2. Split dataset into training (80%) and validation (20%) sets
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.20, random_state=42, stratify=labels
    )

    # 3. Define the AI Pipeline:
    # analyzer='char_wb' creates character n-grams constrained within word boundaries.
    # ngram_range=(2, 5) captures tokens like "' O", "OR 1", "=1 -", "--"
    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(analyzer='char_wb', ngram_range=(2, 5), min_df=1)),
        ('classifier', LogisticRegression(class_weight='balanced', max_iter=1000, C=1.0))
    ])

    print("[*] Training Character-Level TF-IDF + Logistic Classifier...")
    pipeline.fit(X_train, y_train)

    # 4. Evaluate the Model
    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    print("\n" + "="*50)
    print(f" MODEL TRAINING COMPLETE (Validation Accuracy: {acc*100:.2f}%)")
    print("="*50)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Benign Query (0)", "SQLi Attack (1)"]))

    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    print("="*50)

    # 5. Export the trained model to disk
    joblib.dump(pipeline, "sqli_detector_model.joblib")
    print("\n[+] Trained model saved to 'sqli_detector_model.joblib'")

if __name__ == "__main__":
    train_and_evaluate()