import os, joblib
import numpy as np
import pandas as pd
from sqlalchemy.orm import Session
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LinearRegression
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "ml_models")
os.makedirs(MODEL_DIR, exist_ok=True)

CLF_PATH    = os.path.join(MODEL_DIR, "classifier.pkl")
REG_PATH    = os.path.join(MODEL_DIR, "regressor.pkl")
KM_PATH     = os.path.join(MODEL_DIR, "kmeans.pkl")
SCALER_PATH = os.path.join(MODEL_DIR, "scaler.pkl")


def _risk_label(severity: int, likelihood: int) -> int:
    w = (severity * likelihood) / 10
    if w >= 8: return 5
    if w >= 6: return 4
    if w >= 4: return 3
    if w >= 2: return 2
    return 1


def _build_df(db: Session) -> pd.DataFrame:
    from models.threat import Threat
    from models.control import Control
    threats  = db.query(Threat).all()
    controls = db.query(Control).all()
    rows = []
    for t in threats:
        mapped   = [c for c in controls if t.id in (c.mapped_threats or [])]
        max_eff  = max((c.effectiveness for c in mapped), default=0)
        raw      = t.severity * t.likelihood
        residual = raw * (1 - max_eff / 100)
        rows.append({
            "severity":      t.severity,
            "likelihood":    t.likelihood,
            "impact_rating": t.impact_rating,
            "max_eff":       max_eff,
            "residual":      residual,
            "label":         _risk_label(t.severity, t.likelihood)
        })
    return pd.DataFrame(rows)


def models_exist() -> bool:
    return all(os.path.exists(p) for p in [CLF_PATH, REG_PATH, KM_PATH, SCALER_PATH])


def train_all(db: Session):
    print("Training ML models on database data...")
    df = _build_df(db)
    feats = ["severity", "likelihood", "impact_rating", "max_eff", "residual"]
    X = df[feats].values
    y = df["label"].values

    scaler  = StandardScaler()
    X_s     = scaler.fit_transform(X)
    joblib.dump(scaler, SCALER_PATH)

    clf = RandomForestClassifier(n_estimators=200, random_state=42)
    clf.fit(X_s, y)
    joblib.dump(clf, CLF_PATH)
    print("  RandomForest classifier trained.")

    reg_X = df[["severity", "likelihood"]].values
    reg   = LinearRegression()
    reg.fit(reg_X, df["residual"].values)
    joblib.dump(reg, REG_PATH)
    print("  LinearRegression predictor trained.")

    km = KMeans(n_clusters=4, random_state=42, n_init=10)
    km.fit(X_s)
    joblib.dump(km, KM_PATH)
    print("  KMeans clustering trained.")
    print("All ML models saved to ml_models/")


def _load():
    return (joblib.load(CLF_PATH), joblib.load(REG_PATH),
            joblib.load(KM_PATH),  joblib.load(SCALER_PATH))


def predict_threat(db: Session, threat_id: str) -> dict:
    from models.threat import Threat
    from models.control import Control
    if not models_exist():
        train_all(db)
    clf, reg, km, scaler = _load()

    t = db.query(Threat).filter(Threat.id == threat_id).first()
    if not t:
        return {}
    controls = db.query(Control).all()
    mapped   = [c for c in controls if t.id in (c.mapped_threats or [])]
    max_eff  = max((c.effectiveness for c in mapped), default=0)
    residual = t.severity * t.likelihood * (1 - max_eff / 100)

    X   = np.array([[t.severity, t.likelihood, t.impact_rating, max_eff, residual]])
    X_s = scaler.transform(X)

    proba   = clf.predict_proba(X_s)[0]
    classes = list(clf.classes_)
    level   = int(clf.predict(X_s)[0])
    conf    = round(float(proba[classes.index(level)]) * 100, 1)
    cluster = int(km.predict(X_s)[0])

    cluster_map = {0: "Critical Zone", 1: "High Risk", 2: "Medium Risk", 3: "Low Risk"}

    return {
        "threat_id":         t.id,
        "threat_name":       t.name,
        "ml_risk_level":     level,
        "ml_confidence_pct": conf,
        "ml_cluster":        cluster,
        "cluster_name":      cluster_map.get(cluster, "Unknown"),
        "residual_risk":     round(residual, 1),
        "probability_1_5":   level,
        "all_class_probs":   {str(c): round(float(p)*100, 1) for c, p in zip(classes, proba)}
    }


def ml_trend(db: Session) -> list:
    from models.threat import Threat
    if not models_exist():
        train_all(db)
    _, reg, _, _ = _load()

    threats  = db.query(Threat).all()
    avg_sev  = float(np.mean([t.severity  for t in threats]))
    avg_like = float(np.mean([t.likelihood for t in threats]))

    months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    result = []
    for i, m in enumerate(months):
        sev_t  = min(10.0, avg_sev  + i * 0.05)
        like_t = min(10.0, avg_like + i * 0.03)
        raw    = float(reg.predict([[sev_t, like_t]])[0])
        ctrl   = raw * max(0.3, 0.85 - i * 0.008)
        result.append({
            "month":          m,
            "raw_risk":       round(min(max(raw, 5), 95), 1),
            "controlled_risk":round(min(max(ctrl, 2), raw), 1)
        })
    return result


def ml_clusters(db: Session) -> list:
    from models.threat import Threat
    from models.control import Control
    if not models_exist():
        train_all(db)
    clf, _, km, scaler = _load()

    threats  = db.query(Threat).all()
    controls = db.query(Control).all()
    cluster_map = {0:"Critical Zone", 1:"High Risk", 2:"Medium Risk", 3:"Low Risk"}
    result = []
    for t in threats:
        mapped   = [c for c in controls if t.id in (c.mapped_threats or [])]
        max_eff  = max((c.effectiveness for c in mapped), default=0)
        residual = t.severity * t.likelihood * (1 - max_eff / 100)
        X   = np.array([[t.severity, t.likelihood, t.impact_rating, max_eff, residual]])
        X_s = scaler.transform(X)
        cluster = int(km.predict(X_s)[0])
        level   = int(clf.predict(X_s)[0])
        result.append({
            "id": t.id, "name": t.name,
            "severity": t.severity, "likelihood": t.likelihood,
            "residual": round(residual, 1),
            "cluster": cluster,
            "cluster_name": cluster_map.get(cluster, "Unknown"),
            "probability_1_5": level
        })
    return result