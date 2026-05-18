from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from database import get_db
from services.ml_engine import (
    train_all, predict_threat, ml_trend, ml_clusters,
    predict_unknown_threat, predict_unknown_control
)

router = APIRouter()


class UnknownRequest(BaseModel):
    name: str


# ── retrain all models ────────────────────────────────────────────
@router.post("/train")
def retrain(db: Session = Depends(get_db)):
    train_all(db)
    return {"status": "All 5 models retrained (RF + XGBoost + Ensemble + LR + KMeans)"}


# ── IMPORTANT: unknown routes MUST come BEFORE /predict/{threat_id}
# because FastAPI matches /{id} first and would treat "unknown" as an ID

# ── predict unknown threat → suggest controls ─────────────────────
@router.post("/unknown-threat")
def unknown_threat(req: UnknownRequest, db: Session = Depends(get_db)):
    return predict_unknown_threat(db, req.name)


# ── predict unknown control → suggest threats ─────────────────────
@router.post("/unknown-control")
def unknown_control(req: UnknownRequest, db: Session = Depends(get_db)):
    return predict_unknown_control(db, req.name)


# ── predict known threat by ID ────────────────────────────────────
@router.get("/predict/{threat_id}")
def predict(threat_id: str, db: Session = Depends(get_db)):
    return predict_threat(db, threat_id.upper())


# ── trend chart data ──────────────────────────────────────────────
@router.get("/trend")
def trend(db: Session = Depends(get_db)):
    return ml_trend(db)


# ── cluster chart data ────────────────────────────────────────────
@router.get("/clusters")
def clusters(db: Session = Depends(get_db)):
    return ml_clusters(db)