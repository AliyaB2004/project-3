from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from database import get_db
from services.ml_engine import train_all, predict_threat, ml_trend, ml_clusters

router = APIRouter()

@router.post("/train")
def retrain(db: Session = Depends(get_db)):
    train_all(db)
    return {"status": "Models retrained successfully"}

@router.get("/predict/{threat_id}")
def predict(threat_id: str, db: Session = Depends(get_db)):
    return predict_threat(db, threat_id.upper())

@router.get("/trend")
def trend(db: Session = Depends(get_db)):
    return ml_trend(db)

@router.get("/clusters")
def clusters(db: Session = Depends(get_db)):
    return ml_clusters(db)