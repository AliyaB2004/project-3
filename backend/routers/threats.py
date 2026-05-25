from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from database import get_db
from models.threat import Threat
from sqlalchemy import func

router = APIRouter()

@router.get("/")
def list_threats(db: Session = Depends(get_db)):
    threats = db.query(Threat).order_by(Threat.id).all()
    return {
        "threats": [
            {"id": t.id, "name": t.name, "category": t.category,
             "severity": t.severity, "likelihood": t.likelihood,
             "impact": t.impact, "impact_rating": t.impact_rating}
            for t in threats
        ]
    }

@router.get("/categories")
def get_threat_categories(db: Session = Depends(get_db)):
    categories = db.query(func.distinct(Threat.category)).all()
    return {
        "categories": [c[0] for c in categories if c[0]]
    }

@router.get("/{threat_id}")
def get_threat(threat_id: str, db: Session = Depends(get_db)):
    t = db.query(Threat).filter(Threat.id == threat_id.upper()).first()
    if not t:
        raise HTTPException(status_code=404, detail="Threat not found")
    return {"id": t.id, "name": t.name, "category": t.category,
            "severity": t.severity, "likelihood": t.likelihood,
            "impact": t.impact, "impact_rating": t.impact_rating}