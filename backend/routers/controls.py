from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from database import get_db
from models.control import Control
from sqlalchemy import func

router = APIRouter()

@router.get("/")
def list_controls(db: Session = Depends(get_db)):
    controls = db.query(Control).order_by(Control.id).all()
    return {
        "controls": [
            {"id": c.id, "name": c.name, "category": c.category,
             "effectiveness": c.effectiveness, "mapped_threats": c.mapped_threats}
            for c in controls
        ]
    }

@router.get("/categories")
def get_control_categories(db: Session = Depends(get_db)):
    categories = db.query(func.distinct(Control.category)).all()
    return {
        "categories": [c[0] for c in categories if c[0]]
    }

@router.get("/{control_id}")
def get_control(control_id: str, db: Session = Depends(get_db)):
    c = db.query(Control).filter(Control.id == control_id.upper()).first()
    if not c:
        raise HTTPException(status_code=404, detail="Control not found")
    return {"id": c.id, "name": c.name, "category": c.category,
            "effectiveness": c.effectiveness, "mapped_threats": c.mapped_threats}