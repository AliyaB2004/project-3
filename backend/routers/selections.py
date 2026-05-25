from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from datetime import datetime
from sqlalchemy import func
from sqlalchemy.orm import Session
from database import get_db
from models.selection import SelectionRecord

router = APIRouter()


class SelectionRequest(BaseModel):
    threat_name: str
    control_name: str
    replace_existing: bool = False


@router.post("/")
def save_selection(req: SelectionRequest, db: Session = Depends(get_db)):
    threat_name = req.threat_name.strip()
    control_name = req.control_name.strip()

    if not threat_name or not control_name:
        raise HTTPException(status_code=400, detail="Threat and control names are required")

    existing = db.query(SelectionRecord).filter(
        func.lower(func.trim(SelectionRecord.threat_name)) == threat_name.lower(),
        func.lower(func.trim(SelectionRecord.control_name)) == control_name.lower()
    ).first()

    if existing and not req.replace_existing:
        return {
            "status": "duplicate",
            "message": "Selection already made",
            "existing": {
                "threat_name": existing.threat_name,
                "control_name": existing.control_name,
                "timestamp": existing.timestamp.isoformat() if existing.timestamp else None,
            },
        }

    if existing and req.replace_existing:
        existing.timestamp = datetime.utcnow()
        db.commit()
        return {
            "status": "replaced",
            "selection": {
                "threat_name": existing.threat_name,
                "control_name": existing.control_name,
                "timestamp": existing.timestamp.isoformat(),
            },
        }

    selection = SelectionRecord(
        threat_name=threat_name,
        control_name=control_name,
        timestamp=datetime.utcnow(),
    )
    db.add(selection)
    db.commit()
    return {
        "status": "created",
        "selection": {
            "threat_name": selection.threat_name,
            "control_name": selection.control_name,
            "timestamp": selection.timestamp.isoformat(),
        },
    }
