from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List
from database import get_db
from models.threat import Threat
from models.control import Control
from services.risk_engine import (
    get_risk_weight, get_risk_level, weight_to_prob_1_5,
    get_controls_for_threat, get_threats_for_control,
    get_residual_risk, compute_safety_probability,
    compute_company_risk_score, get_trend_data
)

router = APIRouter()

class MultiRequest(BaseModel):
    threat_ids:  List[str] = []
    control_ids: List[str] = []


# ── single threat analysis ────────────────────────────────────────
@router.get("/threat/{threat_id}")
def analyze_threat(threat_id: str, db: Session = Depends(get_db)):
    t = db.query(Threat).filter(Threat.id == threat_id.upper()).first()
    if not t:
        raise HTTPException(404, "Threat not found")

    weight   = get_risk_weight(t)
    level    = get_risk_level(weight)
    prob_1_5 = weight_to_prob_1_5(weight)
    top_ctrl = get_controls_for_threat(t.id, db)[:5]
    residual = get_residual_risk(t, db)
    raw      = t.severity * t.likelihood
    residual_pct = round((residual / raw) * 100, 1) if raw else 0

    return {
        "threat": {
            "id": t.id, "name": t.name, "category": t.category,
            "severity": t.severity, "likelihood": t.likelihood,
            "impact": t.impact, "impact_rating": t.impact_rating
        },
        "risk_weight":      weight,
        "risk_level":       level,
        "probability_1_5":  prob_1_5,
        "residual_risk_pct":residual_pct,
        "top_controls": [
            {
                "rank": i+1,
                "id": c.id, "name": c.name, "category": c.category,
                "effectiveness": c.effectiveness,
                "effectiveness_1_5": round(c.effectiveness / 20)
            }
            for i, c in enumerate(top_ctrl)
        ]
    }


# ── single control analysis ───────────────────────────────────────
@router.get("/control/{control_id}")
def analyze_control(control_id: str, db: Session = Depends(get_db)):
    c = db.query(Control).filter(Control.id == control_id.upper()).first()
    if not c:
        raise HTTPException(404, "Control not found")

    threats   = get_threats_for_control(c.id, db)[:5]
    total_risk = sum(t.severity * t.likelihood for t in threats) or 1

    return {
        "control": {
            "id": c.id, "name": c.name, "category": c.category,
            "effectiveness": c.effectiveness,
            "effectiveness_1_5": round(c.effectiveness / 20)
        },
        "top_threats": [
            {
                "rank": i+1,
                "id": t.id, "name": t.name, "category": t.category,
                "severity": t.severity, "likelihood": t.likelihood,
                "impact": t.impact, "impact_rating": t.impact_rating,
                "risk_weight": get_risk_weight(t),
                "risk_level":  get_risk_level(get_risk_weight(t)),
                "probability_1_5": weight_to_prob_1_5(get_risk_weight(t)),
                "contribution_pct": round((t.severity * t.likelihood / total_risk) * 100, 1)
            }
            for i, t in enumerate(threats)
        ]
    }


# ── ACCORDION: multiple threats → each shows top 5 controls ──────
@router.post("/multi/threats")
def multi_threat_analysis(req: MultiRequest, db: Session = Depends(get_db)):
    """
    For each selected threat, returns threat info + top 5 controls with
    probability 1-5. Used for accordion display in Panel 3.
    """
    results = []
    for tid in req.threat_ids:
        t = db.query(Threat).filter(Threat.id == tid.upper()).first()
        if not t:
            continue
        weight   = get_risk_weight(t)
        level    = get_risk_level(weight)
        prob_1_5 = weight_to_prob_1_5(weight)
        top_ctrl = get_controls_for_threat(t.id, db)[:5]
        residual = get_residual_risk(t, db)
        raw      = t.severity * t.likelihood
        residual_pct = round((residual / raw) * 100, 1) if raw else 0

        results.append({
            "threat": {
                "id": t.id, "name": t.name, "category": t.category,
                "severity": t.severity, "likelihood": t.likelihood,
                "impact": t.impact, "impact_rating": t.impact_rating
            },
            "risk_weight":       weight,
            "risk_level":        level,
            "probability_1_5":   prob_1_5,
            "residual_risk_pct": residual_pct,
            "top_controls": [
                {
                    "rank": i+1,
                    "id": c.id, "name": c.name, "category": c.category,
                    "effectiveness": c.effectiveness,
                    "effectiveness_1_5": round(c.effectiveness / 20)
                }
                for i, c in enumerate(top_ctrl)
            ]
        })
    return {"count": len(results), "results": results}


# ── ACCORDION: multiple controls → each shows top 5 threats ──────
@router.post("/multi/controls")
def multi_control_analysis(req: MultiRequest, db: Session = Depends(get_db)):
    """
    For each selected control, returns control info + top 5 threats with
    probability 1-5 and impact rating. Used for accordion display.
    """
    results = []
    for cid in req.control_ids:
        c = db.query(Control).filter(Control.id == cid.upper()).first()
        if not c:
            continue
        threats    = get_threats_for_control(c.id, db)[:5]
        total_risk = sum(t.severity * t.likelihood for t in threats) or 1

        results.append({
            "control": {
                "id": c.id, "name": c.name, "category": c.category,
                "effectiveness": c.effectiveness,
                "effectiveness_1_5": round(c.effectiveness / 20)
            },
            "top_threats": [
                {
                    "rank": i+1,
                    "id": t.id, "name": t.name, "category": t.category,
                    "severity": t.severity, "likelihood": t.likelihood,
                    "impact": t.impact, "impact_rating": t.impact_rating,
                    "risk_weight": get_risk_weight(t),
                    "risk_level":  get_risk_level(get_risk_weight(t)),
                    "probability_1_5": weight_to_prob_1_5(get_risk_weight(t)),
                    "contribution_pct": round((t.severity * t.likelihood / total_risk) * 100, 1)
                }
                for i, t in enumerate(threats)
            ]
        })
    return {"count": len(results), "results": results}


# ── combined risk score ───────────────────────────────────────────
@router.post("/combined")
def combined_score(req: MultiRequest, db: Session = Depends(get_db)):
    threats  = db.query(Threat).filter(
        Threat.id.in_([x.upper() for x in req.threat_ids])
    ).all() if req.threat_ids else db.query(Threat).all()

    risk   = compute_company_risk_score(threats, db)
    safety = compute_safety_probability(threats, db)
    return {
        "selected_threats":  len(threats),
        "company_risk_score":risk,
        "safety_probability":safety
    }


# ── safety percentage (top bar) ───────────────────────────────────
@router.get("/safety")
def safety(db: Session = Depends(get_db)):
    threats = db.query(Threat).all()
    return {
        "safety_probability":  compute_safety_probability(threats, db),
        "company_risk_score":  compute_company_risk_score(threats, db),
        "total_threats":       len(threats),
        "total_controls":      db.query(Control).count()
    }


# ── trend ─────────────────────────────────────────────────────────
@router.get("/trend")
def trend(db: Session = Depends(get_db)):
    return get_trend_data(db.query(Threat).all(), db)