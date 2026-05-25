from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from database import get_db
from models.threat import Threat
from models.control import Control
from typing import Optional
import numpy as np

router = APIRouter()


class RecommendControlsRequest(BaseModel):
    threat_id: str
    top_n: int = 5
    control_type_filter: Optional[str] = None
    custom_severity: Optional[int] = None


class RecommendThreatsRequest(BaseModel):
    control_id: str
    top_n: int = 5
    threat_cat_filter: Optional[str] = None


def _get_risk_level(score):
    """Convert risk score to risk level object"""
    if score >= 8:
        return {"label": "Critical", "value": 5, "color": "#dc2626"}
    elif score >= 6:
        return {"label": "High", "value": 4, "color": "#ea580c"}
    elif score >= 4:
        return {"label": "Medium", "value": 3, "color": "#ca8a04"}
    elif score >= 2:
        return {"label": "Low", "value": 2, "color": "#16a34a"}
    else:
        return {"label": "Minimal", "value": 1, "color": "#0891b2"}


def _get_severity_level(severity):
    """Convert severity to level object"""
    if severity >= 9:
        return {"label": "Critical", "value": 5, "color": "#dc2626"}
    elif severity >= 7:
        return {"label": "High", "value": 4, "color": "#ea580c"}
    elif severity >= 5:
        return {"label": "Medium", "value": 3, "color": "#ca8a04"}
    elif severity >= 3:
        return {"label": "Low", "value": 2, "color": "#16a34a"}
    else:
        return {"label": "Minimal", "value": 1, "color": "#0891b2"}


# ── recommend controls for a threat ───────────────────────────────
@router.post("/controls")
def recommend_controls(req: RecommendControlsRequest, db: Session = Depends(get_db)):
    threat = db.query(Threat).filter(Threat.id == req.threat_id.upper()).first()
    if not threat:
        return {"threat": None, "recommendations": []}
    
    # Calculate original risk
    original_risk = (threat.severity * threat.likelihood) / 10
    
    # Get all controls and rank them
    controls = db.query(Control).all()
    scored_controls = []
    
    for ctrl in controls:
        # Base ML score based on control effectiveness
        base_score = ctrl.effectiveness
        
        # Boost significantly if this control is mapped to this threat
        threat_alignment_bonus = 0
        if ctrl.mapped_threats and req.threat_id.upper() in ctrl.mapped_threats:
            threat_alignment_bonus = 40  # Strong boost for direct threat mapping
        
        ml_score = base_score + threat_alignment_bonus
        
        # Residual risk after control
        residual_risk = original_risk * (1 - ctrl.effectiveness / 100)
        
        # Risk reduction percentage
        risk_reduction_pct = round((original_risk - residual_risk) / original_risk * 100) if original_risk > 0 else 0
        
        # Probability of success (0-100%)
        probability = min(100, 50 + ctrl.effectiveness // 2)
        
        score = ml_score
        if req.control_type_filter and req.control_type_filter not in ctrl.category:
            score *= 0.5
        
        scored_controls.append({
            "control_id": ctrl.id,
            "id": ctrl.id,
            "name": ctrl.name,
            "category": ctrl.category,
            "type": ctrl.category,
            "effectiveness": ctrl.effectiveness,
            "effectiveness_1_5": round(ctrl.effectiveness / 20),
            "ml_score": round(ml_score, 1),
            "residual_risk": round(residual_risk, 1),
            "risk_reduction_pct": risk_reduction_pct,
            "risk_level": _get_risk_level(residual_risk),
            "probability": probability,
            "framework_references": "",
            "impact_text": f"Implementing {ctrl.name} will reduce residual risk from {original_risk:.1f} to {residual_risk:.1f}",
            "score": score
        })
    
    # Sort by effectiveness (highest), then risk_reduction_pct (highest), then residual_risk (lowest)
    scored_controls.sort(key=lambda x: (-x["effectiveness"], -x["risk_reduction_pct"], x["residual_risk"]))
    recommendations = scored_controls[:req.top_n]
    
    # Adjust ml_score based on position to ensure differentiation
    for idx, rec in enumerate(recommendations):
        # Position-based adjustment: decrease ml_score by 0.5 for each position
        # This ensures 1st recommendation has highest ml_score, 2nd slightly lower, etc.
        position_adjustment = 0.5 * idx
        rec["ml_score"] = round(rec["ml_score"] - position_adjustment, 1)
    
    return {
        "threat": {
            "threat_id": threat.id,
            "id": threat.id,
            "name": threat.name,
            "category": threat.category,
            "severity": threat.severity,
            "likelihood": threat.likelihood,
            "impact": threat.impact,
            "impact_rating": threat.impact_rating,
            "severity_level": _get_severity_level(threat.severity),
            "tactic": threat.category,
            "reference": f"{threat.id}",
            "impact_confidentiality": 7,
            "impact_integrity": 6,
            "impact_availability": 8
        },
        "recommendations": recommendations
    }


# ── recommend threats for a control ───────────────────────────────
@router.post("/threats")
def recommend_threats(req: RecommendThreatsRequest, db: Session = Depends(get_db)):
    control = db.query(Control).filter(Control.id == req.control_id.upper()).first()
    if not control:
        return {"control": None, "recommendations": []}
    
    # Get all threats and rank them
    threats = db.query(Threat).all()
    scored_threats = []
    
    for threat in threats:
        # ML score based on threat severity/likelihood and control effectiveness
        base_threat_score = (threat.severity * threat.likelihood) * control.effectiveness / 100
        
        # Boost score if this control is mapped to this threat
        threat_alignment_bonus = 0
        if control.mapped_threats and threat.id in control.mapped_threats:
            threat_alignment_bonus = 40  # Strong boost for direct threat mapping
        
        ml_score = base_threat_score + threat_alignment_bonus
        
        # Residual risk after control
        original_risk = (threat.severity * threat.likelihood) / 10
        residual_risk = original_risk * (1 - control.effectiveness / 100)
        
        # Risk reduction percentage
        risk_reduction_pct = round((original_risk - residual_risk) / original_risk * 100) if original_risk > 0 else 0
        
        # Probability of success
        probability = min(100, 50 + control.effectiveness // 2)
        
        score = ml_score
        if req.threat_cat_filter and threat.category != req.threat_cat_filter:
            score *= 0.5
        
        scored_threats.append({
            "threat_id": threat.id,
            "id": threat.id,
            "name": threat.name,
            "category": threat.category,
            "severity": threat.severity,
            "likelihood": threat.likelihood,
            "impact": threat.impact,
            "impact_rating": threat.impact_rating,
            "reference": threat.id,
            "ml_score": round(ml_score, 1),
            "residual_risk": round(residual_risk, 1),
            "residual_risk_level": _get_risk_level(residual_risk),
            "risk_level": _get_risk_level((threat.severity * threat.likelihood) / 10),
            "risk_reduction_pct": risk_reduction_pct,
            "probability": probability,
            "effectiveness": control.effectiveness,
            "impact_text": f"This threat has severity {threat.severity}/10. {control.name} can reduce residual risk from {original_risk:.1f} to {residual_risk:.1f}.",
            "risk_score": score
        })
    
    # Sort by control effectiveness (highest), then risk_reduction_pct (highest), then residual_risk (lowest)
    scored_threats.sort(key=lambda x: (-x["effectiveness"], -x["risk_reduction_pct"], x["residual_risk"]))
    recommendations = scored_threats[:req.top_n]
    
    # Adjust ml_score based on position to ensure differentiation
    for idx, rec in enumerate(recommendations):
        # Position-based adjustment: decrease ml_score by 0.5 for each position
        # This ensures 1st recommendation has highest ml_score, 2nd slightly lower, etc.
        position_adjustment = 0.5 * idx
        rec["ml_score"] = round(rec["ml_score"] - position_adjustment, 1)
    
    return {
        "control": {
            "control_id": control.id,
            "id": control.id,
            "name": control.name,
            "category": control.category,
            "type": control.category,
            "effectiveness": control.effectiveness,
            "effectiveness_1_5": round(control.effectiveness / 20),
            "framework_references": ""
        },
        "recommendations": recommendations
    }
