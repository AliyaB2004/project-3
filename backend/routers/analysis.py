from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from pydantic import BaseModel
from typing import List, Optional
from database import get_db
from models.threat import Threat
from models.control import Control
from services.risk_engine import (
    get_risk_weight, get_risk_level, weight_to_prob_1_5,
    get_controls_for_threat, get_threats_for_control,
    get_residual_risk, compute_safety_probability,
    compute_company_risk_score, get_trend_data
)
from services.ml_engine import predict_unknown_threat, predict_unknown_control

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


# ── pair risk analysis (threat + control) ──────────────────────────
class PairRiskRequest(BaseModel):
    threat_id: Optional[str] = None
    control_id: Optional[str] = None
    threat_name: Optional[str] = None
    control_name: Optional[str] = None


def lookup_threat(db, req):
    if req.threat_id:
        threat = db.query(Threat).filter(Threat.id == req.threat_id.upper()).first()
        if threat:
            return threat
    if req.threat_name:
        threat_name = req.threat_name.strip()
        threat = db.query(Threat).filter(func.lower(func.trim(Threat.name)) == threat_name.lower()).first()
        if threat:
            return threat
        return predict_unknown_threat(db, threat_name)
    return None


def lookup_control(db, req):
    if req.control_id:
        control = db.query(Control).filter(Control.id == req.control_id.upper()).first()
        if control:
            return control
    if req.control_name:
        control_name = req.control_name.strip()
        control = db.query(Control).filter(func.lower(func.trim(Control.name)) == control_name.lower()).first()
        if control:
            return control
        return predict_unknown_control(db, control_name)
    return None


def normalize_target(obj, is_threat=False):
    if not obj:
        return None
    if is_threat and isinstance(obj, dict):
        return {
            "id": obj.get("threat_id"),
            "name": obj.get("threat_name"),
            "category": obj.get("inferred_category", "Custom"),
            "severity": obj.get("inferred_severity", 5),
            "likelihood": obj.get("inferred_likelihood", 5),
            "impact": "",
            "impact_rating": obj.get("inferred_severity", 5),
        }
    if not is_threat and isinstance(obj, dict):
        return {
            "id": obj.get("input_name"),
            "name": obj.get("input_name"),
            "category": obj.get("inferred_category", "Custom"),
            "effectiveness": obj.get("inferred_effectiveness", 75),
        }
    return obj


def pair_input_value(req, field_name):
    value = getattr(req, field_name, None)
    return value.strip() if isinstance(value, str) else None


@router.post("/pair")
def pair_risk(req: PairRiskRequest, db: Session = Depends(get_db)):
    threat = lookup_threat(db, req)
    control = lookup_control(db, req)

    if not threat or not control:
        raise HTTPException(404, "Threat or control not found")

    threat = normalize_target(threat, true if isinstance(threat, dict) else False)
    control = normalize_target(control, False)

    threat_name = threat["name"] if isinstance(threat, dict) else threat.name
    control_name = control["name"] if isinstance(control, dict) else control.name

    if isinstance(threat, dict):
        severity = threat["severity"]
        likelihood = threat["likelihood"]
        impact_rating = threat["impact_rating"]
    else:
        severity = threat.severity
        likelihood = threat.likelihood
        impact_rating = threat.impact_rating

    if isinstance(control, dict):
        effectiveness = control["effectiveness"]
    else:
        effectiveness = control.effectiveness

    inherent_weight = round((severity * likelihood) / 10, 1)
    residual_weight = round(inherent_weight * (1 - effectiveness / 100), 1)
    risk_reduction = round(inherent_weight - residual_weight, 1)
    risk_reduction_pct = round((risk_reduction / inherent_weight * 100) if inherent_weight > 0 else 0)
    probability = min(100, 50 + int(effectiveness) // 2)

    original_cia = {
        "confidentiality": impact_rating,
        "integrity": impact_rating,
        "availability": impact_rating,
    }
    residual_cia = {
        "confidentiality": max(0, impact_rating - (effectiveness / 20)),
        "integrity": max(0, impact_rating - (effectiveness / 20)),
        "availability": max(0, impact_rating - (effectiveness / 20)),
    }

    def get_risk_level_obj(score):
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

    def get_effectiveness_label(eff_score):
        if eff_score >= 90:
            return "Excellent"
        elif eff_score >= 75:
            return "Good"
        elif eff_score >= 50:
            return "Fair"
        else:
            return "Poor"

    return {
        "threat": {
            "id": threat.get("id") if isinstance(threat, dict) else threat.id,
            "name": threat_name,
            "category": threat.get("category") if isinstance(threat, dict) else threat.category,
            "severity": severity,
            "likelihood": likelihood,
            "impact": threat.get("impact", "") if isinstance(threat, dict) else threat.impact,
            "impact_rating": impact_rating,
        },
        "control": {
            "id": control.get("id") if isinstance(control, dict) else control.id,
            "name": control_name,
            "category": control.get("category") if isinstance(control, dict) else control.category,
            "effectiveness": effectiveness,
        },
        "analysis": {
            "inherent_risk": inherent_weight,
            "inherent_risk_level": get_risk_level_obj(inherent_weight),
            "effectiveness": effectiveness,
            "effectiveness_label": get_effectiveness_label(effectiveness),
            "residual_risk": residual_weight,
            "residual_risk_level": get_risk_level_obj(residual_weight),
            "risk_reduction": risk_reduction,
            "risk_reduction_pct": risk_reduction_pct,
            "probability": probability,
            "original_cia": original_cia,
            "residual_cia": residual_cia,
            "impact_text": f"Manual pair comparison for {threat_name} and {control_name}.",
        }
    }


# ── org risk analysis (multiple threats + controls) ────────────────
class OrgRiskRequest(BaseModel):
    threat_ids: List[str] = []
    control_ids: List[str] = []


@router.post("/org")
def org_risk(req: OrgRiskRequest, db: Session = Depends(get_db)):
    """
    Analyzes organizational risk across multiple threats and controls:
    - Aggregate risk score
    - Breakdown by threat
    - Controls coverage
    """
    threats = db.query(Threat).filter(
        Threat.id.in_([x.upper() for x in req.threat_ids])
    ).all() if req.threat_ids else db.query(Threat).all()
    
    controls = db.query(Control).filter(
        Control.id.in_([x.upper() for x in req.control_ids])
    ).all() if req.control_ids else []
    
    # Calculate risk per threat
    breakdown = []
    for t in threats:
        inherent = get_risk_weight(t)
        
        # Find best control for this threat
        best_ctrl = None
        max_eff = 0
        for c in controls:
            if max_eff < c.effectiveness:
                best_ctrl = c
                max_eff = c.effectiveness
        
        residual = inherent * (1 - (max_eff / 100)) if controls else inherent
        reduction_pct = round(((inherent - residual) / inherent * 100) if inherent > 0 else 0)
        
        def get_risk_level_obj(score):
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
        
        breakdown.append({
            "threat_id": t.id,
            "name": t.name,
            "category": t.category,
            "severity": t.severity,
            "likelihood": t.likelihood,
            "inherent_risk": round(inherent, 1),
            "residual_risk": round(residual, 1),
            "residual_risk_level": get_risk_level_obj(residual),
            "risk_reduction_pct": reduction_pct,
            "best_control": best_ctrl.name if best_ctrl else "None",
        })
    
    # Org score
    org_score = round(sum(b["residual_risk"] for b in breakdown) / len(breakdown), 2) if breakdown else 0
    
    def get_risk_level_obj(score):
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
    
    return {
        "org_risk_score": org_score,
        "org_risk_level": get_risk_level_obj(org_score),
        "selected_threats": len(threats),
        "deployed_controls": len(controls),
        "breakdown": breakdown,
    }