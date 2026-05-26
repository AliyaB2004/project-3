from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from database import get_db
from models.threat import Threat
from models.control import Control
from typing import Optional
from services.ml_engine import (
    CATEGORY_CONTROL_PRIORITY, 
    RELATED_CATS,
    _category_affinity,
    _control_priority_score,
    _get_realworld_controls,
    _get_realworld_threats,
    _keyword_relevance,
    _resilience_priority_bonus,
    _risk_label,
    _threat_priority_score,
)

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


def _score_to_0_10(value_0_100: float) -> float:
    """Convert 0-100 score to 0-10 range with decimals"""
    return round((value_0_100 / 100) * 10, 1)


def _normalize_score(value: float, min_val: float = 0, max_val: float = 10) -> float:
    """Normalize any numeric value to a 0–10 scale"""
    if max_val == min_val:
        return 0.0
    normalized = (value - min_val) / (max_val - min_val)
    return round(max(0, min(normalized * 10, 10)), 1)


def _calculate_control_priority_score(
    control: Control, 
    threat_id: str, 
    threat_category: str,
    threat_severity: int, 
    threat_likelihood: int
) -> dict:
    """
    Calculate ML-based priority score for a control against a threat.
    Uses weighted factors based on threat-control mapping status.
    
    Returns:
        dict with unified_priority_score (0-10), threat_mapping_score, 
        risk_reduction_capability, residual_risk, and other components
    """
    # Risk reduction (0-100 -> 0-10 scale)
    risk_reduction = _score_to_0_10(control.effectiveness)
    
    # Threat mapping indicator (0 or 10)
    is_mapped = 0
    threat_mapping_score = 0
    if control.mapped_threats and threat_id in control.mapped_threats:
        is_mapped = 1
        threat_mapping_score = 10.0
    
    control_related_cats = RELATED_CATS.get(control.category, [])
    threat_related_cats = RELATED_CATS.get(threat_category, [])
    if threat_category in control_related_cats or control.category in threat_related_cats:
        threat_mapping_score = max(threat_mapping_score, 5.0)
    
    # Priority position (industry standard)
    priority_ids = CATEGORY_CONTROL_PRIORITY.get(threat_category, [])
    if control.id in priority_ids:
        priority_position_score = round(10 - (priority_ids.index(control.id) * (8 / max(len(priority_ids) - 1, 1))), 1)
    else:
        priority_position_score = 0.0
    
    # Category alignment (how well control type aligns)
    if control.category == threat_category:
        category_alignment_score = 10.0
    elif threat_category in control_related_cats or control.category in threat_related_cats:
        category_alignment_score = 7.0
    else:
        category_alignment_score = 2.5
    
    # Weighted scoring
    if threat_mapping_score == 10.0:
        # Mapped controls: prioritize risk reduction
        unified_priority = round(
            (risk_reduction * 0.60) +
            (threat_mapping_score * 0.25) +
            (priority_position_score * 0.10) +
            (category_alignment_score * 0.05),
            1
        )
    else:
        # Non-mapped: prioritize mapping potential
        unified_priority = round(
            (threat_mapping_score * 0.40) +
            (risk_reduction * 0.35) +
            (category_alignment_score * 0.15) +
            (priority_position_score * 0.10),
            1
        )
    
    # Calculate residual risk (0-10 scale)
    inherent_risk = (threat_severity * threat_likelihood) / 10
    residual_risk = round(inherent_risk * (1 - control.effectiveness / 100), 1)
    
    # ML confidence (based on whether control is mapped)
    ml_confidence = 10.0 if threat_mapping_score == 10.0 else 6.0
    
    return {
        "unified_priority_score": unified_priority,
        "threat_mapping_score": threat_mapping_score,
        "risk_reduction_capability": risk_reduction,
        "priority_position_score": priority_position_score,
        "category_alignment_score": category_alignment_score,
        "residual_risk": residual_risk,
        "ml_confidence": ml_confidence,
        "effectiveness_normalized": risk_reduction
    }


def _calculate_threat_priority_score(
    threat: Threat,
    control: Control
) -> dict:
    """
    Calculate ML-based priority score for a threat against a control.
    
    Returns:
        dict with unified_priority_score (0-10), probability, and other components
    """
    severity_1_10 = round(float(threat.severity), 1)
    likelihood_1_10 = round(float(threat.likelihood), 1)
    inherent_risk = round((threat.severity * threat.likelihood) / 10, 1)
    
    mapped = threat.id in (control.mapped_threats or [])
    control_related = threat.category in RELATED_CATS.get(control.category, [])
    threat_related = control.category in RELATED_CATS.get(threat.category, [])
    if mapped:
        mapping_score = 10.0
    elif control.category == threat.category:
        mapping_score = 7.5
    elif control_related or threat_related:
        mapping_score = 5.5
    else:
        mapping_score = 1.5

    if control.category == threat.category:
        category_alignment = 10.0
    elif control_related or threat_related:
        category_alignment = 7.0
    else:
        category_alignment = 3.0

    control_tokens = {
        token for token in control.name.lower().replace("/", " ").replace("-", " ").split()
        if len(token) > 2
    }
    threat_text = f"{threat.name} {threat.category} {threat.impact or ''}".lower()
    keyword_hits = sum(1 for token in control_tokens if token in threat_text)
    keyword_relevance = min(10.0, keyword_hits * 2.5)
    if mapped:
        keyword_relevance = max(keyword_relevance, 8.0)

    fit_score = round(
        (mapping_score * 0.55)
        + (category_alignment * 0.25)
        + (keyword_relevance * 0.20),
        1,
    )
    adjusted_effectiveness_pct = round(control.effectiveness * (fit_score / 10), 1)
    risk_reduction = _score_to_0_10(adjusted_effectiveness_pct)
    
    # Weighted scoring
    unified_priority = round(
        (mapping_score * 0.32) +
        (inherent_risk * 0.24) +
        (category_alignment * 0.18) +
        (keyword_relevance * 0.14) +
        (risk_reduction * 0.12),
        1
    )
    
    # Probability of impact (0-10 scale)
    probability = likelihood_1_10
    
    return {
        "unified_priority_score": unified_priority,
        "severity_1_10": severity_1_10,
        "likelihood_1_10": likelihood_1_10,
        "probability": probability,
        "risk_reduction": risk_reduction,
        "mapping_score": mapping_score,
        "fit_score": fit_score,
        "adjusted_effectiveness_pct": adjusted_effectiveness_pct,
        "keyword_relevance": round(keyword_relevance, 1),
        "category_alignment": category_alignment
    }


def _control_inferred_category(control: Control) -> str:
    return control.category or "Custom"


def _score_realworld_threats_for_control(control: Control) -> list:
    cat = _control_inferred_category(control)
    scored = []
    for idx, rw in enumerate(_get_realworld_threats(control.name), start=1):
        threat_risk = (rw["severity"] * rw["likelihood"]) / 10
        relevance = _keyword_relevance(control.name, rw["name"], rw["category"], cat, is_real_world=True)
        category_score = _category_affinity(rw["category"], cat)
        ml_score = _threat_priority_score(threat_risk, relevance, category_score, control.effectiveness)
        residual_risk = threat_risk * (1 - control.effectiveness / 100)
        risk_reduction_pct = ((threat_risk - residual_risk) / threat_risk * 100) if threat_risk > 0 else 0
        risk_level = _get_risk_level(residual_risk)
        severity_level = _get_severity_level(rw["severity"])

        scored.append({
            "threat_id": f"RW-{idx}",
            "id": f"RW-{idx}",
            "threat_name": rw["name"],
            "name": rw["name"],
            "category": rw["category"],
            "severity": rw["severity"],
            "likelihood": rw["likelihood"],
            "reference": rw.get("source", "Real-World Knowledge"),
            "impact": f"Real-world threat that {control.name} is designed to mitigate",
            "impact_rating": _risk_label(rw["severity"], rw["likelihood"]),
            "severity_1_10": round(rw["severity"], 1),
            "likelihood_1_10": round(rw["likelihood"], 1),
            "priority_score": ml_score,
            "ml_score": ml_score,
            "probability": round(min(100, rw["likelihood"] * 10), 1),
            "residual_risk": round(residual_risk, 1),
            "residual_risk_level": risk_level,
            "risk_level": severity_level,
            "severity_level": severity_level,
            "risk_reduction": round(risk_reduction_pct / 10, 1),
            "risk_reduction_pct": round(risk_reduction_pct, 1),
            "effectiveness": _score_to_0_10(control.effectiveness),
            "category_alignment": category_score,
            "relevance_score": relevance,
            "ml_confidence": 9.0,
            "source": "Real-World Knowledge",
            "is_real_world": True,
            "impact_text": (
                f"{control.name} is predicted to reduce {rw['name']} "
                f"residual risk to {round(residual_risk, 1)}/10."
            ),
        })
    return scored


def _score_realworld_controls_for_threat(threat: Threat, confidence_pct: float = 80.0) -> list:
    scored = []
    original_risk = (threat.severity * threat.likelihood) / 10
    for idx, rw in enumerate(_get_realworld_controls(threat.name), start=1):
        relevance = _keyword_relevance(threat.name, rw["name"], threat.category, threat.category, is_real_world=True)
        category_score = _category_affinity(threat.category, threat.category)
        ml_score = (
            _control_priority_score(rw["effectiveness"], relevance, category_score, confidence_pct)
            + _resilience_priority_bonus(threat.name, rw["name"])
        )
        residual_risk = original_risk * (1 - rw["effectiveness"] / 100)
        risk_reduction_pct = ((original_risk - residual_risk) / original_risk * 100) if original_risk > 0 else 0
        risk_level = _get_risk_level(residual_risk)

        scored.append({
            "control_id": f"RW-{idx}",
            "id": f"RW-{idx}",
            "control_name": rw["name"],
            "name": rw["name"],
            "category": threat.category,
            "type": threat.category,
            "priority_score": ml_score,
            "ml_score": ml_score,
            "effectiveness": round(rw["effectiveness"] / 10, 1),
            "effectiveness_1_5": round(rw["effectiveness"] / 20),
            "probability": round(min(100, 50 + rw["effectiveness"] * 0.5), 1),
            "residual_risk": round(residual_risk, 1),
            "residual_risk_level": risk_level,
            "risk_level": risk_level,
            "risk_reduction": round(risk_reduction_pct / 10, 1),
            "risk_reduction_pct": round(risk_reduction_pct, 1),
            "threat_mapping_match": 10.0,
            "category_alignment": category_score,
            "priority_position": 10.0,
            "ml_confidence": round(confidence_pct / 10, 1),
            "framework_references": rw.get("source", "Real-World Knowledge"),
            "source": rw.get("source", "Real-World Knowledge"),
            "is_real_world": True,
            "impact_text": (
                f"Implementing {rw['name']} is predicted to reduce "
                f"{threat.name} residual risk to {round(residual_risk, 1)}/10."
            ),
        })
    return scored


# ──────────────────────────────────────────────────────────────────
# ENDPOINTS
# ──────────────────────────────────────────────────────────────────

@router.post("/controls")
def recommend_controls(request: RecommendControlsRequest, db: Session = Depends(get_db)):
    """
    Recommend controls for a given threat using ML-based intelligent scoring.
    
    Factors:
    - For mapped controls: risk_reduction (60%), threat_mapping (25%), priority (10%), category (5%)
    - For unmapped: threat_mapping (40%), risk_reduction (35%), category (15%), priority (10%)
    """
    # Get threat
    threat = db.query(Threat).filter(Threat.id == request.threat_id.upper()).first()
    if not threat:
        return {"error": f"Threat {request.threat_id} not found", "recommendations": []}
    
    # Get all controls
    controls = db.query(Control).all()
    
    scored = _score_realworld_controls_for_threat(threat)
    if request.control_type_filter:
        scored = [item for item in scored if item["category"] == request.control_type_filter]
    for control in controls:
        if request.control_type_filter and control.category != request.control_type_filter:
            continue

        # Calculate priority score
        scores = _calculate_control_priority_score(
            control,
            threat.id,
            threat.category,
            request.custom_severity or threat.severity,
            threat.likelihood
        )
        risk_level = _get_risk_level(scores["residual_risk"])
        risk_reduction_pct = round(control.effectiveness, 1)
        probability = round(min(100, 50 + control.effectiveness * 0.5), 1)
        
        scored.append({
            "control_id": control.id,
            "id": control.id,
            "control_name": control.name,
            "name": control.name,
            "category": control.category,
            "type": control.category,
            "priority_score": scores["unified_priority_score"],
            "ml_score": scores["unified_priority_score"],
            "effectiveness": scores["effectiveness_normalized"],
            "effectiveness_1_5": round(control.effectiveness / 20),
            "probability": probability,
            "residual_risk": scores["residual_risk"],
            "residual_risk_level": risk_level,
            "risk_level": risk_level,
            "risk_reduction": scores["risk_reduction_capability"],
            "risk_reduction_pct": risk_reduction_pct,
            "threat_mapping_match": scores["threat_mapping_score"],
            "category_alignment": scores["category_alignment_score"],
            "priority_position": scores["priority_position_score"],
            "ml_confidence": scores["ml_confidence"],
            "framework_references": "Dataset",
            "source": "Dataset",
            "is_real_world": False,
            "impact_text": (
                f"Implementing {control.name} is predicted to reduce "
                f"{threat.name} residual risk to {scores['residual_risk']}/10."
            ),
        })
    
    # Sort by priority score descending (ML logic)
    scored.sort(key=lambda x: x["priority_score"], reverse=True)
    
    # Return top N
    top_n = min(request.top_n, len(scored))
    for idx, item in enumerate(scored[:top_n], start=1):
        item["rank"] = idx
        item["ml_score"] = round(max(0.0, min(10.0, item["ml_score"])), 2)
        item["priority_score"] = round(max(0.0, min(10.0, item["priority_score"])), 2)
    return {
        "threat": {
            "threat_id": threat.id,
            "id": threat.id,
            "name": threat.name,
            "category": threat.category,
            "severity": request.custom_severity or threat.severity,
            "likelihood": threat.likelihood,
            "impact": threat.impact,
            "impact_rating": threat.impact_rating,
            "impact_confidentiality": threat.impact_rating,
            "impact_integrity": threat.impact_rating,
            "impact_availability": threat.impact_rating,
            "severity_level": _get_severity_level(request.custom_severity or threat.severity),
            "tactic": threat.category,
            "reference": threat.id,
        },
        "threat_id": threat.id,
        "threat_name": threat.name,
        "threat_category": threat.category,
        "threat_severity": threat.severity,
        "threat_likelihood": threat.likelihood,
        "recommendations": scored[:top_n],
        "total_available": len(scored),
        "returned": top_n
    }


@router.post("/threats")
def recommend_threats(request: RecommendThreatsRequest, db: Session = Depends(get_db)):
    """
    Recommend threats that a control can mitigate using ML-based intelligent scoring.
    
    Factors: severity (40%), likelihood (30%), risk_reduction (20%), priority (10%)
    """
    # Get control
    control = db.query(Control).filter(Control.id == request.control_id.upper()).first()
    if not control:
        return {"error": f"Control {request.control_id} not found", "recommendations": []}
    
    # Get all threats
    threats = db.query(Threat).all()
    
    # Score each threat
    scored = _score_realworld_threats_for_control(control)
    if request.threat_cat_filter:
        scored = [item for item in scored if item["category"] == request.threat_cat_filter]
    for threat in threats:
        # Apply category filter if provided
        if request.threat_cat_filter and threat.category != request.threat_cat_filter:
            continue
        
        # Calculate priority score
        scores = _calculate_threat_priority_score(
            threat,
            control
        )
        
        inherent_risk = (threat.severity * threat.likelihood) / 10
        adjusted_effectiveness_pct = scores["adjusted_effectiveness_pct"]
        residual_risk = round(inherent_risk * (1 - adjusted_effectiveness_pct / 100), 1)
        risk_level = _get_risk_level(residual_risk)
        severity_level = _get_severity_level(threat.severity)
        
        scored.append({
            "threat_id": threat.id,
            "id": threat.id,
            "threat_name": threat.name,
            "name": threat.name,
            "category": threat.category,
            "severity": threat.severity,
            "likelihood": threat.likelihood,
            "reference": threat.id,
            "impact": threat.impact,
            "impact_rating": threat.impact_rating,
            "severity_1_10": scores["severity_1_10"],
            "likelihood_1_10": scores["likelihood_1_10"],
            "priority_score": scores["unified_priority_score"],
            "ml_score": scores["unified_priority_score"],
            "probability": round(min(100, 50 + threat.likelihood * 5), 1),
            "residual_risk": residual_risk,
            "residual_risk_level": risk_level,
            "risk_level": severity_level,
            "severity_level": severity_level,
            "risk_reduction": scores["risk_reduction"],
            "risk_reduction_pct": adjusted_effectiveness_pct,
            "effectiveness": _score_to_0_10(adjusted_effectiveness_pct),
            "control_effectiveness": _score_to_0_10(control.effectiveness),
            "adjusted_effectiveness_pct": adjusted_effectiveness_pct,
            "fit_score": scores["fit_score"],
            "category_alignment": scores["category_alignment"],
            "mapping_score": scores["mapping_score"],
            "keyword_relevance": scores["keyword_relevance"],
            "ml_confidence": scores["fit_score"],
            "source": "Dataset",
            "is_real_world": False,
            "impact_text": (
                f"{control.name} fit score is {scores['fit_score']}/10 and is predicted to reduce {threat.name} "
                f"residual risk to {residual_risk}/10."
            ),
        })
    
    # Sort by priority score descending (ML logic)
    scored.sort(key=lambda x: x["priority_score"], reverse=True)
    
    # Return top N
    top_n = min(request.top_n, len(scored))
    for idx, item in enumerate(scored[:top_n], start=1):
        item["rank"] = idx
        item["ml_score"] = round(max(0.0, min(10.0, item["ml_score"])), 2)
        item["priority_score"] = round(max(0.0, min(10.0, item["priority_score"])), 2)
    return {
        "control": {
            "control_id": control.id,
            "id": control.id,
            "name": control.name,
            "category": control.category,
            "type": control.category,
            "effectiveness": _score_to_0_10(control.effectiveness),
            "effectiveness_1_5": round(control.effectiveness / 20),
            "framework_references": "Dataset",
        },
        "control_id": control.id,
        "control_name": control.name,
        "control_category": control.category,
        "control_effectiveness": _score_to_0_10(control.effectiveness),
        "recommendations": scored[:top_n],
        "total_available": len(scored),
        "returned": top_n
    }
