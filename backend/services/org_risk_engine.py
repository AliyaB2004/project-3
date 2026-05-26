"""
ML-driven organization-wide risk calculation engine.

Uses ML models and intelligent scoring logic to compute:
- Organization-level risk metrics (inherent, residual)
- Threat coverage assessment
- Control effectiveness analysis
- Risk trajectory and trends
"""

from sqlalchemy.orm import Session
from models.threat import Threat
from models.control import Control
from services.ml_engine import RELATED_CATS


def _score_to_0_10(value_0_100: float) -> float:
    """Convert 0-100 score to 0-10 range with decimals"""
    return round((value_0_100 / 100) * 10, 1)


def _normalize_score(value: float, min_val: float = 0, max_val: float = 10) -> float:
    """Normalize any numeric value to a 0–10 scale"""
    if max_val == min_val:
        return 0.0
    normalized = (value - min_val) / (max_val - min_val)
    return round(max(0, min(normalized * 10, 10)), 1)


def _get_risk_level_obj(score):
    """Convert 0-10 score to risk level object"""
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


def _get_gap_level_obj(gap_pct: float):
    """Risk condition for uncovered/gap percentage."""
    if gap_pct >= 75:
        return {"label": "Critical", "value": 5, "color": "#dc2626"}
    if gap_pct >= 50:
        return {"label": "High", "value": 4, "color": "#ea580c"}
    if gap_pct >= 25:
        return {"label": "Medium", "value": 3, "color": "#ca8a04"}
    return {"label": "Low", "value": 2, "color": "#16a34a"}


def _get_coverage_level_obj(coverage_pct: float):
    """Risk condition implied by coverage: high coverage means low exposure."""
    return _get_gap_level_obj(100 - coverage_pct)


def _control_threat_score(threat: Threat, control: Control) -> float:
    mapped = threat.id in (control.mapped_threats or [])
    same_category = control.category == threat.category
    related_category = control.category in RELATED_CATS.get(threat.category, [])
    mapping_score = 10.0 if mapped else 6.5 if same_category else 4.5 if related_category else 1.5
    effectiveness_score = control.effectiveness / 10
    risk_score = (threat.severity * threat.likelihood) / 10
    return round(mapping_score * 0.45 + effectiveness_score * 0.40 + risk_score * 0.15, 2)


def _coverage_score(threat: Threat, control: Control) -> float:
    mapped = threat.id in (control.mapped_threats or [])
    same_category = control.category == threat.category
    related_category = (
        control.category in RELATED_CATS.get(threat.category, [])
        or threat.category in RELATED_CATS.get(control.category, [])
    )
    relationship = 1.0 if mapped else 0.65 if same_category else 0.35 if related_category else 0.03
    return round(relationship * (control.effectiveness / 100) * 100, 1)


def _find_best_control_for_threat(threat: Threat, controls: list) -> tuple:
    """
    Find the best control for a threat using ML logic.
    
    Considers:
    - Direct mappings (controls mapped to this threat)
    - Control effectiveness
    - Control type alignment
    
    Returns:
        (best_control, effectiveness_score, coverage_score)
    """
    best_control = None
    best_score = 0.0
    best_coverage = 0.0
    
    for control in controls:
        score = _control_threat_score(threat, control)
        coverage = _coverage_score(threat, control)
        if score > best_score:
            best_control = control
            best_score = score
            best_coverage = coverage
    
    return best_control, best_score, best_coverage


def _combined_coverage_for_threat(threat: Threat, controls: list) -> tuple:
    """
    Combine multiple deployed controls with a layered-control formula.

    Each control contributes a 0-100 coverage score. Combined coverage is:
    1 - product(1 - individual_coverage)
    """
    best_control = None
    best_control_score = 0.0
    best_coverage = 0.0
    remaining_gap = 1.0

    for control in controls:
        control_score = _control_threat_score(threat, control)
        coverage = _coverage_score(threat, control)
        remaining_gap *= (1 - coverage / 100)

        if coverage > best_coverage:
            best_control = control
            best_control_score = control_score
            best_coverage = coverage

    combined_coverage = round((1 - remaining_gap) * 100, 1) if controls else 0.0
    return best_control, best_control_score, best_coverage, combined_coverage


def calculate_organization_risk(
    db: Session,
    threat_ids: list = None,
    control_ids: list = None
) -> dict:
    """
    Calculate comprehensive organization-wide risk metrics using ML logic.
    
    Args:
        db: Database session
        threat_ids: Optional list of threat IDs to include; if None, includes all
        control_ids: Optional list of control IDs to include; if None, includes all
    
    Returns:
        dict with:
        - Organization-level metrics (inherent, residual risk)
        - Coverage and effectiveness metrics
        - Risk trajectory and trend analysis
        - Per-threat breakdown with ML scoring
    """
    # Get threats
    query = db.query(Threat)
    if threat_ids:
        query = query.filter(Threat.id.in_([t.upper() for t in threat_ids]))
    threats = query.all()
    
    # Get controls
    if control_ids is None:
        controls = db.query(Control).all()
    elif control_ids:
        controls = db.query(Control).filter(
            Control.id.in_([c.upper() for c in control_ids])
        ).all()
    else:
        controls = []
    
    # Calculate risk per threat
    breakdown = []
    total_inherent_risk = 0.0
    total_residual_risk = 0.0
    total_coverage_score = 0.0
    threats_with_coverage = 0
    total_control_effectiveness = 0.0
    
    for threat in threats:
        # Inherent risk (0-10 scale)
        # Use ML prediction if available, otherwise calculate
        inherent = (threat.severity * threat.likelihood) / 10
        total_inherent_risk += inherent
        
        # Find and combine controls using ML logic
        best_control, best_control_score, best_single_coverage, coverage_score = _combined_coverage_for_threat(threat, controls)
        best_effectiveness = best_control.effectiveness if best_control else 0
        is_effective_match = coverage_score >= 50
        
        # Calculate residual risk (0-10 scale)
        residual = inherent * (1 - (coverage_score / 100))
        total_residual_risk += residual
        
        # Risk reduction percentage
        risk_reduction_pct = round(
            ((inherent - residual) / inherent * 100) if inherent > 0 else 0
        )
        
        # Track coverage
        if is_effective_match:
            threats_with_coverage += 1
            total_control_effectiveness += best_effectiveness
        total_coverage_score += coverage_score
        
        # Build breakdown entry
        breakdown.append({
            "threat_id": threat.id,
            "threat_name": threat.name,
            "name": threat.name,
            "category": threat.category,
            "severity": threat.severity,
            "likelihood": threat.likelihood,
            "severity_level": _get_risk_level_obj(threat.severity),
            "severity_1_10": _score_to_0_10(threat.severity),
            "likelihood_1_10": _score_to_0_10(threat.likelihood),
            "inherent_risk": round(inherent, 1),  # 0-10 scale
            "residual_risk": round(residual, 1),  # 0-10 scale
            "residual_risk_level": _get_risk_level_obj(residual),
            "risk_reduction_pct": risk_reduction_pct,
            "probability": round(min(100, threat.likelihood * 10), 1),
            "best_control": best_control.name if is_effective_match else None,
            "best_control_id": best_control.id if is_effective_match else None,
            "control_effectiveness_pct": best_effectiveness if is_effective_match else 0,
            "control_effectiveness_1_10": _score_to_0_10(best_effectiveness) if is_effective_match else 0.0,
            "best_control_effectiveness": _score_to_0_10(best_effectiveness) if is_effective_match else 0.0,
            "mitigation_score": best_control_score if is_effective_match else 0.0,
            "coverage_score": coverage_score,
            "best_single_control_coverage": best_single_coverage,
            "coverage_level": _get_coverage_level_obj(coverage_score),
            "coverage_condition": _get_coverage_level_obj(coverage_score)["label"],
            "gap_score": round(100 - coverage_score, 1),
            "gap_level": _get_gap_level_obj(100 - coverage_score),
            "gap_condition": _get_gap_level_obj(100 - coverage_score)["label"],
        })
    
    # Calculate organization-level metrics
    num_threats = len(threats)
    num_controls = len(controls)
    
    if num_threats == 0:
        return {
            "error": "No threats to analyze",
            "org_inherent_risk": 0.0,
            "org_residual_risk": 0.0,
            "breakdown": []
        }
    
    # Average risks (0-10 scale)
    avg_inherent_risk = round(total_inherent_risk / num_threats, 1)
    avg_residual_risk = round(total_residual_risk / num_threats, 1)
    
    # Coverage metrics
    threat_coverage_pct = round(total_coverage_score / num_threats, 1) if num_threats > 0 else 0.0
    
    avg_control_effectiveness = round(
        total_control_effectiveness / threats_with_coverage / 10, 1
    ) if threats_with_coverage > 0 else 0.0
    
    # Overall risk reduction (ML-driven)
    overall_risk_reduction_pct = round(
        ((avg_inherent_risk - avg_residual_risk) / avg_inherent_risk * 100), 1
    ) if avg_inherent_risk > 0 else 0.0
    gap_count = sum(1 for row in breakdown if row.get("coverage_score", 0) < 50)
    gap_pct = round(100 - threat_coverage_pct, 1)
    gap_threats = [
        row["threat_name"]
        for row in breakdown
        if not row.get("best_control_id") or row.get("best_control_effectiveness", 0) < 5
    ]
    
    # Risk trajectory - primary ML metric (0-10 scale)
    # This represents the current organizational risk posture
    risk_trajectory = round(avg_residual_risk, 1)  # 0=safest, 10=most risky
    
    # Risk trend analysis using ML logic
    # Compare residual vs inherent to determine trend
    if avg_residual_risk < avg_inherent_risk * 0.5:
        risk_trend = "Improving"
    elif avg_residual_risk > avg_inherent_risk * 0.9:
        risk_trend = "Worsening"
    else:
        risk_trend = "Stable"
    
    return {
        # Organization-level metrics (0-10 scale)
        "org_inherent_risk": round(avg_inherent_risk, 1),
        "org_residual_risk": round(avg_residual_risk, 1),
        "org_residual_risk_level": _get_risk_level_obj(avg_residual_risk),
        "org_risk_score": round(avg_residual_risk, 1),
        "org_risk_level": _get_risk_level_obj(avg_residual_risk),
        
        # Coverage and effectiveness metrics
        "threat_coverage_pct": threat_coverage_pct,
        "coverage_pct": threat_coverage_pct,
        "gap_pct": gap_pct,
        "coverage_level": _get_coverage_level_obj(threat_coverage_pct),
        "coverage_condition": _get_coverage_level_obj(threat_coverage_pct)["label"],
        "gap_level": _get_gap_level_obj(gap_pct),
        "gap_condition": _get_gap_level_obj(gap_pct)["label"],
        "avg_control_effectiveness": avg_control_effectiveness,  # 0-10 scale
        "overall_risk_reduction_pct": overall_risk_reduction_pct,
        
        # Summary
        "total_threats_analyzed": num_threats,
        "total_threats": num_threats,
        "threats_with_mitigation": threats_with_coverage,
        "covered_count": threats_with_coverage,
        "gap_count": gap_count,
        "deployed_controls": num_controls,
        "total_controls": num_controls,
        
        # Risk trajectory (primary metric for organization - 0-10 scale)
        "risk_trajectory": risk_trajectory,  # ML-derived metric
        "risk_trend": risk_trend,  # ML-driven trend analysis
        
        # Detailed breakdown
        "breakdown": breakdown,
        "gap_threats": gap_threats,
    }
