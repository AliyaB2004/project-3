from sqlalchemy.orm import Session
from models.threat import Threat
from models.control import Control
import math

def get_risk_weight(threat: Threat) -> float:
    return round((threat.severity * threat.likelihood) / 10, 2)

def get_risk_level(weight: float) -> str:
    if weight >= 7: return "CRITICAL"
    if weight >= 5: return "HIGH"
    if weight >= 3: return "MEDIUM"
    return "LOW"

def weight_to_prob_1_5(weight: float) -> int:
    if weight >= 8: return 5
    if weight >= 6: return 4
    if weight >= 4: return 3
    if weight >= 2: return 2
    return 1

def get_controls_for_threat(threat_id: str, db: Session):
    controls = db.query(Control).all()
    mapped = [c for c in controls if threat_id in (c.mapped_threats or [])]
    return sorted(mapped, key=lambda c: c.effectiveness, reverse=True)

def get_threats_for_control(control_id: str, db: Session):
    control = db.query(Control).filter(Control.id == control_id).first()
    if not control or not control.mapped_threats:
        return []
    threat_ids = control.mapped_threats
    threats = db.query(Threat).filter(Threat.id.in_(threat_ids)).all()
    return sorted(threats, key=lambda t: t.severity * t.likelihood, reverse=True)

def get_residual_risk(threat: Threat, db: Session) -> float:
    controls = get_controls_for_threat(threat.id, db)
    max_eff = max((c.effectiveness for c in controls), default=0) / 100
    return threat.severity * threat.likelihood * (1 - max_eff)

def compute_safety_probability(threats: list, db: Session) -> float:
    if not threats: return 0
    residuals = [get_residual_risk(t, db) for t in threats]
    avg = sum(residuals) / len(residuals)
    return round(min(max((1 - avg / 100) * 100, 0), 100), 1)

def compute_company_risk_score(threats: list, db: Session) -> float:
    if not threats: return 0
    return round(sum(get_residual_risk(t, db) for t in threats) / len(threats), 1)

def get_trend_data(threats: list, db: Session) -> list:
    base = compute_company_risk_score(threats, db)
    months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    return [{
        "month": m,
        "raw_risk": round(min(100, max(10, base*1.4 + math.sin(i*0.8)*2 + i*0.3)), 1),
        "controlled_risk": round(min(100, max(5, base + math.sin(i*0.8)*0.6 - i*0.4)), 1)
    } for i, m in enumerate(months)]