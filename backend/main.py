from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func
from database import engine, SessionLocal, Base
import models.threat   # registers table
import models.control  # registers table
import models.selection  # registers table for selection history
from models.threat import Threat
from models.control import Control
from routers import threats, controls, analysis, ml, recommend, selections
from services.seed_data import seed_database
from services.ml_engine import models_exist, train_all

# ── create tables ──────────────────────────────────────────────────
Base.metadata.create_all(bind=engine)

# ── seed + train on first run ──────────────────────────────────────
db = SessionLocal()
try:
    seed_database(db)
    if not models_exist():
        print("First run — training ML models...")
        train_all(db)
    else:
        print("ML models already exist — skipping training.")
finally:
    db.close()

# ── app ────────────────────────────────────────────────────────────
app = FastAPI(title="CyberGuard Risk Engine v2", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(threats.router,  prefix="/api/threats",  tags=["threats"])
app.include_router(controls.router, prefix="/api/controls", tags=["controls"])
app.include_router(analysis.router, prefix="/api/analysis", tags=["analysis"])
app.include_router(ml.router,       prefix="/api/ml",       tags=["ml"])
app.include_router(recommend.router, prefix="/api/recommend", tags=["recommend"])
app.include_router(selections.router, prefix="/api/selections", tags=["selections"])

@app.get("/")
def root():
    return {"message": "CyberGuard Risk Engine v2 running", "docs": "/docs"}

@app.get("/api/stats")
def get_stats():
    db = SessionLocal()
    try:
        threats = db.query(Threat).all()
        controls = db.query(Control).all()
        threat_categories = db.query(func.distinct(Threat.category)).count()
        control_categories = db.query(func.distinct(Control.category)).count()
        
        critical = sum(1 for t in threats if t.severity >= 8)
        high = sum(1 for t in threats if 6 <= t.severity < 8)
        medium = sum(1 for t in threats if 4 <= t.severity < 6)
        avg_severity = sum(t.severity for t in threats) / len(threats) if threats else 0
        
        return {
            "threats": {
                "total": len(threats),
                "categories": threat_categories,
                "critical": critical,
                "high": high,
                "medium": medium,
                "avg_severity": round(avg_severity, 1)
            },
            "controls": {
                "total": len(controls),
                "categories": control_categories
            }
        }
    finally:
        db.close()

@app.get("/api/categories/threats")
def get_threat_categories():
    db = SessionLocal()
    try:
        categories = db.query(func.distinct(Threat.category)).all()
        return {
            "categories": [c[0] for c in categories if c[0]]
        }
    finally:
        db.close()

@app.get("/api/categories/controls")
def get_control_categories():
    db = SessionLocal()
    try:
        categories = db.query(func.distinct(Control.category)).all()
        return {
            "categories": [c[0] for c in categories if c[0]]
        }
    finally:
        db.close()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)