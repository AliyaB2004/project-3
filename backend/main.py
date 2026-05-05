from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from database import engine, SessionLocal, Base
import models.threat   # registers table
import models.control  # registers table
from routers import threats, controls, analysis, ml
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

@app.get("/")
def root():
    return {"message": "CyberGuard Risk Engine v2 running", "docs": "/docs"}