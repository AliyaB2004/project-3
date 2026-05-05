import json, os
from sqlalchemy.orm import Session
from models.threat import Threat
from models.control import Control

SEED_DIR = os.path.join(os.path.dirname(__file__), "..", "seed")

def seed_database(db: Session):
    if db.query(Threat).count() > 0:
        print("DB already seeded — skipping.")
        return
    print("Seeding threats...")
    with open(os.path.join(SEED_DIR, "threats.json")) as f:
        for t in json.load(f):
            db.add(Threat(**t))
    print("Seeding controls...")
    with open(os.path.join(SEED_DIR, "controls.json")) as f:
        for c in json.load(f):
            db.add(Control(**c))
    db.commit()
    tc = db.query(Threat).count()
    cc = db.query(Control).count()
    print(f"Seeded {tc} threats and {cc} controls successfully.")