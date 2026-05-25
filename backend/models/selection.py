from sqlalchemy import Column, Integer, String, DateTime
from database import Base
from datetime import datetime

class SelectionRecord(Base):
    __tablename__ = "selection_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    threat_name = Column(String(255), nullable=False)
    control_name = Column(String(255), nullable=False)
    timestamp = Column(DateTime, nullable=False, default=datetime.utcnow)
