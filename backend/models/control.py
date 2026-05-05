from sqlalchemy import Column, String, Integer, JSON
from database import Base

class Control(Base):
    __tablename__ = "controls"

    id             = Column(String,  primary_key=True, index=True)
    name           = Column(String,  nullable=False)
    category       = Column(String,  nullable=False)
    effectiveness  = Column(Integer, nullable=False)   # 1-100
    mapped_threats = Column(JSON,    nullable=False, default=list)