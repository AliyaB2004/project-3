from sqlalchemy import Column, String, Integer, Text
from database import Base

class Threat(Base):
    __tablename__ = "threats"

    id            = Column(String,  primary_key=True, index=True)
    name          = Column(String,  nullable=False)
    category      = Column(String,  nullable=False)
    severity      = Column(Integer, nullable=False)   # 1-10
    likelihood    = Column(Integer, nullable=False)   # 1-10
    impact        = Column(Text,    nullable=False)   # sentence
    impact_rating = Column(Integer, nullable=False, default=3)  # 1-5