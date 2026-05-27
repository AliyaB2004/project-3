from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from dotenv import load_dotenv
import os
 
load_dotenv()
 
# MySQL connection URL
# Format: mysql+pymysql://username:password@host:port/database
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "mysql+pymysql://root:Aliyabh2004@localhost:3306/security_model"
)
 
engine = create_engine(
    DATABASE_URL,
    echo=False,
    pool_pre_ping=True,          # test connection before use
    pool_recycle=3600,           # recycle connections every hour
    connect_args={
        "connect_timeout": 10    # timeout after 10 seconds
    }
)
 
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
 
 
class Base(DeclarativeBase):
    pass
 
 
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
 
 
def test_connection():
    """Test if database connection works. Call on startup."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        print("MySQL connection successful.")
        return True
    except Exception as e:
        print(f"MySQL connection FAILED: {e}")
        print("Check your DATABASE_URL in backend/.env file")
        return False