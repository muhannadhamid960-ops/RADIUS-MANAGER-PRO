"""RADIUS Manager Pro API starter."""
from datetime import datetime, timezone
from typing import Generator
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Integer, DateTime, Boolean
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./radius_manager.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase): pass
class Subscriber(Base):
    __tablename__ = "subscribers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(160))
    phone: Mapped[str] = mapped_column(String(32), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class SubscriberIn(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    full_name: str = Field(min_length=2, max_length=160)
    phone: str = Field(default="", max_length=32)
class SubscriberOut(SubscriberIn):
    id: int
    active: bool
    class Config: from_attributes = True

Base.metadata.create_all(bind=engine)
app = FastAPI(title="RADIUS Manager Pro API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET","POST","PATCH","DELETE"], allow_headers=["*"])

def db_session() -> Generator[Session, None, None]:
    db=SessionLocal()
    try: yield db
    finally: db.close()

@app.get("/api/health")
def health(): return {"status":"ok","service":"radius-manager-pro","version":"0.1.0"}
@app.get("/api/subscribers", response_model=list[SubscriberOut])
def list_subscribers(db: Session=Depends(db_session)):
    return db.query(Subscriber).order_by(Subscriber.id.desc()).limit(500).all()
@app.post("/api/subscribers", response_model=SubscriberOut, status_code=201)
def create_subscriber(payload: SubscriberIn, db: Session=Depends(db_session)):
    if db.query(Subscriber).filter_by(username=payload.username).first():
        raise HTTPException(409, "اسم المستخدم موجود مسبقاً")
    item=Subscriber(**payload.model_dump()); db.add(item); db.commit(); db.refresh(item)
    return item
@app.patch("/api/subscribers/{subscriber_id}/toggle", response_model=SubscriberOut)
def toggle_subscriber(subscriber_id: int, db: Session=Depends(db_session)):
    item=db.get(Subscriber, subscriber_id)
    if not item: raise HTTPException(404, "المشترك غير موجود")
    item.active=not item.active; db.commit(); db.refresh(item)
    return item
