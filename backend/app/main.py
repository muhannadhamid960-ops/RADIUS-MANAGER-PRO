from datetime import datetime, timezone, date
from decimal import Decimal
from typing import Generator
import os
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import create_engine, String, Integer, DateTime, Boolean, Numeric, Date, ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

DATABASE_URL=os.getenv("DATABASE_URL","sqlite:///./radius_manager.db")
engine=create_engine(DATABASE_URL,pool_pre_ping=True,connect_args={"check_same_thread":False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal=sessionmaker(bind=engine,autoflush=False,autocommit=False)

class Base(DeclarativeBase): pass

class Subscriber(Base):
    __tablename__="subscribers"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    username:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    full_name:Mapped[str]=mapped_column(String(160))
    phone:Mapped[str]=mapped_column(String(32),default="")
    active:Mapped[bool]=mapped_column(Boolean,default=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class Plan(Base):
    __tablename__="plans"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    name:Mapped[str]=mapped_column(String(120),unique=True,index=True)
    download_mbps:Mapped[int]=mapped_column(Integer)
    upload_mbps:Mapped[int]=mapped_column(Integer)
    validity_days:Mapped[int]=mapped_column(Integer)
    price:Mapped[Decimal]=mapped_column(Numeric(12,2))
    active:Mapped[bool]=mapped_column(Boolean,default=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class Subscription(Base):
    __tablename__="subscriptions"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    subscriber_id:Mapped[int]=mapped_column(ForeignKey("subscribers.id"),index=True)
    plan_id:Mapped[int]=mapped_column(ForeignKey("plans.id"),index=True)
    start_date:Mapped[date]=mapped_column(Date)
    end_date:Mapped[date]=mapped_column(Date)
    status:Mapped[str]=mapped_column(String(20),default="active",index=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class SubscriptionIn(BaseModel):
    subscriber_id:int=Field(gt=0)
    plan_id:int=Field(gt=0)
    start_date:date
    end_date:date

class SubscriptionOut(BaseModel):
    model_config=ConfigDict(from_attributes=True)
    id:int
    subscriber_id:int
    plan_id:int
    start_date:date
    end_date:date
    status:str

class SubscriberIn(BaseModel):
    username:str=Field(min_length=2,max_length=64)
    full_name:str=Field(min_length=2,max_length=160)
    phone:str=Field(default="",max_length=32)
class SubscriberOut(SubscriberIn):
    model_config=ConfigDict(from_attributes=True)
    id:int
    active:bool

class PlanIn(BaseModel):
    name:str=Field(min_length=2,max_length=120)
    download_mbps:int=Field(gt=0,le=100000)
    upload_mbps:int=Field(gt=0,le=100000)
    validity_days:int=Field(gt=0,le=3650)
    price:Decimal=Field(ge=0,le=999999999)
class PlanOut(PlanIn):
    model_config=ConfigDict(from_attributes=True)
    id:int
    active:bool

Base.metadata.create_all(bind=engine)
app=FastAPI(title="RADIUS Manager Pro API",version="0.2.0")

def db_session()->Generator[Session,None,None]:
    db=SessionLocal()
    try: yield db
    finally: db.close()

@app.get("/api/health")
def health():
    return {"status":"ok","service":"radius-manager-pro","version":"0.2.0"}

@app.get("/api/subscribers",response_model=list[SubscriberOut])
def list_subscribers(db:Session=Depends(db_session)):
    return db.query(Subscriber).order_by(Subscriber.id.desc()).limit(500).all()

@app.post("/api/subscribers",response_model=SubscriberOut,status_code=201)
def create_subscriber(payload:SubscriberIn,db:Session=Depends(db_session)):
    if db.query(Subscriber).filter_by(username=payload.username).first():
        raise HTTPException(409,"اسم المستخدم موجود مسبقاً")
    item=Subscriber(**payload.model_dump())
    db.add(item); db.commit(); db.refresh(item)
    return item

@app.patch("/api/subscribers/{subscriber_id}/toggle",response_model=SubscriberOut)
def toggle_subscriber(subscriber_id:int,db:Session=Depends(db_session)):
    item=db.get(Subscriber,subscriber_id)
    if not item: raise HTTPException(404,"المشترك غير موجود")
    item.active=not item.active; db.commit(); db.refresh(item)
    return item

@app.get("/api/plans",response_model=list[PlanOut])
def list_plans(db:Session=Depends(db_session)):
    return db.query(Plan).order_by(Plan.id.desc()).limit(500).all()

@app.post("/api/plans",response_model=PlanOut,status_code=201)
def create_plan(payload:PlanIn,db:Session=Depends(db_session)):
    if db.query(Plan).filter_by(name=payload.name).first():
        raise HTTPException(409,"اسم الباقة موجود مسبقاً")
    item=Plan(**payload.model_dump())
    db.add(item); db.commit(); db.refresh(item)
    return item

@app.get("/api/subscriptions",response_model=list[SubscriptionOut])
def list_subscriptions(db:Session=Depends(db_session)):
    return db.query(Subscription).order_by(Subscription.id.desc()).limit(500).all()

@app.post("/api/subscriptions",response_model=SubscriptionOut,status_code=201)
def create_subscription(payload:SubscriptionIn,db:Session=Depends(db_session)):
    subscriber=db.get(Subscriber,payload.subscriber_id)
    if not subscriber: raise HTTPException(404,"المشترك غير موجود")
    if not subscriber.active: raise HTTPException(409,"لا يمكن إنشاء اشتراك لمشترك موقوف")
    plan=db.get(Plan,payload.plan_id)
    if not plan: raise HTTPException(404,"الباقة غير موجودة")
    if not plan.active: raise HTTPException(409,"الباقة موقوفة")
    if payload.end_date < payload.start_date: raise HTTPException(422,"تاريخ الانتهاء يسبق تاريخ البداية")
    item=Subscription(**payload.model_dump(),status="active")
    db.add(item); db.commit(); db.refresh(item)
    return item

@app.patch("/api/subscriptions/{subscription_id}/cancel",response_model=SubscriptionOut)
def cancel_subscription(subscription_id:int,db:Session=Depends(db_session)):
    item=db.get(Subscription,subscription_id)
    if not item: raise HTTPException(404,"الاشتراك غير موجود")
    item.status="cancelled"; db.commit(); db.refresh(item)
    return item

@app.patch("/api/plans/{plan_id}/toggle",response_model=PlanOut)
def toggle_plan(plan_id:int,db:Session=Depends(db_session)):
    item=db.get(Plan,plan_id)
    if not item: raise HTTPException(404,"الباقة غير موجودة")
    item.active=not item.active; db.commit(); db.refresh(item)
    return item
