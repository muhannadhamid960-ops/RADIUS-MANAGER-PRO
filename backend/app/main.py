from datetime import datetime, timezone, date, timedelta
from decimal import Decimal
from typing import Generator
import os
import base64
import hashlib
import hmac
import ipaddress
import asyncio
import shutil
import re
import json
import tempfile
import subprocess
import socket
import secrets
from urllib.parse import quote
import httpx
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import create_engine, String, Integer, BigInteger, DateTime, Boolean, Numeric, Date, ForeignKey, UniqueConstraint, text, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from .security import verify_password, issue_token, decode_token, hash_password
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization
from .vpn_provisioning import VpnProvisioningService
from .routeros_api import RouterOSAPI, RouterOSAPIError

DATABASE_URL=os.getenv("DATABASE_URL","sqlite:///./radius_manager.db")
engine=create_engine(DATABASE_URL,pool_pre_ping=True,connect_args={"check_same_thread":False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal=sessionmaker(bind=engine,autoflush=False,autocommit=False)
RADIUS_DATABASE_URL=os.getenv("RADIUS_DATABASE_URL","")
radius_engine=create_engine(RADIUS_DATABASE_URL,pool_pre_ping=True) if RADIUS_DATABASE_URL else None

def _radius_coa_port():
    raw=os.getenv("RADIUS_COA_PORT","3799").strip()
    try:
        port=int(raw)
    except (TypeError,ValueError):
        raise HTTPException(503,"إعداد RADIUS_COA_PORT غير صالح؛ يجب أن يكون منفذ UDP بين 1 و65535")
    if not 1 <= port <= 65535:
        raise HTTPException(503,"إعداد RADIUS_COA_PORT غير صالح؛ يجب أن يكون منفذ UDP بين 1 و65535")
    return port


class Base(DeclarativeBase): pass

class LoginAttempt(Base):
    __tablename__="login_attempts"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    attempt_key:Mapped[str]=mapped_column(String(64),index=True)
    attempted_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),index=True)

class StaffUser(Base):
    __tablename__="staff_users"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    username:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    full_name:Mapped[str]=mapped_column(String(160))
    password_hash:Mapped[str]=mapped_column(String(512))
    role:Mapped[str]=mapped_column(String(24),default="viewer")
    active:Mapped[bool]=mapped_column(Boolean,default=True)
    vpn_protocol:Mapped[str|None]=mapped_column(String(20),nullable=True)
    vpn_ip:Mapped[str|None]=mapped_column(String(15),nullable=True,unique=True,index=True)
    wg_public_key:Mapped[str]=mapped_column(String(128),default="")
    encrypted_wg_private_key:Mapped[str]=mapped_column(String(4096),default="")
    vpn_username:Mapped[str]=mapped_column(String(64),default="")
    encrypted_vpn_password:Mapped[str]=mapped_column(String(4096),default="")
    remote_api_port:Mapped[int|None]=mapped_column(Integer,nullable=True,unique=True)
    remote_winbox_port:Mapped[int|None]=mapped_column(Integer,nullable=True,unique=True)
    remote_forward_active:Mapped[bool]=mapped_column(Boolean,default=False)
    remote_access_cidr:Mapped[str]=mapped_column(String(64),default="")
    connection_status:Mapped[str]=mapped_column(String(20),default="pending",index=True)
    last_seen_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class AuditEvent(Base):
    __tablename__="audit_events"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    actor:Mapped[str]=mapped_column(String(64),index=True)
    action:Mapped[str]=mapped_column(String(80),index=True)
    target:Mapped[str]=mapped_column(String(160),default="")
    details:Mapped[str]=mapped_column(String(500),default="")
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),index=True)

class Subscriber(Base):
    __tablename__="subscribers"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    username:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    full_name:Mapped[str]=mapped_column(String(160))
    phone:Mapped[str]=mapped_column(String(32),default="")
    calling_station_id:Mapped[str]=mapped_column(String(32),default="")
    framed_ip_address:Mapped[str]=mapped_column(String(45),default="")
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
    daily_quota_bytes:Mapped[int]=mapped_column(BigInteger,default=0,server_default="0")
    monthly_quota_bytes:Mapped[int]=mapped_column(BigInteger,default=0,server_default="0")
    fup_download_mbps:Mapped[int]=mapped_column(Integer,default=0,server_default="0")
    fup_upload_mbps:Mapped[int]=mapped_column(Integer,default=0,server_default="0")
    mikrotik_address_list:Mapped[str]=mapped_column(String(64),default="")
    framed_pool:Mapped[str]=mapped_column(String(64),default="")
    idle_timeout:Mapped[int]=mapped_column(Integer,default=0,server_default="0")
    session_timeout:Mapped[int]=mapped_column(Integer,default=0,server_default="0")
    mikrotik_recv_limit_bytes:Mapped[int]=mapped_column(BigInteger,default=0,server_default="0")
    mikrotik_xmit_limit_bytes:Mapped[int]=mapped_column(BigInteger,default=0,server_default="0")
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class Subscription(Base):
    __tablename__="subscriptions"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    subscriber_id:Mapped[int]=mapped_column(ForeignKey("subscribers.id"),index=True)
    plan_id:Mapped[int]=mapped_column(ForeignKey("plans.id"),index=True)
    start_date:Mapped[date]=mapped_column(Date)
    end_date:Mapped[date]=mapped_column(Date)
    status:Mapped[str]=mapped_column(String(20),default="active",index=True)
    fup_applied:Mapped[bool]=mapped_column(Boolean,default=False,server_default="0")
    fup_updated_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    radius_enforced_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    disconnect_sent_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class Invoice(Base):
    __tablename__="invoices"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    subscription_id:Mapped[int]=mapped_column(ForeignKey("subscriptions.id"),unique=True,index=True)
    invoice_number:Mapped[str]=mapped_column(String(40),unique=True,index=True)
    amount:Mapped[Decimal]=mapped_column(Numeric(12,2))
    currency:Mapped[str]=mapped_column(String(3),default="IQD")
    issue_date:Mapped[date]=mapped_column(Date)
    due_date:Mapped[date]=mapped_column(Date)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class MikrotikRouter(Base):
    __tablename__="mikrotik_routers"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    name:Mapped[str]=mapped_column(String(120))
    address:Mapped[str]=mapped_column(String(255),unique=True,index=True)
    port:Mapped[int]=mapped_column(Integer,default=443)
    username:Mapped[str]=mapped_column(String(64))
    encrypted_password:Mapped[str]=mapped_column(String(1024))
    active:Mapped[bool]=mapped_column(Boolean,default=True)
    vpn_protocol:Mapped[str|None]=mapped_column(String(20),nullable=True)
    vpn_ip:Mapped[str|None]=mapped_column(String(15),nullable=True,unique=True,index=True)
    wg_public_key:Mapped[str]=mapped_column(String(128),default="")
    encrypted_wg_private_key:Mapped[str]=mapped_column(String(4096),default="")
    vpn_username:Mapped[str]=mapped_column(String(64),default="")
    encrypted_vpn_password:Mapped[str]=mapped_column(String(4096),default="")
    remote_api_port:Mapped[int|None]=mapped_column(Integer,nullable=True,unique=True)
    remote_winbox_port:Mapped[int|None]=mapped_column(Integer,nullable=True,unique=True)
    remote_forward_active:Mapped[bool]=mapped_column(Boolean,default=False)
    remote_winbox_enabled:Mapped[bool]=mapped_column(Boolean,default=True)
    remote_access_cidr:Mapped[str]=mapped_column(String(64),default="")
    connection_status:Mapped[str]=mapped_column(String(20),default="pending",index=True)
    last_seen_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class VPNProfile(Base):
    __tablename__="vpn_profiles"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    router_id:Mapped[int]=mapped_column(ForeignKey("mikrotik_routers.id"),index=True)
    name:Mapped[str]=mapped_column(String(120))
    protocol:Mapped[str]=mapped_column(String(20),index=True)
    endpoint:Mapped[str]=mapped_column(String(255))
    endpoint_port:Mapped[int]=mapped_column(Integer)
    interface_address:Mapped[str]=mapped_column(String(64),default="")
    allowed_addresses:Mapped[str]=mapped_column(String(255),default="")
    server_public_key:Mapped[str]=mapped_column(String(128),default="")
    encrypted_credentials:Mapped[str]=mapped_column(String(4096))
    status:Mapped[str]=mapped_column(String(20),default="draft",index=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class VPNClient(Base):
    __tablename__="vpn_clients"
    __table_args__=(UniqueConstraint("protocol","tunnel_ip",name="uq_vpn_clients_protocol_tunnel_ip"),)
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    router_id:Mapped[int]=mapped_column(ForeignKey("mikrotik_routers.id"),index=True)
    name:Mapped[str]=mapped_column(String(120))
    protocol:Mapped[str]=mapped_column(String(20),index=True)
    client_type:Mapped[str]=mapped_column(String(20),default="managed_nas",index=True)
    tunnel_ip:Mapped[str]=mapped_column(String(45))
    endpoint:Mapped[str]=mapped_column(String(255))
    endpoint_port:Mapped[int]=mapped_column(Integer)
    server_public_key:Mapped[str]=mapped_column(String(128),default="")
    client_public_key:Mapped[str]=mapped_column(String(128),default="")
    encrypted_credentials:Mapped[str]=mapped_column(String(4096))
    status:Mapped[str]=mapped_column(String(20),default="pending",index=True)
    rx_bytes:Mapped[int]=mapped_column(BigInteger,default=0)
    tx_bytes:Mapped[int]=mapped_column(BigInteger,default=0)
    last_handshake_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class VPNServerSetting(Base):
    __tablename__="vpn_server_settings"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    protocol:Mapped[str]=mapped_column(String(20),unique=True,index=True)
    endpoint:Mapped[str]=mapped_column(String(255),default="")
    listen_port:Mapped[int]=mapped_column(Integer)
    server_interface:Mapped[str]=mapped_column(String(64))
    client_pool:Mapped[str]=mapped_column(String(64))
    dns_servers:Mapped[str]=mapped_column(String(128),default="1.1.1.1,8.8.8.8")
    mtu:Mapped[int]=mapped_column(Integer,default=1420)
    domain:Mapped[str]=mapped_column(String(255),default="")
    certificate_path:Mapped[str]=mapped_column(String(512),default="")
    certificate_key_path:Mapped[str]=mapped_column(String(512),default="")
    public_key:Mapped[str]=mapped_column(String(128),default="")
    encrypted_private_key:Mapped[str]=mapped_column(String(4096),default="")
    encrypted_secret:Mapped[str]=mapped_column(String(4096),default="")
    updated_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),onupdate=lambda:datetime.now(timezone.utc))

class SubscriberCredential(Base):
    __tablename__="subscriber_credentials"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    subscriber_id:Mapped[int]=mapped_column(ForeignKey("subscribers.id"),unique=True,index=True)
    encrypted_password:Mapped[str]=mapped_column(String(512))
    updated_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),onupdate=lambda:datetime.now(timezone.utc))

class Payment(Base):
    __tablename__="payments"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    invoice_id:Mapped[int]=mapped_column(ForeignKey("invoices.id"),index=True)
    amount:Mapped[Decimal]=mapped_column(Numeric(12,2))
    method:Mapped[str]=mapped_column(String(30),default="cash")
    reference:Mapped[str]=mapped_column(String(120),default="")
    paid_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class PortalAccessCredential(Base):
    __tablename__="subscriber_portal_credentials"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    subscriber_id:Mapped[int]=mapped_column(ForeignKey("subscribers.id"),unique=True,index=True)
    password_hash:Mapped[str]=mapped_column(String(512))
    updated_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),onupdate=lambda:datetime.now(timezone.utc))

class PortalRenewalRequest(Base):
    __tablename__="portal_renewal_requests"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    subscriber_id:Mapped[int]=mapped_column(ForeignKey("subscribers.id"),index=True)
    note:Mapped[str]=mapped_column(String(300),default="")
    status:Mapped[str]=mapped_column(String(20),default="pending",index=True)
    requested_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),index=True)
    handled_by:Mapped[str]=mapped_column(String(64),default="")
    handled_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)

class Notification(Base):
    __tablename__="notifications"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    recipient_role:Mapped[str]=mapped_column(String(20),index=True)
    notification_type:Mapped[str]=mapped_column(String(40),index=True)
    title:Mapped[str]=mapped_column(String(160))
    message:Mapped[str]=mapped_column(String(500))
    target:Mapped[str]=mapped_column(String(160),default="")
    dedupe_key:Mapped[str]=mapped_column(String(180),unique=True,index=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),index=True)
    read_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)

class Expense(Base):
    __tablename__="expenses"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    category:Mapped[str]=mapped_column(String(80),index=True)
    description:Mapped[str]=mapped_column(String(240),default="")
    amount:Mapped[Decimal]=mapped_column(Numeric(12,2))
    method:Mapped[str]=mapped_column(String(30),default="cash")
    reference:Mapped[str]=mapped_column(String(120),default="")
    expense_date:Mapped[date]=mapped_column(Date,index=True)
    created_by:Mapped[str]=mapped_column(String(64))
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class PaymentReceipt(Base):
    __tablename__="payment_receipts"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    payment_id:Mapped[int]=mapped_column(ForeignKey("payments.id"),unique=True,index=True)
    receipt_number:Mapped[str]=mapped_column(String(40),unique=True,index=True)
    issued_by:Mapped[str]=mapped_column(String(64))
    issued_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class Reseller(Base):
    __tablename__="resellers"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    name:Mapped[str]=mapped_column(String(120),unique=True,index=True)
    parent_reseller_id:Mapped[int|None]=mapped_column(ForeignKey("resellers.id"),nullable=True,index=True)
    commission_percent:Mapped[Decimal]=mapped_column(Numeric(5,2),default=Decimal("0"))
    wallet_balance:Mapped[Decimal]=mapped_column(Numeric(12,2),default=Decimal("0"))
    active:Mapped[bool]=mapped_column(Boolean,default=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class ResellerLedger(Base):
    __tablename__="reseller_ledger"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    reseller_id:Mapped[int]=mapped_column(ForeignKey("resellers.id"),index=True)
    entry_type:Mapped[str]=mapped_column(String(24))
    amount:Mapped[Decimal]=mapped_column(Numeric(12,2))
    balance_after:Mapped[Decimal]=mapped_column(Numeric(12,2))
    reference_type:Mapped[str]=mapped_column(String(32),default="")
    reference_id:Mapped[int|None]=mapped_column(Integer,nullable=True)
    note:Mapped[str]=mapped_column(String(300),default="")
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc),index=True)

class PrepaidVoucher(Base):
    __tablename__="prepaid_vouchers"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    code_hash:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    code_last4:Mapped[str]=mapped_column(String(4))
    plan_id:Mapped[int]=mapped_column(ForeignKey("plans.id"),index=True)
    reseller_id:Mapped[int|None]=mapped_column(ForeignKey("resellers.id"),nullable=True,index=True)
    expires_at:Mapped[datetime]=mapped_column(DateTime,index=True)
    redeemed_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    subscriber_id:Mapped[int|None]=mapped_column(ForeignKey("subscribers.id"),nullable=True)
    subscription_id:Mapped[int|None]=mapped_column(ForeignKey("subscriptions.id"),nullable=True)
    radius_synced_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class RadiusUsageSession(Base):
    __tablename__="radius_usage_sessions"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    session_key:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    username:Mapped[str]=mapped_column(String(64),index=True)
    nasipaddress:Mapped[str]=mapped_column(String(45))
    acctsessionid:Mapped[str]=mapped_column(String(128))
    last_input_bytes:Mapped[int]=mapped_column(BigInteger,default=0)
    last_output_bytes:Mapped[int]=mapped_column(BigInteger,default=0)
    last_sampled_at:Mapped[datetime]=mapped_column(DateTime,index=True)

class RadiusUsageSample(Base):
    __tablename__="radius_usage_samples"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    session_key:Mapped[str]=mapped_column(String(64),index=True)
    username:Mapped[str]=mapped_column(String(64),index=True)
    sampled_at:Mapped[datetime]=mapped_column(DateTime,index=True)
    daily_bytes:Mapped[int]=mapped_column(BigInteger,default=0)
    monthly_bytes:Mapped[int]=mapped_column(BigInteger,default=0)

class CashClosing(Base):
    __tablename__="cash_closings"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    closing_date:Mapped[date]=mapped_column(Date,unique=True,index=True)
    cash_received:Mapped[Decimal]=mapped_column(Numeric(12,2))
    cash_expenses:Mapped[Decimal]=mapped_column(Numeric(12,2))
    expected_cash:Mapped[Decimal]=mapped_column(Numeric(12,2))
    counted_cash:Mapped[Decimal]=mapped_column(Numeric(12,2))
    difference:Mapped[Decimal]=mapped_column(Numeric(12,2))
    note:Mapped[str]=mapped_column(String(300),default="")
    created_by:Mapped[str]=mapped_column(String(64))
    created_at:Mapped[datetime]=mapped_column(DateTime,default=lambda:datetime.now(timezone.utc))

class CashboxMutex(Base):
    __tablename__="cashbox_mutex"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)

class ExpenseIn(BaseModel):
    category:str=Field(min_length=2,max_length=80)
    description:str=Field(default="",max_length=240)
    amount:Decimal=Field(gt=0,le=999999999)
    method:str=Field(default="cash",pattern="^(cash|bank|wallet|other)$")
    reference:str=Field(default="",max_length=120)
    expense_date:date

class CashClosingIn(BaseModel):
    closing_date:date
    counted_cash:Decimal=Field(ge=0,le=999999999)
    note:str=Field(default="",max_length=300)

class PaymentIn(BaseModel):
    amount:Decimal=Field(gt=0,le=999999999)
    method:str=Field(default="cash",pattern="^(cash|bank|wallet|other)$")
    reference:str=Field(default="",max_length=120)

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
    fup_applied:bool=False

class PortalLoginIn(BaseModel):
    username:str=Field(min_length=2,max_length=64)
    password:str=Field(min_length=1,max_length=128)
class PortalAccessIn(BaseModel):
    password:str=Field(min_length=12,max_length=128)
class PortalRenewalIn(BaseModel):
    note:str=Field(default="",max_length=300)
class PortalRenewalStatusIn(BaseModel):
    status:str=Field(pattern="^(approved|rejected)$")

class SubscriberIn(BaseModel):
    username:str=Field(min_length=2,max_length=64)
    full_name:str=Field(min_length=2,max_length=160)
    phone:str=Field(default="",max_length=32)
    calling_station_id:str=Field(default="",max_length=32)
    framed_ip_address:str=Field(default="",max_length=45)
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
    daily_quota_bytes:int=Field(default=0,ge=0,le=10**15)
    monthly_quota_bytes:int=Field(default=0,ge=0,le=10**15)
    fup_download_mbps:int=Field(default=0,ge=0,le=100000)
    fup_upload_mbps:int=Field(default=0,ge=0,le=100000)
    mikrotik_address_list:str=Field(default="",max_length=64,pattern="^[A-Za-z0-9_.-]*$")
    framed_pool:str=Field(default="",max_length=64,pattern="^[A-Za-z0-9_.-]*$")
    idle_timeout:int=Field(default=0,ge=0,le=604800)
    session_timeout:int=Field(default=0,ge=0,le=604800)
    mikrotik_recv_limit_bytes:int=Field(default=0,ge=0,le=10**15)
    mikrotik_xmit_limit_bytes:int=Field(default=0,ge=0,le=10**15)
class PlanOut(PlanIn):
    model_config=ConfigDict(from_attributes=True)
    id:int
    active:bool

class ResellerIn(BaseModel):
    name:str=Field(min_length=2,max_length=120)
    parent_reseller_id:int|None=None
    commission_percent:Decimal=Field(default=Decimal("0"),ge=0,le=100)

class WalletCreditIn(BaseModel):
    amount:Decimal=Field(gt=0,le=999999999)
    note:str=Field(default="",max_length=300)

class VoucherBatchIn(BaseModel):
    plan_id:int=Field(gt=0)
    quantity:int=Field(ge=1,le=500)
    reseller_id:int|None=None
    expires_in_days:int=Field(default=365,ge=1,le=3650)

class VoucherRedeemIn(BaseModel):
    code:str=Field(min_length=24,max_length=24,pattern="^[A-Fa-f0-9]{24}$")
    username:str=Field(min_length=2,max_length=64,pattern="^[A-Za-z0-9_.@-]+$")
    full_name:str=Field(min_length=2,max_length=160)
    phone:str=Field(default="",max_length=32)

class ResellerRenewalIn(BaseModel):
    plan_id:int|None=Field(default=None,gt=0)
    reference:str=Field(default="",max_length=120)

app=FastAPI(title="RADIUS Manager Pro API",version="0.3.0",docs_url=None,redoc_url=None,openapi_url=None)

class RouterIn(BaseModel):
    name:str=Field(min_length=2,max_length=120)
    address:str=Field(min_length=3,max_length=255)
    port:int=Field(default=443,ge=1,le=65535)
    username:str=Field(min_length=2,max_length=64)
    password:str=Field(min_length=8,max_length=128)

class RemoteVPNProvisionIn(BaseModel):
    protocol:str=Field(pattern="^(wireguard|l2tp|sstp)$")
    client_type:str=Field(default="managed_nas",pattern="^(managed_nas|monitor_only)$")

class RemotePortForwardIn(BaseModel):
    action:str=Field(pattern="^(activate|deactivate)$")
    source_cidr:str=Field(default="",max_length=64)
    winbox_enabled:bool=True


class VPNProfileIn(BaseModel):
    router_id:int=Field(gt=0)
    name:str=Field(min_length=2,max_length=120)
    protocol:str=Field(pattern="^(wireguard|l2tp|sstp)$")
    endpoint:str=Field(min_length=3,max_length=255)
    endpoint_port:int=Field(default=51820,ge=1,le=65535)
    interface_address:str=Field(default="",max_length=64)
    allowed_addresses:str=Field(default="0.0.0.0/0",max_length=255)
    server_public_key:str=Field(default="",max_length=128)
    username:str=Field(default="",max_length=64,pattern="^[A-Za-z0-9_.@-]{2,64}$")
    password:str=Field(default="",max_length=128)
    ipsec_secret:str=Field(default="",max_length=128)

class VPNClientIn(BaseModel):
    router_id:int=Field(gt=0)
    name:str=Field(min_length=2,max_length=120)
    protocol:str=Field(pattern="^(wireguard|l2tp|sstp)$")
    client_type:str=Field(default="managed_nas",pattern="^(managed_nas|monitor_only)$")
    tunnel_ip:str=Field(min_length=7,max_length=45)
    endpoint:str=Field(min_length=3,max_length=255)
    endpoint_port:int=Field(ge=1,le=65535)
    server_public_key:str=Field(default="",max_length=128)
    username:str=Field(default="",max_length=64,pattern="^[A-Za-z0-9_.@-]{2,64}$")
    password:str=Field(default="",max_length=128)
    ipsec_secret:str=Field(default="",max_length=128)

class VPNServerSettingIn(BaseModel):
    protocol:str=Field(pattern="^(wireguard|l2tp|sstp)$")
    endpoint:str=Field(default="",max_length=255)
    listen_port:int=Field(ge=1,le=65535)
    server_interface:str=Field(min_length=9,max_length=64)
    client_pool:str=Field(min_length=9,max_length=64)
    dns_servers:str=Field(default="1.1.1.1,8.8.8.8",max_length=128)
    mtu:int=Field(default=1420,ge=576,le=9000)
    domain:str=Field(default="",max_length=255)
    certificate_path:str=Field(default="",max_length=512)
    certificate_key_path:str=Field(default="",max_length=512)
    shared_secret:str=Field(default="",max_length=128)

class NASIn(BaseModel):
    ip_address:str=Field(min_length=3,max_length=45)
    shortname:str=Field(min_length=2,max_length=32)
    secret:str=Field(min_length=16,max_length=128)
    vendor:str=Field(default="other",pattern="^(mikrotik|cisco|huawei|ubiquiti|other)$")

class RadiusCredentialIn(BaseModel):
    password:str=Field(min_length=8,max_length=128)

class StaffIn(BaseModel):
    username:str=Field(min_length=3,max_length=64,pattern="^[A-Za-z0-9_.-]+$")
    full_name:str=Field(min_length=2,max_length=160)
    password:str=Field(min_length=12,max_length=128)
    role:str=Field(pattern="^(network|finance|support|viewer)$")

class StaffPasswordIn(BaseModel):
    password:str=Field(min_length=12,max_length=128)

class StaffOut(BaseModel):
    id:int
    username:str
    full_name:str
    role:str
    active:bool
    created_at:datetime

class LoginIn(BaseModel):
    username:str=Field(min_length=2,max_length=64)
    password:str=Field(min_length=1,max_length=256)

LOGIN_WINDOW=timedelta(minutes=15)
LOGIN_MAX_FAILURES=5

def _login_attempt_key(request:Request,username:str)->str:
    # Use the direct TCP peer address; do not trust spoofable X-Forwarded-For headers.
    peer=request.client.host if request.client else "unknown"
    value=f"{peer}|{username.strip().casefold()}"
    return hashlib.sha256(value.encode()).hexdigest()

def _check_login_throttle(db:Session,request:Request,username:str)->str:
    key=_login_attempt_key(request,username)
    cutoff=datetime.now(timezone.utc)-LOGIN_WINDOW
    failures=db.query(LoginAttempt).filter(
        LoginAttempt.attempt_key==key,
        LoginAttempt.attempted_at>=cutoff,
    ).count()
    if failures>=LOGIN_MAX_FAILURES:
        raise HTTPException(429,"تم تجاوز عدد محاولات الدخول؛ حاول بعد 15 دقيقة",headers={"Retry-After":"900"})
    return key

def _record_login_failure(db:Session,key:str):
    db.add(LoginAttempt(attempt_key=key,attempted_at=datetime.now(timezone.utc)))
    db.commit()

def _clear_login_failures(db:Session,key:str):
    db.query(LoginAttempt).filter_by(attempt_key=key).delete(synchronize_session=False)
    # Opportunistically prune old rows to keep the table bounded.
    db.query(LoginAttempt).filter(LoginAttempt.attempted_at<datetime.now(timezone.utc)-timedelta(days=2)).delete(synchronize_session=False)
    db.commit()

@app.post("/api/login")
def login(payload:LoginIn,request:Request):
    db=SessionLocal()
    try:
        key=_check_login_throttle(db,request,payload.username)
        expected_user=os.getenv("ADMIN_USERNAME","admin")
        password_hash=os.getenv("ADMIN_PASSWORD_HASH","")
        if payload.username == expected_user and password_hash and verify_password(payload.password,password_hash):
            role="admin"
        else:
            staff=db.query(StaffUser).filter_by(username=payload.username,active=True).first()
            if staff is None or not verify_password(payload.password,staff.password_hash):
                _record_login_failure(db,key)
                raise HTTPException(401,"اسم المستخدم أو كلمة المرور غير صحيحة")
            role=staff.role
        _clear_login_failures(db,key)
        return {"access_token":issue_token(payload.username,role),"token_type":"bearer","expires_in":28800,"role":role}
    finally:
        db.close()

@app.middleware("http")
async def protect_api(request:Request,call_next):
    path=request.url.path
    if path.startswith("/api/") and path not in {"/api/health","/api/login","/api/portal/login"}:
        auth=request.headers.get("authorization","")
        token=auth[7:] if auth.lower().startswith("bearer ") else ""
        claims=decode_token(token)
        if not claims:
            return JSONResponse(status_code=401,content={"detail":"يلزم تسجيل الدخول للمتابعة"})
        role=claims.get("role") or ("admin" if claims.get("sub")==os.getenv("ADMIN_USERNAME","admin") else "viewer")
        if role=="subscriber":
            if not path.startswith("/api/portal/"):
                return JSONResponse(status_code=403,content={"detail":"بوابة المشتركين لا تسمح بالوصول إلى هذا المورد"})
            db=SessionLocal()
            try:
                subscriber=db.query(Subscriber).filter_by(username=claims.get("sub"),active=True).first()
                access=db.query(PortalAccessCredential).filter_by(subscriber_id=subscriber.id).first() if subscriber else None
                if subscriber is None or access is None:
                    return JSONResponse(status_code=401,content={"detail":"تم إيقاف حساب البوابة؛ راجع مزود الخدمة"})
            finally:
                db.close()
        elif role!="admin":
            # Re-check the account on every request so disabled users and changed roles
            # lose access immediately instead of retaining an 8-hour stale JWT.
            db=SessionLocal()
            try:
                staff=db.query(StaffUser).filter_by(username=claims.get("sub"),active=True).first()
                if staff is None or staff.role!=role:
                    return JSONResponse(status_code=401,content={"detail":"تم إيقاف الحساب أو تغيير صلاحياته؛ سجّل الدخول مجدداً"})
            finally:
                db.close()
            if (path.startswith("/api/reports") or path.startswith("/api/invoices") or path.startswith("/api/expenses") or path.startswith("/api/debts") or path.startswith("/api/receipts") or path.startswith("/api/cashbox")) and role!="finance":
                return JSONResponse(status_code=403,content={"detail":"التقارير المالية متاحة للمدير والمالية فقط"})
            if path.startswith("/api/staff") or path.startswith("/api/audit"):
                return JSONResponse(status_code=403,content={"detail":"هذه العملية متاحة للمدير فقط"})
            if request.method not in {"GET","HEAD","OPTIONS"}:
                allowed={
                    "network":("/api/routers","/api/nas","/api/radius","/api/vpn","/api/notifications"),
                    "finance":("/api/invoices","/api/subscriptions","/api/expenses","/api/receipts","/api/cashbox","/api/notifications"),
                    "support":("/api/subscribers","/api/subscriptions","/api/notifications","/api/portal/renewal-requests"),
                    "viewer":("/api/notifications",),
                }.get(role,())
                if not any(path==prefix or path.startswith(prefix+"/") for prefix in allowed):
                    return JSONResponse(status_code=403,content={"detail":"لا تملك صلاحية تنفيذ هذه العملية"})
    return await call_next(request)

def db_session()->Generator[Session,None,None]:
    db=SessionLocal()
    try: yield db
    finally: db.close()

@app.post("/api/portal/login")
def portal_login(payload:PortalLoginIn,request:Request,db:Session=Depends(db_session)):
    key=_check_login_throttle(db,request,payload.username)
    subscriber=db.query(Subscriber).filter_by(username=payload.username,active=True).first()
    access=db.query(PortalAccessCredential).filter_by(subscriber_id=subscriber.id).first() if subscriber else None
    if access is None or not verify_password(payload.password,access.password_hash):
        _record_login_failure(db,key)
        raise HTTPException(401,"اسم المستخدم أو كلمة المرور غير صحيحة")
    _clear_login_failures(db,key)
    return {"access_token":issue_token(subscriber.username,"subscriber"),"token_type":"bearer","expires_in":28800}

def _portal_subscriber(request:Request,db:Session)->Subscriber:
    auth=request.headers.get("authorization","")
    token=auth[7:] if auth.lower().startswith("bearer ") else ""
    claims=decode_token(token)
    if not claims or claims.get("role")!="subscriber": raise HTTPException(401,"يلزم تسجيل الدخول إلى بوابة المشتركين")
    subscriber=db.query(Subscriber).filter_by(username=claims.get("sub"),active=True).first()
    if subscriber is None or db.query(PortalAccessCredential.id).filter_by(subscriber_id=subscriber.id).first() is None:
        raise HTTPException(401,"حساب البوابة غير متاح")
    return subscriber

@app.post("/api/subscribers/{subscriber_id}/portal-access")
def set_portal_access(subscriber_id:int,payload:PortalAccessIn,request:Request,db:Session=Depends(db_session)):
    subscriber=db.get(Subscriber,subscriber_id)
    if subscriber is None: raise HTTPException(404,"المشترك غير موجود")
    record=db.query(PortalAccessCredential).filter_by(subscriber_id=subscriber_id).first()
    if record is None:
        record=PortalAccessCredential(subscriber_id=subscriber_id,password_hash=hash_password(payload.password)); db.add(record)
    else: record.password_hash=hash_password(payload.password)
    claims=decode_token(request.headers.get("authorization","")[7:])
    actor=claims.get("sub","admin")
    db.add(AuditEvent(actor=actor,action="subscriber.portal_access_updated",target=str(subscriber_id),details="تم تعيين/تحديث كلمة مرور بوابة المشترك"))
    db.commit()
    return {"subscriber_id":subscriber_id,"username":subscriber.username,"portal_enabled":True}

def _portal_radius_usage(username:str)->dict:
    month_start=datetime.combine(date.today().replace(day=1),datetime.min.time())
    if radius_engine is None:
        return {"status":"not_configured","period_start":month_start.date().isoformat(),"download_bytes":0,"upload_bytes":0,"session_seconds":0,"active_sessions":[]}
    try:
        with radius_engine.connect() as conn:
            totals=conn.execute(text("""
                SELECT COALESCE(SUM(acctoutputoctets),0) AS download_bytes,
                       COALESCE(SUM(acctinputoctets),0) AS upload_bytes,
                       COALESCE(SUM(acctsessiontime),0) AS session_seconds
                FROM radacct
                WHERE username=:username AND acctstarttime>=:month_start
            """),{"username":username,"month_start":month_start}).mappings().one()
            sessions=conn.execute(text("""
                SELECT radacctid,nasipaddress,framedipaddress,acctstarttime,acctupdatetime,
                       acctsessiontime,acctinputoctets,acctoutputoctets,callingstationid
                FROM radacct
                WHERE username=:username AND acctstoptime IS NULL
                ORDER BY acctstarttime DESC LIMIT 50
            """),{"username":username}).mappings().all()
        return {
            "status":"connected",
            "period_start":month_start.date().isoformat(),
            "download_bytes":int(totals["download_bytes"] or 0),
            "upload_bytes":int(totals["upload_bytes"] or 0),
            "session_seconds":int(totals["session_seconds"] or 0),
            "active_sessions":[{
                "session_id":int(row["radacctid"]),"nas_ip":row["nasipaddress"],"ip_address":row["framedipaddress"],
                "started_at":row["acctstarttime"],"updated_at":row["acctupdatetime"],
                "session_seconds":int(row["acctsessiontime"] or 0),
                "download_bytes":int(row["acctoutputoctets"] or 0),
                "upload_bytes":int(row["acctinputoctets"] or 0),
                "device":row["callingstationid"]
            } for row in sessions]
        }
    except Exception:
        return {"status":"unavailable","period_start":month_start.date().isoformat(),"download_bytes":0,"upload_bytes":0,"session_seconds":0,"active_sessions":[]}


@app.get("/api/portal/account")
def portal_account(request:Request,db:Session=Depends(db_session)):
    subscriber=_portal_subscriber(request,db)
    rows=db.query(Subscription,Plan).join(Plan,Subscription.plan_id==Plan.id).filter(Subscription.subscriber_id==subscriber.id).order_by(Subscription.id.desc()).limit(20).all()
    subscriptions=[{"id":s.id,"plan":p.name,"download_mbps":p.download_mbps,"upload_mbps":p.upload_mbps,"start_date":s.start_date,"end_date":s.end_date,"status":s.status} for s,p in rows]
    invoices=db.query(Invoice,Subscription).join(Subscription,Invoice.subscription_id==Subscription.id).filter(Subscription.subscriber_id==subscriber.id).order_by(Invoice.id.desc()).limit(100).all()
    invoice_data=[]
    for invoice,sub in invoices:
        paid=Decimal(str(db.query(func.coalesce(func.sum(Payment.amount),0)).filter(Payment.invoice_id==invoice.id).scalar() or 0))
        invoice_data.append({"id":invoice.id,"number":invoice.invoice_number,"amount":invoice.amount,"paid":paid,"balance":max(Decimal("0.00"),invoice.amount-paid),"issue_date":invoice.issue_date,"due_date":invoice.due_date,"status":"paid" if paid>=invoice.amount else ("partial" if paid>0 else "unpaid")})
    payments=db.query(Payment,Invoice).join(Invoice,Payment.invoice_id==Invoice.id).join(Subscription,Invoice.subscription_id==Subscription.id).filter(Subscription.subscriber_id==subscriber.id).order_by(Payment.id.desc()).limit(100).all()
    payment_data=[{"amount":p.amount,"method":p.method,"reference":p.reference,"paid_at":p.paid_at,"invoice_number":inv.invoice_number} for p,inv in payments]
    latest=db.query(PortalRenewalRequest).filter_by(subscriber_id=subscriber.id).order_by(PortalRenewalRequest.id.desc()).first()
    return {"subscriber":{"username":subscriber.username,"full_name":subscriber.full_name,"phone":subscriber.phone},"subscriptions":subscriptions,"invoices":invoice_data,"payments":payment_data,"renewal_request":({"id":latest.id,"status":latest.status,"note":latest.note,"requested_at":latest.requested_at} if latest else None),"usage":_portal_radius_usage(subscriber.username)}

@app.post("/api/portal/renewal-requests",status_code=201)
def create_portal_renewal_request(payload:PortalRenewalIn,request:Request,db:Session=Depends(db_session)):
    subscriber=_portal_subscriber(request,db)
    if db.query(PortalRenewalRequest.id).filter_by(subscriber_id=subscriber.id,status="pending").first():
        raise HTTPException(409,"لديك طلب تجديد قيد المراجعة بالفعل")
    item=PortalRenewalRequest(subscriber_id=subscriber.id,note=payload.note)
    db.add(item); db.add(AuditEvent(actor="portal:"+subscriber.username,action="subscription.renewal_requested",target=str(subscriber.id),details=payload.note or "طلب تجديد من بوابة المشترك"))
    db.commit(); db.refresh(item)
    return {"id":item.id,"status":item.status,"requested_at":item.requested_at}

@app.get("/api/portal/renewal-requests")
def list_portal_renewal_requests(request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","support"}: raise HTTPException(403,"طلبات التجديد متاحة للمدير والدعم الفني فقط")
    rows=db.query(PortalRenewalRequest,Subscriber).join(Subscriber,PortalRenewalRequest.subscriber_id==Subscriber.id).order_by(PortalRenewalRequest.requested_at.desc()).limit(300).all()
    return [{"id":x.id,"subscriber_id":s.id,"username":s.username,"full_name":s.full_name,"phone":s.phone,"note":x.note,"status":x.status,"requested_at":x.requested_at,"handled_by":x.handled_by} for x,s in rows]

@app.patch("/api/portal/renewal-requests/{request_id}")
def update_portal_renewal_request(request_id:int,payload:PortalRenewalStatusIn,request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","support"}: raise HTTPException(403,"هذه العملية متاحة للمدير والدعم الفني فقط")
    item=db.get(PortalRenewalRequest,request_id)
    if item is None: raise HTTPException(404,"طلب التجديد غير موجود")
    if item.status!="pending": raise HTTPException(409,"تمت معالجة هذا الطلب مسبقاً")
    item.status=payload.status; item.handled_by=claims.get("sub",""); item.handled_at=datetime.now(timezone.utc)
    db.add(AuditEvent(actor=item.handled_by,action="subscription.renewal_request_"+payload.status,target=str(item.id),details=f"subscriber_id={item.subscriber_id}"))
    db.commit()
    return {"id":item.id,"status":item.status,"handled_by":item.handled_by,"handled_at":item.handled_at}


@app.get("/api/staff",response_model=list[StaffOut])
def list_staff(db:Session=Depends(db_session)):
    return db.query(StaffUser).order_by(StaffUser.id.desc()).limit(200).all()

@app.post("/api/staff",response_model=StaffOut,status_code=201)
def create_staff(payload:StaffIn,request:Request,db:Session=Depends(db_session)):
    if payload.username==os.getenv("ADMIN_USERNAME","admin") or db.query(StaffUser).filter_by(username=payload.username).first():
        raise HTTPException(409,"اسم المستخدم مستخدم مسبقاً")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    item=StaffUser(username=payload.username,full_name=payload.full_name,password_hash=hash_password(payload.password),role=payload.role,active=True)
    db.add(item)
    db.flush()
    db.add(AuditEvent(actor=actor,action="staff.created",target=payload.username,details=f"role={payload.role}"))
    db.commit()
    db.refresh(item)
    return item

@app.patch("/api/staff/{staff_id}/toggle",response_model=StaffOut)
def toggle_staff(staff_id:int,request:Request,db:Session=Depends(db_session)):
    item=db.get(StaffUser,staff_id)
    if item is None: raise HTTPException(404,"الموظف غير موجود")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    if item.username==actor: raise HTTPException(409,"لا يمكنك إيقاف حسابك الحالي")
    item.active=not item.active
    db.add(AuditEvent(actor=actor,action="staff.activated" if item.active else "staff.disabled",target=item.username))
    db.commit()
    db.refresh(item)
    return item

@app.patch("/api/staff/{staff_id}/password")
def reset_staff_password(staff_id:int,payload:StaffPasswordIn,request:Request,db:Session=Depends(db_session)):
    item=db.get(StaffUser,staff_id)
    if item is None: raise HTTPException(404,"الموظف غير موجود")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    item.password_hash=hash_password(payload.password)
    db.add(AuditEvent(actor=actor,action="staff.password_reset",target=item.username,details="تم تغيير كلمة مرور الموظف"))
    db.commit()
    return {"success":True,"message":"تم تغيير كلمة مرور الموظف بنجاح"}

def _queue_notification(db:Session,role:str,kind:str,title:str,message:str,target:str,key:str):
    if not db.query(Notification.id).filter_by(dedupe_key=key).first():
        db.add(Notification(recipient_role=role,notification_type=kind,title=title,message=message,target=target,dedupe_key=key))

def _refresh_notifications(db:Session):
    today=date.today()
    expiring=db.query(Subscription,Subscriber).join(Subscriber,Subscription.subscriber_id==Subscriber.id).filter(Subscription.status=="active",Subscription.end_date>=today,Subscription.end_date<=today+timedelta(days=7)).all()
    for sub,subscriber in expiring:
        days=(sub.end_date-today).days
        label="اليوم" if days==0 else f"خلال {days} أيام"
        for role in ("admin","support"):
            _queue_notification(db,role,"subscription_expiring","اقتراب انتهاء الاشتراك",f"اشتراك {subscriber.full_name} ({subscriber.username}) ينتهي {label} بتاريخ {sub.end_date}.",str(sub.id),f"subscription-expiring:{role}:{sub.id}:{sub.end_date}")
    expired=db.query(Subscription,Subscriber).join(Subscriber,Subscription.subscriber_id==Subscriber.id).filter(Subscription.status=="active",Subscription.end_date<today).all()
    for sub,subscriber in expired:
        for role in ("admin","support"):
            _queue_notification(db,role,"subscription_expired","انتهاء الاشتراك",f"انتهى اشتراك {subscriber.full_name} ({subscriber.username}) بتاريخ {sub.end_date}.",str(sub.id),f"subscription-expired:{role}:{sub.id}:{sub.end_date}")
    invoices=db.query(Invoice,Subscription,Subscriber).join(Subscription,Invoice.subscription_id==Subscription.id).join(Subscriber,Subscription.subscriber_id==Subscriber.id).filter(Invoice.due_date<today).all()
    for invoice,sub,subscriber in invoices:
        paid=db.query(func.coalesce(func.sum(Payment.amount),0)).filter(Payment.invoice_id==invoice.id).scalar()
        balance=max(Decimal("0.00"),invoice.amount-Decimal(str(paid or 0)))
        if balance<=0: continue
        for role in ("admin","finance"):
            _queue_notification(db,role,"payment_overdue","فاتورة متأخرة السداد",f"الفاتورة {invoice.invoice_number} للمشترك {subscriber.full_name} متأخرة؛ المتبقي {balance} د.ع.",str(invoice.id),f"invoice-overdue:{role}:{invoice.id}:{invoice.due_date}")
    try:
        db.commit()
    except IntegrityError:
        db.rollback()

@app.get("/api/notifications")
def list_notifications(request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    role=claims.get("role") or ("admin" if claims.get("sub")==os.getenv("ADMIN_USERNAME","admin") else "viewer")
    _refresh_notifications(db)
    query=db.query(Notification)
    if role!="admin": query=query.filter(Notification.recipient_role==role)
    rows=query.order_by(Notification.created_at.desc(),Notification.id.desc()).limit(100).all()
    return [{"id":x.id,"type":x.notification_type,"title":x.title,"message":x.message,"target":x.target,"created_at":x.created_at,"read":x.read_at is not None} for x in rows]

@app.patch("/api/notifications/{notification_id}/read")
def mark_notification_read(notification_id:int,request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    role=claims.get("role") or ("admin" if claims.get("sub")==os.getenv("ADMIN_USERNAME","admin") else "viewer")
    item=db.get(Notification,notification_id)
    if not item or (role!="admin" and item.recipient_role!=role):
        raise HTTPException(404,"التنبيه غير موجود")
    if item.read_at is None:
        item.read_at=datetime.now(timezone.utc)
        db.commit()
    return {"id":item.id,"read":True}

@app.get("/api/audit")
def list_audit(db:Session=Depends(db_session)):
    rows=db.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(300).all()
    return [{"id":x.id,"actor":x.actor,"action":x.action,"target":x.target,"details":x.details,"created_at":x.created_at} for x in rows]

@app.get("/api/system/update/check")
async def check_system_update():
    repo=os.getenv("RMP_GITHUB_REPOSITORY","muhannadhamid960-ops/RADIUS-MANAGER-PRO")
    try:
        current=subprocess.run(
            ["git","-C","/opt/radius-manager-pro","rev-parse","HEAD"],
            check=True,capture_output=True,text=True,timeout=5
        ).stdout.strip()
    except (subprocess.SubprocessError,FileNotFoundError):
        current="unknown"
    try:
        async with httpx.AsyncClient(timeout=10.0,headers={"Accept":"application/vnd.github+json","User-Agent":"RADIUS-MANAGER-PRO"}) as client:
            response=await client.get(f"https://api.github.com/repos/{repo}/commits/main")
            response.raise_for_status()
            latest=response.json()["sha"]
    except (httpx.HTTPError,KeyError,ValueError):
        raise HTTPException(502,"تعذر التحقق من مستودع GitHub حالياً")
    return {"repository":repo,"current_version":current,"latest_version":latest,"update_available":current != "unknown" and current != latest}

@app.post("/api/system/update/apply")
def apply_system_update():
    request_file="/run/radius-manager-pro-update/request"
    try:
        fd=os.open(request_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o660)
        try:
            os.write(fd,b"requested\n")
        finally:
            os.close(fd)
    except OSError:
        raise HTTPException(503,"خدمة التحديث غير مهيأة بعد. نفّذ أمر تهيئة التحديث مرة واحدة على الخادم.")
    return {"started":True,"message":"تم إرسال طلب التحديث إلى خدمة النظام. ستتم إعادة تشغيل التطبيق بعد اكتماله."}

@app.get("/api/health")
def health(db:Session=Depends(db_session)):
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(503,"قاعدة البيانات غير متاحة")
    return {"status":"ok","database":"connected","service":"radius-manager-pro","version":"0.3.0"}


def _sync_radius_credential(db:Session, subscriber:Subscriber, plain_password:str):
    if radius_engine is None:
        raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير بيانات RADIUS غير مهيأ")
    active_sub=db.query(Subscription).filter(
        Subscription.subscriber_id==subscriber.id,
        Subscription.status=="active",
        Subscription.start_date<=date.today(),
        Subscription.end_date>=date.today(),
    ).order_by(Subscription.end_date.desc()).first()
    with radius_engine.begin() as conn:
        conn.execute(text("DELETE FROM radcheck WHERE username=:u AND attribute IN ('Cleartext-Password','Auth-Type','Expiration','Calling-Station-Id')"),{"u":subscriber.username})
        conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:u,'Cleartext-Password',':=',:p)"),{"u":subscriber.username,"p":plain_password})
        if subscriber.calling_station_id:
            mac=re.sub(r"[^0-9A-Fa-f]","",subscriber.calling_station_id).upper()
            if len(mac)!=12:
                raise HTTPException(422,"عنوان MAC للمشترك غير صالح")
            normalized_mac=":".join(mac[i:i+2] for i in range(0,12,2))
            conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:u,'Calling-Station-Id','==',:mac)"),{"u":subscriber.username,"mac":normalized_mac})
        conn.execute(text("DELETE FROM radreply WHERE username=:u AND attribute IN ('Mikrotik-Rate-Limit','Session-Timeout','WISPr-Bandwidth-Max-Up','WISPr-Bandwidth-Max-Down','Mikrotik-Address-List','Mikrotik-Recv-Limit','Mikrotik-Xmit-Limit','Framed-Pool','Framed-IP-Address','Idle-Timeout')"),{"u":subscriber.username})
        if not subscriber.active or active_sub is None:
            conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:u,'Auth-Type',':=','Reject')"),{"u":subscriber.username})
        else:
            plan=db.get(Plan,active_sub.plan_id)
            if plan is None or not plan.active:
                conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:u,'Auth-Type',':=','Reject')"),{"u":subscriber.username})
            else:
                rate=f"{plan.upload_mbps}M/{plan.download_mbps}M"
                conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Mikrotik-Rate-Limit',':=',:rate)"),{"u":subscriber.username,"rate":rate})
                conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'WISPr-Bandwidth-Max-Down',':=',:down),(:u,'WISPr-Bandwidth-Max-Up',':=',:up)"),
                    {"u":subscriber.username,"down":int(plan.download_mbps)*1000000,"up":int(plan.upload_mbps)*1000000})
                if plan.mikrotik_address_list:
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Mikrotik-Address-List',':=',:v)"),{"u":subscriber.username,"v":plan.mikrotik_address_list})
                if plan.framed_pool:
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Framed-Pool',':=',:v)"),{"u":subscriber.username,"v":plan.framed_pool})
                if plan.idle_timeout:
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Idle-Timeout',':=',:v)"),{"u":subscriber.username,"v":plan.idle_timeout})
                if plan.mikrotik_recv_limit_bytes:
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Mikrotik-Recv-Limit',':=',:v)"),{"u":subscriber.username,"v":plan.mikrotik_recv_limit_bytes})
                if plan.mikrotik_xmit_limit_bytes:
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Mikrotik-Xmit-Limit',':=',:v)"),{"u":subscriber.username,"v":plan.mikrotik_xmit_limit_bytes})
                if subscriber.framed_ip_address:
                    try:
                        static_ip=str(ipaddress.ip_address(subscriber.framed_ip_address))
                    except ValueError:
                        raise HTTPException(422,"عنوان IP الثابت للمشترك غير صالح")
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Framed-IP-Address',':=',:ip)"),{"u":subscriber.username,"ip":static_ip})
                expiry=(datetime.combine(active_sub.end_date + timedelta(days=1),datetime.min.time(),tzinfo=timezone.utc)-datetime.now(timezone.utc)).total_seconds()
                conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:u,'Expiration','==',:expiry)"),{"u":subscriber.username,"expiry":(active_sub.end_date + timedelta(days=1)).strftime("%b %d %Y 00:00:00")})
                session_limit=min(int(expiry),int(plan.session_timeout)) if plan.session_timeout else int(expiry)
                conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Session-Timeout',':=',:seconds)"),{"u":subscriber.username,"seconds":max(1,session_limit)})


def _resync_saved_radius_credential(db:Session,subscriber:Subscriber):
    record=db.query(SubscriberCredential).filter_by(subscriber_id=subscriber.id).first()
    if record is None:
        return None
    if radius_engine is None:
        raise HTTPException(503,"تم حفظ بيانات النظام، لكن اتصال FreeRADIUS غير مهيأ؛ لم تتم مزامنة بيانات المشترك")
    try:
        key=os.getenv("RADIUS_FERNET_KEY","")
        if not key:
            raise HTTPException(503,"تم حفظ بيانات النظام، لكن مفتاح تشفير RADIUS غير مهيأ")
        password=Fernet(key.encode()).decrypt(record.encrypted_password.encode()).decode()
        _sync_radius_credential(db,subscriber,password)
        active_sub=db.query(Subscription).filter(
            Subscription.subscriber_id==subscriber.id,
            Subscription.status=="active",
            Subscription.start_date<=date.today(),
            Subscription.end_date>=date.today()
        ).order_by(Subscription.end_date.desc(),Subscription.id.desc()).first()
        if not subscriber.active:
            if shutil.which("radclient") is None and radius_engine is not None:
                raise HTTPException(503,"تم تحديث حالة RADIUS، لكن أداة radclient غير مثبتة لإرسال Disconnect")
            outcome=_disconnect_radius_username(subscriber.username)
            if outcome.get("sent",0)>0 and outcome.get("acknowledged",0)!=outcome.get("sent",0):
                raise HTTPException(502,"تم تحديث سياسة RADIUS إلى Reject، لكن بعض طلبات Disconnect لم تحصل على ACK")
        elif active_sub is not None:
            plan=db.get(Plan,active_sub.plan_id)
            if plan is not None and plan.active:
                rate=f"{plan.upload_mbps}M/{plan.download_mbps}M"
                outcome=_send_radius_coa_username(subscriber.username,{
                    "Mikrotik-Rate-Limit":rate,
                    "WISPr-Bandwidth-Max-Down":str(int(plan.download_mbps)*1000000),
                    "WISPr-Bandwidth-Max-Up":str(int(plan.upload_mbps)*1000000)
                })
                if outcome.get("errors") and any("unavailable" in str(error).lower() for error in outcome["errors"]):
                    raise HTTPException(503,"تم تحديث radreply لكن تعذر تشغيل CoA؛ تحقق من radclient واتصال قاعدة RADIUS")
                if outcome.get("sent",0)>0 and outcome.get("acknowledged",0)!=outcome.get("sent",0):
                    raise HTTPException(502,"تم تحديث radreply لكن لم تؤكد جميع أجهزة NAS تطبيق السرعة عبر CoA")
        return True
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502,"تم حفظ التغيير في النظام، لكن فشلت مزامنته مع FreeRADIUS؛ أعد المزامنة قبل اعتبار العملية مكتملة") from exc

@app.post("/api/subscribers/{subscriber_id}/credentials")
def set_radius_credentials(subscriber_id:int,payload:RadiusCredentialIn,db:Session=Depends(db_session)):
    subscriber=db.get(Subscriber,subscriber_id)
    if subscriber is None: raise HTTPException(404,"المشترك غير موجود")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key: raise HTTPException(503,"مفتاح تشفير بيانات RADIUS غير مهيأ")
    encrypted=Fernet(key.encode()).encrypt(payload.password.encode()).decode()
    record=db.query(SubscriberCredential).filter_by(subscriber_id=subscriber_id).first()
    if record is None:
        record=SubscriberCredential(subscriber_id=subscriber_id,encrypted_password=encrypted)
        db.add(record)
    else:
        record.encrypted_password=encrypted
    db.commit()
    _sync_radius_credential(db,subscriber,payload.password)
    return {"subscriber_id":subscriber_id,"username":subscriber.username,"radius_synced":True}

@app.post("/api/radius/sync/{subscriber_id}")
def resync_radius_subscriber(subscriber_id:int,db:Session=Depends(db_session)):
    subscriber=db.get(Subscriber,subscriber_id)
    if subscriber is None: raise HTTPException(404,"المشترك غير موجود")
    record=db.query(SubscriberCredential).filter_by(subscriber_id=subscriber_id).first()
    if record is None: raise HTTPException(404,"لم يتم تعيين كلمة مرور RADIUS لهذا المشترك")
    try:
        password=Fernet(os.getenv("RADIUS_FERNET_KEY","").encode()).decrypt(record.encrypted_password.encode()).decode()
    except (InvalidToken,ValueError):
        raise HTTPException(503,"تعذر فك تشفير بيانات RADIUS؛ تحقق من مفتاح الخادم")
    _sync_radius_credential(db,subscriber,password)
    return {"subscriber_id":subscriber_id,"radius_synced":True}



def _router_credentials(router:MikrotikRouter):
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key: raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    try:
        password=Fernet(key.encode()).decrypt(router.encrypted_password.encode()).decode()
    except (InvalidToken,ValueError):
        raise HTTPException(503,"تعذر فك تشفير بيانات الراوتر")
    host=f"[{router.address}]" if ":" in router.address else router.address
    return f"https://{host}:{router.port}",router.username,password

@app.get("/api/routers")
def list_routers(request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    rows=db.query(MikrotikRouter).order_by(MikrotikRouter.id.desc()).limit(100).all()
    endpoints={item.protocol:item.endpoint for item in db.query(VPNServerSetting).all()}
    return [{"id":r.id,"name":r.name,"address":r.address,"port":r.port,"username":r.username,"active":r.active,"vpn_protocol":r.vpn_protocol,"vpn_ip":r.vpn_ip,"remote_api_port":r.remote_api_port,"remote_winbox_port":r.remote_winbox_port,"remote_host":endpoints.get(r.vpn_protocol,""),"remote_forward_active":r.remote_forward_active,"remote_winbox_enabled":r.remote_winbox_enabled,"remote_access_cidr":r.remote_access_cidr,"connection_status":r.connection_status,"last_seen_at":r.last_seen_at} for r in rows]

@app.post("/api/routers",status_code=201)
def create_router(payload:RouterIn,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    address=payload.address.strip()
    try:
        address=str(ipaddress.ip_address(address))
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*",address):
            raise HTTPException(422,"عنوان الراوتر يجب أن يكون IP أو اسم مضيف صحيح")
    if db.query(MikrotikRouter).filter_by(address=address).first():
        raise HTTPException(409,"هذا الراوتر مسجل مسبقاً")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key: raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    record=MikrotikRouter(name=payload.name,address=address,port=payload.port,username=payload.username,encrypted_password=Fernet(key.encode()).encrypt(payload.password.encode()).decode())
    db.add(record); db.commit(); db.refresh(record)
    return {"id":record.id,"name":record.name,"address":record.address,"port":record.port,"active":record.active}

@app.post("/api/routers/{router_id}/probe")
async def probe_router(router_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None: raise HTTPException(404,"الراوتر غير موجود")
    base,username,password=_router_credentials(router)
    try:
        async with httpx.AsyncClient(verify=True,timeout=5.0,auth=(username,password)) as client:
            response=await client.get(base+"/rest/system/resource")
        if response.status_code==401: raise HTTPException(401,"رفض الراوتر بيانات الدخول")
        response.raise_for_status()
        data=response.json()
        return {"connected":True,"router":router.name,"resource":data[0] if isinstance(data,list) and data else data}
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502,f"خطأ من RouterOS REST: HTTP {exc.response.status_code}")
    except httpx.HTTPError:
        raise HTTPException(502,"تعذر الاتصال بالراوتر عبر HTTPS REST API")

@app.post("/api/routers/{router_id}/ping")
def ping_router_vpn_tunnel(router_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None:
        raise HTTPException(404,"الراوتر غير موجود")
    if not router.active or not router.vpn_ip:
        raise HTTPException(409,"الراوتر غير مربوط بنفق VPN فعال")
    try:
        target=str(ipaddress.ip_address(router.vpn_ip))
    except ValueError:
        raise HTTPException(409,"عنوان نفق الراوتر غير صالح")
    binary=shutil.which("ping",path="/usr/sbin:/usr/bin:/sbin:/bin")
    if not binary:
        raise HTTPException(503,"أداة ping غير مثبتة على الخادم")
    try:
        result=subprocess.run([binary,"-n","-c","1","-W","2",target],
            capture_output=True,text=True,timeout=3,check=False,
            env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"})
    except subprocess.TimeoutExpired:
        return {"router_id":router.id,"vpn_ip":target,"reachable":False,"latency_ms":None,"detail":"انتهت مهلة ICMP"}
    output=(result.stdout or "")+"\n"+(result.stderr or "")
    match=re.search(r"time[=<]([0-9.]+)\s*ms",output)
    reachable=result.returncode==0
    if reachable:
        router.last_seen_at=datetime.now(timezone.utc).replace(tzinfo=None)
        router.connection_status="online"
        db.commit()
    return {"router_id":router.id,"vpn_ip":target,"reachable":reachable,
        "latency_ms":float(match.group(1)) if match else (0.0 if reachable else None),
        "detail":"ICMP echo reply received" if reachable else "لا يوجد رد ICMP من عنوان VPN"}


@app.get("/api/routers/{router_id}/live-stats")
def router_live_stats(router_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None:
        raise HTTPException(404,"الراوتر غير موجود")
    if not router.active or not router.vpn_ip:
        raise HTTPException(409,"يجب أن يكون الراوتر مفعلاً ومربوطاً بنفق VPN قبل قراءة إحصاءاته")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    try:
        password=Fernet(key.encode()).decrypt(router.encrypted_password.encode()).decode()
        snapshot=RouterOSAPI(router.vpn_ip,router.username,password,port=8728,timeout=5).live_snapshot()
    except InvalidToken:
        raise HTTPException(503,"تعذر فك تشفير بيانات دخول الراوتر؛ تحقق من مفتاح الخادم")
    except (OSError,RouterOSAPIError,ValueError) as exc:
        raise HTTPException(502,"تعذر قراءة RouterOS API عبر نفق VPN: "+str(exc)[:180])
    return {"router_id":router.id,"router_name":router.name,"vpn_ip":router.vpn_ip,
            "connected":True,"source":"routeros-api-over-vpn","snapshot":snapshot}


@app.get("/api/routers/{router_id}/ppp-active")
async def router_ppp_active(router_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None: raise HTTPException(404,"الراوتر غير موجود")
    base,username,password=_router_credentials(router)
    try:
        async with httpx.AsyncClient(verify=True,timeout=5.0,auth=(username,password)) as client:
            response=await client.get(base+"/rest/ppp/active")
        response.raise_for_status()
        sessions=response.json()
        if not isinstance(sessions,list):
            raise HTTPException(502,"أعاد الراوتر صيغة غير متوقعة لقائمة جلسات PPP")
        return sessions
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502,f"تعذر قراءة جلسات PPP: HTTP {exc.response.status_code}")
    except httpx.HTTPError:
        raise HTTPException(502,"تعذر قراءة جلسات PPP من الراوتر")

@app.delete("/api/routers/{router_id}/ppp-active/{session_id}")
async def router_disconnect_ppp(router_id:int,session_id:str,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    if not re.fullmatch(r"\*[0-9A-Fa-f]+",session_id): raise HTTPException(422,"معرف جلسة PPP غير صالح")
    router=db.get(MikrotikRouter,router_id)
    if router is None: raise HTTPException(404,"الراوتر غير موجود")
    base,username,password=_router_credentials(router)
    try:
        async with httpx.AsyncClient(verify=True,timeout=7.0,auth=(username,password)) as client:
            listing=await client.get(base+"/rest/ppp/active")
            listing.raise_for_status()
            sessions=listing.json()
            if not isinstance(sessions,list):
                raise HTTPException(502,"أعاد الراوتر صيغة غير متوقعة لقائمة جلسات PPP")
            target=next((item for item in sessions if isinstance(item,dict) and item.get(".id")==session_id),None)
            if target is None:
                raise HTTPException(404,"جلسة PPP غير موجودة أو انتهت بالفعل؛ حدّث قائمة الجلسات")
            response=await client.delete(base+"/rest/ppp/active/"+quote(session_id,safe="*"))
            response.raise_for_status()
        db.add(AuditEvent(actor=claims.get("sub","admin"),action="router.ppp.disconnect",
            target=router.name,details="Disconnected PPP session "+session_id+" for "+str(target.get("name","unknown"))))
        db.commit()
        return {"disconnected":True,"session_id":session_id,"username":target.get("name")}
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502,f"تعذر تنفيذ أمر PPP على الراوتر: HTTP {exc.response.status_code}")
    except httpx.HTTPError:
        raise HTTPException(502,"تعذر الاتصال بالراوتر لإدارة جلسة PPP")

@app.get("/api/vpn/server-endpoint")
async def detect_vpn_server_endpoint(request:Request):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network"}:
        raise HTTPException(403,"اكتشاف عنوان خادم VPN متاح للمدير وفريق الشبكة فقط")
    candidates=[]
    private_ip=None
    async with httpx.AsyncClient(timeout=4.0,verify=True,follow_redirects=False) as client:
        # Prefer the EC2 metadata service; IMDSv2 avoids relying on public-IP lookup sites.
        try:
            token_response=await client.put("http://169.254.169.254/latest/api/token",headers={"X-aws-ec2-metadata-token-ttl-seconds":"60"})
            if token_response.is_success:
                metadata_headers={"X-aws-ec2-metadata-token":token_response.text}
                metadata=await client.get("http://169.254.169.254/latest/meta-data/public-ipv4",headers=metadata_headers)
                if metadata.is_success:
                    candidates.append((metadata.text.strip(),"aws-metadata"))
                private_metadata=await client.get("http://169.254.169.254/latest/meta-data/local-ipv4",headers=metadata_headers)
                if private_metadata.is_success:
                    try:
                        private_candidate=ipaddress.ip_address(private_metadata.text.strip())
                        if isinstance(private_candidate,ipaddress.IPv4Address) and private_candidate.is_private:
                            private_ip=str(private_candidate)
                    except ValueError:
                        pass
        except httpx.HTTPError:
            pass
        for url in ("https://api.ipify.org","https://checkip.amazonaws.com"):
            if candidates: break
            try:
                response=await client.get(url)
                if response.is_success: candidates.append((response.text.strip(),"external-lookup"))
            except httpx.HTTPError:
                continue
    for value,source in candidates:
        try:
            address=ipaddress.ip_address(value)
            if isinstance(address,ipaddress.IPv4Address) and address.is_global:
                return {"public_ip":str(address),"private_ip":private_ip,"source":source}
        except ValueError:
            continue
    raise HTTPException(503,"تعذر اكتشاف عنوان IPv4 عام. تحقق من اتصال الإنترنت أو اربط Elastic IP بخادم Ubuntu")

def _vpn_operator(request:Request):
    auth=request.headers.get("authorization","")
    token=auth[7:] if auth.lower().startswith("bearer ") else ""
    claims=decode_token(token)
    if not claims or claims.get("role") not in {"admin","network"}:
        raise HTTPException(403,"إدارة عملاء VPN متاحة للمدير وفريق الشبكة فقط")
    return claims

def _vpn_radius_restart():
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
            control.settimeout(30)
            control.connect("/run/rmp-vpn-accel-ppp.sock")
            control.sendall((json.dumps({"action":"radius-restart"})+"\n").encode("utf-8"))
            raw=control.recv(8192)
        result=json.loads(raw.split(b"\n",1)[0].decode("utf-8"))
        return bool(result.get("success"))
    except (FileNotFoundError,ConnectionRefusedError,TimeoutError,OSError,ValueError,json.JSONDecodeError):
        return False

@app.get("/api/vpn/clients")
def list_vpn_clients(request:Request,protocol:str|None=None,db:Session=Depends(db_session)):
    _vpn_operator(request)
    query=db.query(VPNClient)
    if protocol:
        if protocol not in {"wireguard","l2tp","sstp"}: raise HTTPException(422,"بروتوكول VPN غير صالح")
        query=query.filter(VPNClient.protocol==protocol)
    rows=query.order_by(VPNClient.id.desc()).limit(300).all()
    result=[]
    for item in rows:
        router=db.get(MikrotikRouter,item.router_id)
        settings=db.query(VPNServerSetting).filter_by(protocol=item.protocol).first()
        remote_address=None
        if router and router.remote_forward_active and router.remote_winbox_enabled and router.remote_winbox_port and settings and settings.endpoint:
            remote_address=settings.endpoint+":"+str(router.remote_winbox_port)
        result.append({"id":item.id,"router_id":item.router_id,"router_name":router.name if router else "",
                       "name":item.name,"protocol":item.protocol,"client_type":item.client_type,
                       "tunnel_ip":item.tunnel_ip,"endpoint":item.endpoint,"endpoint_port":item.endpoint_port,
                       "remote_winbox_port":router.remote_winbox_port if router else None,
                       "remote_winbox_enabled":bool(router and router.remote_winbox_enabled),
                       "remote_winbox_active":bool(router and router.remote_forward_active and router.remote_winbox_enabled),
                       "remote_winbox_address":remote_address,
                       "status":item.status,"created_at":item.created_at.isoformat()})
    return result

@app.get("/api/vpn/clients/live-status")
def vpn_clients_live_status(request:Request,protocol:str|None=None,db:Session=Depends(db_session)):
    _vpn_operator(request)
    if protocol and protocol not in {"wireguard","l2tp","sstp"}:
        raise HTTPException(422,"بروتوكول VPN غير صالح")
    query=db.query(VPNClient)
    if protocol:
        query=query.filter(VPNClient.protocol==protocol)
    clients=query.order_by(VPNClient.id.desc()).limit(300).all()
    wg_peers={}
    wg_available=False
    if any(x.protocol=="wireguard" for x in clients):
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
                control.settimeout(12)
                control.connect("/run/rmp-vpn-wireguard.sock")
                control.sendall((json.dumps({"action":"peers"})+"\n").encode("utf-8"))
                raw=control.recv(65536)
            response=json.loads(raw.split(b"\n",1)[0].decode("utf-8"))
            if response.get("success"):
                peer_data=json.loads(response.get("output","[]"))
                wg_peers={p.get("public_key"):p for p in peer_data if isinstance(p,dict)}
                wg_available=True
        except (OSError,ValueError,TypeError,json.JSONDecodeError):
            pass
    ppp_clients=[x for x in clients if x.protocol in {"l2tp","sstp"} or x.client_type=="managed_nas"]
    active_sessions={}
    radius_query_available=radius_engine is not None
    if ppp_clients and radius_engine is not None:
        ips=sorted({x.tunnel_ip for x in ppp_clients})
        bind_values={f"ip{i}":ip for i,ip in enumerate(ips)}
        placeholders=",".join(":"+name for name in bind_values)
        sql=text("SELECT username,nasipaddress,framedipaddress,acctstarttime,acctupdatetime,acctinputoctets,acctoutputoctets,acctinputgigawords,acctoutputgigawords,acctsessiontime FROM radacct WHERE acctstoptime IS NULL AND (framedipaddress IN ("+placeholders+") OR nasipaddress IN ("+placeholders+"))")
        try:
            with radius_engine.connect() as conn:
                rows=conn.execute(sql,bind_values).mappings().all()
            for row in rows:
                framed_ip=str(row.get("framedipaddress") or "")
                nas_ip=str(row.get("nasipaddress") or "")
                # Prefer an exact framed-IP match for PPP VPN peers. Only Managed NAS
                # clients may additionally own sessions by their registered NAS tunnel IP.
                matched=[item for item in ppp_clients if framed_ip and framed_ip==item.tunnel_ip]
                if not matched and nas_ip:
                    matched=[item for item in ppp_clients
                             if item.client_type=="managed_nas" and nas_ip==item.tunnel_ip]
                for item in matched:
                    active_sessions.setdefault(item.id,[]).append(row)
        except Exception:
            active_sessions={}
            radius_query_available=False
    session_usernames=sorted({str(row.get("username") or "") for rows in active_sessions.values() for row in rows if row.get("username")})
    subscriber_by_username={item.username:item for item in db.query(Subscriber).filter(Subscriber.username.in_(session_usernames)).all()} if session_usernames else {}
    now=int(datetime.now(timezone.utc).timestamp())
    result=[]
    for item in clients:
        data={"id":item.id,"protocol":item.protocol,"tunnel_state":"unknown",
              "last_handshake":item.last_handshake_at.isoformat() if item.last_handshake_at else None,
              "rx_bytes":int(item.rx_bytes or 0),"tx_bytes":int(item.tx_bytes or 0),
              "active_sessions":0,"last_activity":None,"ping_state":"not_tested"}
        if item.protocol=="wireguard":
            peer=wg_peers.get(item.client_public_key)
            if peer:
                handshake=int(peer.get("latest_handshake") or 0)
                data.update({"last_handshake":datetime.fromtimestamp(handshake,timezone.utc).isoformat() if handshake else None,
                             "rx_bytes":int(peer.get("rx_bytes") or 0),"tx_bytes":int(peer.get("tx_bytes") or 0),
                             "tunnel_state":"online" if handshake and now-handshake<=180 else "stale"})
            elif wg_available:
                data["tunnel_state"]="offline"
        else:
            sessions=active_sessions.get(item.id,[])
            data["active_sessions"]=len(sessions)
            data["tunnel_state"]="online" if sessions else ("offline" if radius_query_available else "unknown")
            if sessions:
                data["rx_bytes"]=sum((int(row.get("acctinputgigawords") or 0)<<32)+int(row.get("acctinputoctets") or 0) for row in sessions)
                data["tx_bytes"]=sum((int(row.get("acctoutputgigawords") or 0)<<32)+int(row.get("acctoutputoctets") or 0) for row in sessions)
                activity=[row.get("acctupdatetime") or row.get("acctstarttime") for row in sessions]
                activity=[value for value in activity if value is not None]
                latest_activity=max(activity,key=lambda value:value.isoformat() if hasattr(value,"isoformat") else str(value)) if activity else None
                data["last_activity"]=latest_activity.isoformat() if hasattr(latest_activity,"isoformat") else (str(latest_activity) if latest_activity is not None else None)
                details=[]
                for row in sessions:
                    username=str(row.get("username") or "")
                    subscriber=subscriber_by_username.get(username)
                    started=row.get("acctstarttime")
                    details.append({
                        "username":username,
                        "full_name":subscriber.full_name if subscriber else None,
                        "phone":subscriber.phone if subscriber else None,
                        "framed_ip":str(row.get("framedipaddress") or ""),
                        "started_at":started.isoformat() if hasattr(started,"isoformat") else (str(started) if started else None),
                        "session_seconds":int(row.get("acctsessiontime") or 0),
                        "rx_bytes":(int(row.get("acctinputgigawords") or 0)<<32)+int(row.get("acctinputoctets") or 0),
                        "tx_bytes":(int(row.get("acctoutputgigawords") or 0)<<32)+int(row.get("acctoutputoctets") or 0),
                    })
                data["sessions"]=details
            else:
                data["sessions"]=[]
        result.append(data)
    return {"items":result,"wireguard_available":wg_available,
            "radius_available":radius_query_available,
            "checked_at":datetime.now(timezone.utc).isoformat()}

@app.post("/api/vpn/clients",status_code=201)
def create_vpn_client(payload:VPNClientIn,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    router=db.get(MikrotikRouter,payload.router_id)
    if router is None or not router.active:
        raise HTTPException(404,"جهاز MikroTik غير موجود أو موقوف")
    if router.vpn_protocol or db.query(VPNClient.id).filter_by(router_id=router.id).first():
        raise HTTPException(409,"هذا الراوتر لديه ربط VPN مسبق؛ احذف الربط الحالي أولاً")
    settings=db.query(VPNServerSetting).filter_by(protocol=payload.protocol).first()
    if settings is None:
        raise HTTPException(409,"احفظ إعدادات خادم هذا البروتوكول أولاً قبل إضافة العميل")
    endpoint=_validate_vpn_endpoint(payload.endpoint)
    try:
        address=ipaddress.ip_address(payload.tunnel_ip.strip())
        pool=ipaddress.ip_network(settings.client_pool,strict=False)
        server_ip=ipaddress.ip_interface(settings.server_interface).ip
        if address.version!=4 or address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError()
        if address not in pool or address==server_ip:
            raise HTTPException(422,"عنوان Tunnel IP يجب أن يقع داخل مجال العملاء المحفوظ للخادم وألا يساوي عنوان الخادم")
    except ValueError:
        raise HTTPException(422,"عنوان Tunnel IP أو مجال العملاء غير صالح")
    if db.query(VPNClient.id).filter_by(protocol=payload.protocol,tunnel_ip=str(address)).first():
        raise HTTPException(409,"عنوان Tunnel IP مستخدم مسبقاً لهذا البروتوكول")
    if payload.endpoint_port!=settings.listen_port:
        raise HTTPException(422,"منفذ العميل يجب أن يطابق منفذ الاستماع المحفوظ لخادم VPN")
    if payload.protocol=="wireguard":
        if not settings.public_key or payload.server_public_key.strip()!=settings.public_key:
            raise HTTPException(422,"المفتاح العام لخادم WireGuard لا يطابق المفتاح المحفوظ في إعدادات الخادم")
    if payload.protocol in {"l2tp","sstp"}:
        if not payload.username.strip() or len(payload.password)<12:
            raise HTTPException(422,"اسم مستخدم وكلمة مرور VPN قوية من 12 حرفاً مطلوبان")
    if payload.protocol=="l2tp":
        if len(payload.ipsec_secret)<16:
            raise HTTPException(422,"مفتاح IPsec يجب ألا يقل عن 16 حرفاً")
        key=os.getenv("RADIUS_FERNET_KEY","")
        try:
            server_psk=Fernet(key.encode()).decrypt(settings.encrypted_secret.encode()).decode("utf-8")
        except (InvalidToken,ValueError,AttributeError):
            raise HTTPException(409,"احفظ مفتاح IPsec لخادم L2TP أولاً")
        if not hmac.compare_digest(server_psk,payload.ipsec_secret):
            raise HTTPException(422,"مفتاح IPsec للعميل يجب أن يطابق المفتاح المشترك لخادم L2TP")
    radius_required=payload.protocol in {"l2tp","sstp"} or payload.client_type=="managed_nas"
    if radius_required and radius_engine is None:
        raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ؛ لا يمكن تسجيل بيانات مصادقة VPN وNAS")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    credentials={"username":payload.username.strip(),"password":payload.password,"ipsec_secret":payload.ipsec_secret}
    client_public=""
    radius_secret=os.urandom(32).hex() if payload.client_type=="managed_nas" else ""
    if radius_secret:
        credentials["radius_secret"]=radius_secret
    if payload.protocol=="wireguard":
        pair=x25519.X25519PrivateKey.generate()
        private_raw=pair.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
        public_raw=pair.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        credentials["client_private_key"]=base64.b64encode(private_raw).decode()
        client_public=base64.b64encode(public_raw).decode()
    encrypted=Fernet(key.encode()).encrypt(json.dumps(credentials).encode()).decode()
    service=VpnProvisioningService(db,MikrotikRouter,key,VPNClient)
    api_port,winbox_port=service.allocate_ports()
    item=VPNClient(router_id=router.id,name=payload.name.strip(),protocol=payload.protocol,
        client_type=payload.client_type,tunnel_ip=str(address),endpoint=endpoint,
        endpoint_port=payload.endpoint_port,server_public_key=settings.public_key if payload.protocol=="wireguard" else "",
        client_public_key=client_public,encrypted_credentials=encrypted,status="pending")
    router.vpn_protocol=payload.protocol
    router.vpn_ip=str(address)
    router.wg_public_key=client_public if payload.protocol=="wireguard" else ""
    router.encrypted_wg_private_key=service.encrypt(credentials["client_private_key"]) if payload.protocol=="wireguard" else ""
    router.vpn_username=payload.username.strip() if payload.protocol in {"l2tp","sstp"} else ""
    router.encrypted_vpn_password=service.encrypt(payload.password) if payload.protocol in {"l2tp","sstp"} else ""
    router.remote_api_port=api_port
    router.remote_winbox_port=winbox_port
    router.connection_status="pending"
    router.last_seen_at=None
    router.remote_forward_active=False
    router.remote_access_cidr=""
    router.remote_winbox_enabled=True
    db.add(item)
    db.flush()
    radius_inserted=False
    try:
        if radius_required:
            with radius_engine.begin() as conn:
                if payload.protocol in {"l2tp","sstp"}:
                    existing_user=conn.execute(text("SELECT id FROM radcheck WHERE username=:username LIMIT 1"),
                                               {"username":payload.username.strip()}).first()
                    if existing_user:
                        raise HTTPException(409,"اسم مستخدم VPN موجود مسبقاً في FreeRADIUS")
                    conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:username,'Cleartext-Password',':=',:password)"),
                                 {"username":payload.username.strip(),"password":payload.password})
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:username,'Framed-IP-Address',':=',:ip)"),
                                 {"username":payload.username.strip(),"ip":str(address)})
                if payload.client_type=="managed_nas":
                    existing_nas=conn.execute(text("SELECT id FROM nas WHERE nasname=:ip LIMIT 1"),
                                              {"ip":str(address)}).first()
                    if existing_nas:
                        raise HTTPException(409,"عنوان Tunnel IP مسجل مسبقاً كجهاز NAS في FreeRADIUS")
                    conn.execute(text("INSERT INTO nas (nasname,shortname,type,secret,description) VALUES (:ip,:short,'mikrotik',:secret,:description)"),
                                 {"ip":str(address),"short":"rmp-vpn-"+str(item.id),
                                  "secret":radius_secret,"description":"RMP VPN Client "+str(item.id)})
            radius_inserted=True
        db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.client_created",target=item.name,
            details=f"router={router.name};protocol={item.protocol};type={item.client_type};tunnel_ip={item.tunnel_ip}"))
        db.commit()
        db.refresh(item)
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        if radius_inserted:
            try:
                with radius_engine.begin() as conn:
                    if payload.protocol in {"l2tp","sstp"}:
                        conn.execute(text("DELETE FROM radcheck WHERE username=:username AND attribute='Cleartext-Password' AND value=:password"),
                                     {"username":payload.username.strip(),"password":payload.password})
                        conn.execute(text("DELETE FROM radreply WHERE username=:username AND attribute='Framed-IP-Address' AND value=:ip"),
                                     {"username":payload.username.strip(),"ip":str(address)})
                    if payload.client_type=="managed_nas":
                        conn.execute(text("DELETE FROM nas WHERE nasname=:ip AND description=:description"),
                                     {"ip":str(address),"description":"RMP VPN Client "+str(item.id)})
            except Exception:
                pass
        raise HTTPException(503,"تعذرت مزامنة بيانات عميل VPN مع قاعدة FreeRADIUS؛ لم يتم اعتماد الإضافة")
    radius_ready=_vpn_radius_restart() if radius_required else True
    message="تم تسجيل العميل وتشفير بياناته ومزامنة RADIUS."
    if radius_required and not radius_ready:
        message+=" تمت كتابة السجلات في قاعدة RADIUS لكن تعذر إعادة تشغيل FreeRADIUS؛ أعد تشغيله لتحميل NAS الجديد."
    return {"id":item.id,"name":item.name,"protocol":item.protocol,"client_type":item.client_type,
            "tunnel_ip":item.tunnel_ip,"status":item.status,"radius_ready":radius_ready,
            "message":message}

@app.post("/api/vpn/clients/{client_id}/ping")
def ping_vpn_client(client_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    item=db.get(VPNClient,client_id)
    if item is None: raise HTTPException(404,"عميل VPN غير موجود")
    try:
        target=ipaddress.ip_address(item.tunnel_ip)
        if target.version!=4 or target.is_unspecified or target.is_multicast or target.is_loopback:
            raise ValueError()
    except ValueError:
        raise HTTPException(422,"عنوان النفق المخزن غير صالح للفحص")
    ping_bin=shutil.which("ping")
    if not ping_bin:
        raise HTTPException(503,"أداة ping غير مثبتة على خادم Ubuntu")
    try:
        result=subprocess.run([ping_bin,"-n","-c","3","-W","2","-w","8",str(target)],
            capture_output=True,text=True,timeout=10,check=False)
    except subprocess.TimeoutExpired:
        return {"client_id":item.id,"target":str(target),"reachable":False,
                "packet_loss_percent":100,"latency_ms":None,"status":"timeout",
                "message":"انتهت مهلة اختبار Ping دون استجابة"}
    output=(result.stdout or "")+"\n"+(result.stderr or "")
    loss_match=re.search(r"(\d+(?:\.\d+)?)%\s*packet loss",output,re.I)
    latency_match=re.search(r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*[\d.]+/([\d.]+)/",output,re.I)
    loss=float(loss_match.group(1)) if loss_match else (0.0 if result.returncode==0 else 100.0)
    latency=float(latency_match.group(1)) if latency_match and loss<100 else None
    reachable=result.returncode==0 and loss<100
    return {"client_id":item.id,"target":str(target),"reachable":reachable,
            "packet_loss_percent":loss,"latency_ms":latency,
            "status":"reachable" if reachable else "unreachable",
            "message":"تم استلام رد Ping" if reachable else "لا توجد استجابة من عنوان النفق"}


@app.get("/api/vpn/clients/{client_id}/routeros-script")
def vpn_client_routeros_script(client_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    item=db.get(VPNClient,client_id)
    if item is None:
        raise HTTPException(404,"عميل VPN غير موجود")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    try:
        credentials=json.loads(Fernet(key.encode()).decrypt(item.encrypted_credentials.encode()).decode())
    except (InvalidToken,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"تعذر فك تشفير بيانات VPN")
    settings=db.query(VPNServerSetting).filter_by(protocol=item.protocol).first()
    if settings is None:
        raise HTTPException(409,"إعدادات خادم VPN غير موجودة")
    server_ip=str(ipaddress.ip_interface(settings.server_interface).ip)
    def q(value):
        return '"'+str(value).replace("\\","\\\\").replace('"','\\"')+'"'
    iface="rmp-"+item.protocol+"-"+str(item.id)
    if item.protocol=="wireguard":
        script=(f"/ip address remove [find interface={q(iface)}]\n"
                f"/interface wireguard remove [find name={q(iface)}]\n"
                f"/interface wireguard add name={q(iface)} private-key={q(credentials['client_private_key'])} comment={q('RADIUS Manager Pro')}\n"
                f"/ip address add address={q(item.tunnel_ip+'/32')} interface={q(iface)}\n"
                f"/interface wireguard peers add interface={q(iface)} public-key={q(item.server_public_key)} endpoint-address={q(item.endpoint)} endpoint-port={item.endpoint_port} allowed-address={q(server_ip+'/32')} persistent-keepalive=25")
        warning="تحقق من إضافة المفتاح العام للعميل إلى Peer الخادم وتطبيق إعداد WireGuard؛ عنوان الخادم داخل النفق مضاف إلى Allowed Address."
    elif item.protocol=="l2tp":
        ipsec_secret=credentials.get("ipsec_secret","")
        if not ipsec_secret and settings.encrypted_secret:
            try:
                ipsec_secret=Fernet(key.encode()).decrypt(settings.encrypted_secret.encode()).decode("utf-8")
            except (InvalidToken,UnicodeDecodeError):
                raise HTTPException(503,"تعذر فك تشفير مفتاح IPsec المشترك")
        if not ipsec_secret:
            raise HTTPException(409,"مفتاح IPsec المشترك غير متوفر لهذا العميل")
        script=f"/interface l2tp-client remove [find name={q(iface)}]\n/interface l2tp-client add name={q(iface)} connect-to={q(item.endpoint)} port={item.endpoint_port} user={q(credentials['username'])} password={q(credentials['password'])} use-ipsec=yes ipsec-secret={q(ipsec_secret)} profile=default-encryption add-default-route=no disabled=no"
        warning="يجب تشغيل strongSwan وACCEL-PPP L2TP على الخادم قبل تنفيذ الأمر."
    else:
        script=f"/interface sstp-client remove [find name={q(iface)}]\n/interface sstp-client add name={q(iface)} connect-to={q(item.endpoint)} port={item.endpoint_port} user={q(credentials['username'])} password={q(credentials['password'])} profile=default-encryption add-default-route=no verify-server-certificate=yes disabled=no"
        warning="تأكد من صلاحية شهادة TLS واسم النطاق الموثوق وتشغيل ACCEL-PPP SSTP."
    script += ("\n/ip service set api address="+q(server_ip+"/32")+" disabled=no"
               +"\n/ip service set winbox address="+q(server_ip+"/32")+" port=8291 disabled=no"
               +"\n/ip firewall filter remove [find comment=RMP-VPN-MGMT]"
               +"\n/ip firewall filter remove [find comment=RMP-DENY-WAN-MGMT]"
               +"\n/ip firewall filter add chain=input protocol=tcp dst-port=8728,8291 action=drop comment=RMP-DENY-WAN-MGMT place-before=0"
               +"\n/ip firewall filter add chain=input src-address="+q(server_ip+"/32")+" protocol=tcp dst-port=8728,8291 action=accept comment=RMP-VPN-MGMT place-before=0")
    if item.client_type=="managed_nas":
        radius_secret=credentials.get("radius_secret","")
        if not radius_secret:
            raise HTTPException(409,"سر RADIUS الخاص بهذا الراوتر غير موجود؛ أعد إنشاء عميل Managed NAS")
        coa_port=_radius_coa_port()
        script += ("\n/radius remove [find comment="+q("RADIUS MANAGER PRO VPN "+str(item.id))+"]"
                   "\n/radius add address="+q(server_ip)+" secret="+q(radius_secret)+
                   " service=ppp,hotspot,login src-address="+q(item.tunnel_ip)+
                   " timeout=3s comment="+q("RADIUS MANAGER PRO VPN "+str(item.id))+
                   "\n/radius incoming set accept=yes port="+str(coa_port)+
                   "\n/ppp aaa set use-radius=yes accounting=yes interim-update=5m"+
                   "\n/ip hotspot profile set [find] use-radius=yes")
        warning += " أُضيف إعداد RADIUS للراوتر؛ شغّل الأمر على MikroTik لتفعيل Managed NAS وPPP/Hotspot."
    else:
        warning += " نوع Monitor Only لا يضيف الراوتر إلى RADIUS ولا يفعّل إدارة المشتركين."
    return {"client_id":item.id,"protocol":item.protocol,"routeros_script":script,
            "one_line_command":script.replace("\n",";"),"client_public_key":item.client_public_key,
            "radius_enabled":item.client_type=="managed_nas","radius_server_ip":server_ip,
            "warning":warning}

@app.delete("/api/vpn/clients/{client_id}")
def delete_vpn_client(client_id:int,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    item=db.get(VPNClient,client_id)
    if item is None:
        raise HTTPException(404,"عميل VPN غير موجود")
    router_id=item.router_id
    client_protocol=item.protocol
    router_record=db.get(MikrotikRouter,router_id)
    radius_required=item.protocol in {"l2tp","sstp"} or item.client_type=="managed_nas"
    credentials={}
    if radius_required:
        key=os.getenv("RADIUS_FERNET_KEY","")
        if not key or radius_engine is None:
            raise HTTPException(503,"تعذر الوصول إلى بيانات FreeRADIUS لإزالة العميل بأمان")
        try:
            credentials=json.loads(Fernet(key.encode()).decrypt(item.encrypted_credentials.encode()).decode())
        except (InvalidToken,ValueError,json.JSONDecodeError):
            raise HTTPException(503,"تعذر فك تشفير بيانات العميل؛ لم يتم حذف سجلات RADIUS")
    if router_record is not None and router_record.remote_forward_active:
        server_settings=db.query(VPNServerSetting).filter_by(protocol=router_record.vpn_protocol).first()
        if server_settings is None:
            raise HTTPException(503,"تعذر تحديد بوابة VPN لإزالة قواعد الوصول البعيد؛ لم يتم حذف العميل")
        try:
            forward_interface=ipaddress.ip_interface(server_settings.server_interface)
            forward_gateway=str(forward_interface.ip)
            forward_network=str(forward_interface.network)
            _remote_port_forward_control("deactivate",router_record,forward_gateway,forward_network,router_record.remote_access_cidr,router_record.remote_winbox_enabled)
        except Exception as exc:
            raise HTTPException(503,"تعذر إزالة قواعد تحويل المنافذ؛ لم يتم حذف عميل VPN لتجنب ترك قواعد يتيمة") from exc
        router_record.remote_forward_active=False
        db.commit()
    if radius_required:
        try:
            with radius_engine.begin() as conn:
                if item.protocol in {"l2tp","sstp"}:
                    conn.execute(text("DELETE FROM radcheck WHERE username=:username AND attribute='Cleartext-Password' AND value=:password"),
                                 {"username":credentials.get("username",""),"password":credentials.get("password","")})
                    conn.execute(text("DELETE FROM radreply WHERE username=:username AND attribute='Framed-IP-Address' AND value=:ip"),
                                 {"username":credentials.get("username",""),"ip":item.tunnel_ip})
                if item.client_type=="managed_nas":
                    conn.execute(text("DELETE FROM nas WHERE nasname=:ip AND description=:description"),
                                 {"ip":item.tunnel_ip,"description":"RMP VPN Client "+str(item.id)})
        except Exception:
            raise HTTPException(503,"تعذر حذف سجلات RADIUS؛ لم يتم حذف عميل VPN من النظام")
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.client_deleted",target=item.name,
        details=f"protocol={item.protocol};router_id={item.router_id};tunnel_ip={item.tunnel_ip}"))
    db.delete(item)
    try:
        db.commit()
    except Exception:
        db.rollback()
        if radius_required:
            try:
                with radius_engine.begin() as conn:
                    if item.protocol in {"l2tp","sstp"}:
                        conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:username,'Cleartext-Password',':=',:password)"),
                                     {"username":credentials.get("username",""),"password":credentials.get("password","")})
                        conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:username,'Framed-IP-Address',':=',:ip)"),
                                     {"username":credentials.get("username",""),"ip":item.tunnel_ip})
                    if item.client_type=="managed_nas":
                        conn.execute(text("INSERT INTO nas (nasname,shortname,type,secret,description) VALUES (:ip,:short,'mikrotik',:secret,:description)"),
                                     {"ip":item.tunnel_ip,"short":"rmp-vpn-"+str(item.id),
                                      "secret":credentials.get("radius_secret",""),"description":"RMP VPN Client "+str(item.id)})
            except Exception:
                pass
        raise HTTPException(503,"تعذر حذف عميل VPN من قاعدة النظام؛ تمت محاولة استعادة سجلات RADIUS")
    router=db.get(MikrotikRouter,router_id)
    if router is not None:
        router.vpn_protocol=None
        router.vpn_ip=None
        router.wg_public_key=""
        router.encrypted_wg_private_key=""
        router.vpn_username=""
        router.encrypted_vpn_password=""
        router.remote_api_port=None
        router.remote_winbox_port=None
        router.remote_forward_active=False
        router.remote_access_cidr=""
        router.remote_winbox_enabled=True
        router.connection_status="pending"
        router.last_seen_at=None
        db.commit()
    radius_ready=_vpn_radius_restart() if radius_required else True
    server_config_ready=False
    try:
        if client_protocol=="wireguard":
            wireguard_server_action({"action":"apply"},request,db)
        elif client_protocol=="sstp":
            accel_result=_apply_accel_ppp_configuration("sstp",request,db)
            server_config_ready=accel_result["state"] in {"applied","configured"}
        else:
            server_config_ready=True
    except Exception:
        server_config_ready=False
    return {"deleted":True,"client_id":client_id,"radius_ready":radius_ready,
            "server_config_ready":server_config_ready,
            "message":"تم حذف سجل العميل وتنظيف بيانات الراوتر. "+("تم تحديث إعداد الخادم." if server_config_ready else "تعذر تحديث إعداد الخادم؛ تحقق من حالة مدير VPN.")+(" تم تحديث FreeRADIUS." if radius_ready else " تعذر إعادة تحميل FreeRADIUS.")}

def _validate_vpn_endpoint(value:str):
    value=value.strip()
    if not value:
        return ""
    if any(ch in value for ch in "/\\\\?#@ "):
        raise HTTPException(422,"عنوان الخادم يجب أن يكون IP أو اسم نطاق فقط")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        if len(value)>253 or not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*",value):
            raise HTTPException(422,"اسم نطاق الخادم غير صالح")
        return value.lower()

def _vpn_server_public(item:VPNServerSetting):
    return {"protocol":item.protocol,"endpoint":item.endpoint,"listen_port":item.listen_port,
            "server_interface":item.server_interface,"client_pool":item.client_pool,
            "dns_servers":item.dns_servers,"mtu":item.mtu,"domain":item.domain,
            "certificate_path":item.certificate_path,"certificate_key_path":item.certificate_key_path,"public_key":item.public_key,
            "service_state":"not_installed_or_unverified","updated_at":item.updated_at.isoformat() if item.updated_at else None}

@app.post("/api/vpn/server-actions/wireguard")
def wireguard_server_action(payload:dict,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    action=payload.get("action") if isinstance(payload,dict) else None
    if action not in {"status","peers","start","stop","restart","apply"}:
        raise HTTPException(422,"إجراء WireGuard غير مسموح")
    config_input=None
    if action=="apply":
        settings=db.query(VPNServerSetting).filter_by(protocol="wireguard").first()
        if settings is None or not settings.encrypted_private_key:
            raise HTTPException(409,"احفظ إعدادات خادم WireGuard أولاً")
        key=os.getenv("RADIUS_FERNET_KEY","")
        if not key:
            raise HTTPException(503,"مفتاح تشفير إعدادات VPN غير مهيأ")
        try:
            raw=Fernet(key.encode()).decrypt(settings.encrypted_private_key.encode())
            private_key=base64.b64decode(raw,validate=True).decode("ascii")
        except (InvalidToken,ValueError):
            raise HTTPException(503,"تعذر فك تشفير مفتاح WireGuard؛ تحقق من RADIUS_FERNET_KEY")
        lines=["[Interface]","Address = "+settings.server_interface,
               "ListenPort = "+str(settings.listen_port),"PrivateKey = "+private_key,
               "MTU = "+str(settings.mtu)]
        clients=db.query(VPNClient).filter_by(protocol="wireguard").order_by(VPNClient.id.asc()).all()
        for client in clients:
            if not client.client_public_key:
                continue
            try:
                address=ipaddress.ip_address(client.tunnel_ip)
                validate_public=base64.b64decode(client.client_public_key,validate=True)
                if address.version!=4 or len(validate_public)!=32:
                    continue
                if address not in ipaddress.ip_network(settings.client_pool,strict=False):
                    raise HTTPException(409,"عنوان عميل WireGuard خارج مجال عناوين الخادم: "+str(client.id))
            except (ValueError,TypeError):
                continue
            lines.extend(["","[Peer]","# Managed client "+str(client.id),
                          "PublicKey = "+client.client_public_key,
                          "AllowedIPs = "+str(address)+"/32"])
        config_input="\n".join(lines)+"\n"
    request_data={"action":action}
    if action=="apply":
        request_data["config"]=config_input
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
            control.settimeout(100)
            control.connect("/run/rmp-vpn-wireguard.sock")
            control.sendall((json.dumps(request_data)+"\n").encode("utf-8"))
            chunks=[]
            while True:
                part=control.recv(8192)
                if not part:
                    break
                chunks.append(part)
                if b"\n" in part:
                    break
        result=json.loads(b"".join(chunks).split(b"\n",1)[0].decode("utf-8"))
    except (FileNotFoundError,ConnectionRefusedError,TimeoutError,OSError,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"مدير WireGuard غير مثبت أو لم يستجب؛ شغّل مثبت مدير VPN أولاً")
    if not result.get("success"):
        raise HTTPException(503,"تعذر تنفيذ إجراء WireGuard. تحقق من تثبيت المدير وحالة الخدمة وسجلات النظام.")
    if action=="peers":
        try:
            peers=json.loads(result.get("output","[]"))
        except (ValueError,TypeError):
            raise HTTPException(503,"تعذر تحليل بيانات أقران WireGuard")
        if not isinstance(peers,list):
            raise HTTPException(503,"بيانات أقران WireGuard غير صالحة")
        return {"action":"peers","peers":peers}
    if action=="status":
        output=result.get("output","").strip()
        state=output if output in {"active","inactive","failed","activating","deactivating"} else "unknown"
        return {"action":"status","service_state":state}
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.wireguard."+action,
                      target="wg0",details="WireGuard service action requested"))
    db.commit()
    return {"action":action,"success":True,
            "message":"تم إرسال إعداد WireGuard إلى المدير الآمن؛ تحقق من الحالة قبل اعتبار النفق متصلاً."}

@app.post("/api/vpn/server-actions/accel-ppp")
def accel_ppp_server_action(payload:dict,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    action=payload.get("action") if isinstance(payload,dict) else None
    protocol=payload.get("protocol","l2tp") if isinstance(payload,dict) else "l2tp"
    if action not in {"status","validate","apply","start","stop","restart"}:
        raise HTTPException(422,"إجراء ACCEL-PPP غير مسموح")
    if protocol not in {"l2tp","sstp"}:
        raise HTTPException(422,"بروتوكول ACCEL-PPP غير صالح")
    config=None
    if action=="apply":
        # ACCEL-PPP is one daemon: build one aggregate config from every saved
        # L2TP/SSTP profile instead of replacing the other protocol on each Apply.
        settings_rows=db.query(VPNServerSetting).filter(
            VPNServerSetting.protocol.in_(["l2tp","sstp"])
        ).all()
        settings_by_protocol={item.protocol:item for item in settings_rows}
        if protocol not in settings_by_protocol:
            raise HTTPException(409,"احفظ إعدادات خادم البروتوكول أولاً")
        radius_secret=os.getenv("RMP_ACCEL_RADIUS_SECRET","")
        if len(radius_secret)<16 or not re.fullmatch(r"[A-Za-z0-9._!@#$%^&*()+-]{16,128}",radius_secret):
            raise HTTPException(503,"اضبط RMP_ACCEL_RADIUS_SECRET بقيمة قوية من 16 إلى 128 محرفاً آمناً، وتأكد من تطابقها مع عميل FreeRADIUS المحلي.")
        configured=[]
        for name in ("l2tp","sstp"):
            item=settings_by_protocol.get(name)
            if item is None:
                continue
            try:
                network=ipaddress.ip_network(item.client_pool,strict=False)
                interface=ipaddress.ip_interface(item.server_interface)
                if network.version!=4 or interface.version!=4 or interface.ip not in network:
                    raise ValueError()
                first=int(network.network_address)+2
                last=int(network.broadcast_address)-1
                if last<=first or interface.ip in {ipaddress.IPv4Address(first),ipaddress.IPv4Address(last)}:
                    raise ValueError()
            except ValueError:
                raise HTTPException(422,"تحقق من شبكة العملاء وعنوان واجهة الخادم في إعدادات "+name.upper())
            if not 576<=item.mtu<=9000:
                raise HTTPException(422,"قيمة MTU غير صالحة في إعدادات "+name.upper())
            dns=[x.strip() for x in item.dns_servers.split(",") if x.strip()]
            if not dns or len(dns)>2:
                raise HTTPException(422,"أدخل خادم DNS واحداً أو اثنين في إعدادات "+name.upper())
            try:
                dns=[str(ipaddress.ip_address(x)) for x in dns]
            except ValueError:
                raise HTTPException(422,"عنوان DNS غير صالح في إعدادات "+name.upper())
            if name=="sstp":
                if not item.domain or not item.certificate_path or not item.certificate_key_path:
                    raise HTTPException(409,"أدخل النطاق ومساري شهادة SSTP والمفتاح الخاص أولاً")
                if not os.path.isfile(item.certificate_path) or not os.path.isfile(item.certificate_key_path):
                    raise HTTPException(409,"ملفا شهادة SSTP والمفتاح الخاص غير موجودين فعلياً على خادم Ubuntu")
            configured.append({
                "protocol":name,"settings":item,"network":network,"interface":interface,
                "first":ipaddress.IPv4Address(first),"last":ipaddress.IPv4Address(last),"dns":dns
            })
        gateway=str(configured[0]["interface"].ip)
        dns_servers=configured[0]["dns"]
        if any(str(row["interface"].ip)!=gateway for row in configured):
            raise HTTPException(422,"لأن L2TP وSSTP يعملان على خدمة واحدة، يجب أن يستخدم البروتوكولان عنوان بوابة VPN نفسه.")
        if any(row["dns"]!=dns_servers for row in configured):
            raise HTTPException(422,"وحّد عناوين DNS بين L2TP وSSTP قبل تطبيق الإعداد الموحّد.")
        modules=["log_file"]+[row["protocol"] for row in configured]+["auth_mschap_v2","radius","ippool"]
        mtu=min(row["settings"].mtu for row in configured)
        lines=["[modules]",*modules,"","[core]","log-error=/var/log/accel-ppp/core.log","thread-count=4",
               "","[ppp]","verbose=1","min-mtu=1280","mtu="+str(min(mtu,1452)),
               "mru="+str(min(mtu,1452)),"ipv4=require","ipv6=deny",
               "lcp-echo-interval=20","lcp-echo-timeout=120"]
        for row in configured:
            name=row["protocol"]
            item=row["settings"]
            lines.extend(["","["+name+"]","verbose=1","bind=0.0.0.0",
                          "port="+str(item.listen_port),"ip-pool=rmp_"+name])
            if name=="sstp":
                lines.extend(["ssl-protocol=tls1.2,tls1.3","accept=ssl",
                              "ssl-pemfile="+item.certificate_path,
                              "ssl-keyfile="+item.certificate_key_path,
                              "host-name="+item.domain])
        lines.extend(["","[radius]","nas-identifier=radius-manager-pro",
                      "nas-ip-address=127.0.0.1",
                      "server=127.0.0.1,"+radius_secret+",auth-port=1812,acct-port=1813,req-limit=50",
                      "acct-interim-interval=300","","[ip-pool]","gw-ip-address="+gateway])
        for row in configured:
            lines.append(str(row["first"])+"-"+str(row["last"])+",rmp_"+row["protocol"])
        lines.extend(["","[dns]"])
        for i,value in enumerate(dns_servers,1):
            lines.append("dns"+str(i)+"="+value)
        config="\n".join(lines)+"\n"
    if protocol=="l2tp" and action in {"start","restart"}:
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as check:
                check.settimeout(10)
                check.connect("/run/rmp-vpn-accel-ppp.sock")
                check.sendall((json.dumps({"action":"ipsec-status"})+"\n").encode("utf-8"))
                raw=check.recv(8192)
            ipsec_result=json.loads(raw.split(b"\n",1)[0].decode("utf-8"))
            if not ipsec_result.get("success") or ipsec_result.get("output","").strip()!="active":
                raise HTTPException(409,"يجب تطبيق إعدادات IPsec وتشغيل strongSwan قبل تشغيل خادم L2TP.")
        except HTTPException: raise
        except (OSError,ValueError,json.JSONDecodeError):
            raise HTTPException(503,"تعذر التحقق من حالة strongSwan قبل تشغيل L2TP")
    request_data={"action":action}
    if action=="apply":
        request_data["config"]=config
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
            control.settimeout(100)
            control.connect("/run/rmp-vpn-accel-ppp.sock")
            control.sendall((json.dumps(request_data)+"\n").encode("utf-8"))
            chunks=[]
            while True:
                part=control.recv(8192)
                if not part: break
                chunks.append(part)
                if b"\n" in part: break
        result=json.loads(b"".join(chunks).split(b"\n",1)[0].decode("utf-8"))
    except (FileNotFoundError,ConnectionRefusedError,TimeoutError,OSError,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"مدير ACCEL-PPP غير مثبت أو مقبس التحكم غير متاح؛ نفّذ تحديث النظام أولاً")
    if not result.get("success"):
        raise HTTPException(503,"تعذر تنفيذ إجراء ACCEL-PPP؛ تحقق من إعدادات الخادم وسجلات الخدمة.")
    output=result.get("output","").strip()
    if action=="status":
        state=output if output in {"active","inactive","failed","activating","deactivating"} else "unknown"
        return {"action":action,"service_state":state,"protocol":protocol}
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.accel_ppp."+action,
        target=protocol,details="ACCEL-PPP aggregate service action requested"))
    db.commit()
    return {"action":action,"success":True,"protocol":protocol,
            "configured_protocols":[row["protocol"] for row in configured] if action=="apply" else None,
            "message":output or "تم تنفيذ الإجراء. تحقق من حالة الخدمة والاتصال الفعلي."}

@app.post("/api/vpn/server-actions/ipsec")
def l2tp_ipsec_action(payload:dict,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    action=payload.get("action") if isinstance(payload,dict) else None
    if action not in {"status","apply","start","stop","restart"}:
        raise HTTPException(422,"إجراء IPsec غير مسموح")
    ipsec_config=None
    ipsec_secrets=None
    if action=="apply":
        settings=db.query(VPNServerSetting).filter_by(protocol="l2tp").first()
        if settings is None or not settings.encrypted_secret:
            raise HTTPException(409,"احفظ إعدادات L2TP/IPsec ومفتاحه المشترك أولاً")
        key=os.getenv("RADIUS_FERNET_KEY","")
        if not key:
            raise HTTPException(503,"مفتاح تشفير إعدادات VPN غير مهيأ")
        try:
            shared_secret=Fernet(key.encode()).decrypt(settings.encrypted_secret.encode()).decode("utf-8")
        except (InvalidToken,UnicodeDecodeError):
            raise HTTPException(503,"تعذر فك تشفير مفتاح IPsec")
        if not re.fullmatch(r"[A-Za-z0-9._!@#$%^&*()+,=-]{16,128}",shared_secret):
            raise HTTPException(422,"مفتاح IPsec يحتوي محارف غير مسموحة؛ استخدم 16 محرفاً أو أكثر دون أسطر أو اقتباس")
        ipsec_config="\n".join([
            "config setup",
            "    uniqueids=no",
            "",
            "conn rmp-l2tp",
            "    keyexchange=ikev1",
            "    authby=secret",
            "    type=transport",
            "    left=%defaultroute",
            "    leftprotoport=17/1701",
            "    right=%any",
            "    rightprotoport=17/1701",
            "    ike=aes256-sha256-modp2048,aes128-sha256-modp2048!",
            "    esp=aes256-sha256,aes128-sha256!",
            "    dpddelay=30s",
            "    dpdtimeout=120s",
            "    dpdaction=clear",
            "    rekey=no",
            "    auto=add",
            ""
        ])
        ipsec_secrets=': PSK "'+shared_secret+'"\n'
    request_data={"action":"ipsec-"+action}
    if action=="apply":
        request_data["ipsec_config"]=ipsec_config
        request_data["ipsec_secrets"]=ipsec_secrets
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
            control.settimeout(100)
            control.connect("/run/rmp-vpn-accel-ppp.sock")
            control.sendall((json.dumps(request_data)+"\n").encode("utf-8"))
            chunks=[]
            while True:
                part=control.recv(8192)
                if not part: break
                chunks.append(part)
                if b"\n" in part: break
        result=json.loads(b"".join(chunks).split(b"\n",1)[0].decode("utf-8"))
    except (FileNotFoundError,ConnectionRefusedError,TimeoutError,OSError,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"مدير IPsec غير مثبت أو مقبس التحكم غير متاح")
    if not result.get("success"):
        raise HTTPException(503,"تعذر تنفيذ إجراء IPsec؛ تحقق من تثبيت strongSwan وسجلاته")
    output=result.get("output","").strip()
    if action=="status":
        return {"action":action,"service_state":output if output in {"active","inactive","failed","activating","deactivating"} else "unknown"}
    if action=="stop":
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
                control.settimeout(10);control.connect("/run/rmp-vpn-accel-ppp.sock")
                control.sendall((json.dumps({"action":"status"})+"\n").encode())
                raw=control.recv(8192)
            active=json.loads(raw.split(b"\n",1)[0].decode()).get("output","")
            if active=="active":
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as protocol_check:
                    protocol_check.settimeout(10);protocol_check.connect("/run/rmp-vpn-accel-ppp.sock")
                    protocol_check.sendall((json.dumps({"action":"protocols"})+"\n").encode())
                    protocol_raw=protocol_check.recv(8192)
                protocol_response=json.loads(protocol_raw.split(b"\n",1)[0].decode())
                if not protocol_response.get("success"):
                    raise HTTPException(409,"تعذر تحديد البروتوكولات النشطة؛ لن يتم إيقاف IPsec أثناء تشغيل خادم VPN")
                active_protocols=json.loads(protocol_response.get("output","[]"))
                if "l2tp" in active_protocols:
                    raise HTTPException(409,"أوقف خادم L2TP أولاً قبل إيقاف IPsec")
        except HTTPException: raise
        except (OSError,ValueError,json.JSONDecodeError):
            raise HTTPException(503,"تعذر التحقق من حالة خادم VPN؛ لم يتم إيقاف IPsec")
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.ipsec."+action,
        target="l2tp",details="strongSwan service action requested"))
    db.commit()
    return {"action":action,"success":True,"message":output or "تم تنفيذ إجراء strongSwan."}

@app.get("/api/vpn/server-config/wireguard")
def preview_wireguard_server_config(request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    settings=db.query(VPNServerSetting).filter_by(protocol="wireguard").first()
    if settings is None or not settings.encrypted_private_key:
        raise HTTPException(409,"احفظ إعدادات خادم WireGuard أولاً")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير إعدادات VPN غير مهيأ")
    try:
        private_raw=Fernet(key.encode()).decrypt(settings.encrypted_private_key.encode())
        private_key=base64.b64decode(private_raw,validate=True)
        if len(private_key)!=32:
            raise ValueError()
    except (InvalidToken,ValueError):
        raise HTTPException(503,"تعذر فك تشفير مفتاح WireGuard؛ تحقق من RADIUS_FERNET_KEY")
    peers=[]
    rows=db.query(VPNClient).filter_by(protocol="wireguard").order_by(VPNClient.id.asc()).all()
    for item in rows:
        if not item.client_public_key:
            continue
        address=ipaddress.ip_address(item.tunnel_ip)
        if address.version!=4:
            continue
        peers.append({"client_id":item.id,"name":item.name,"router_id":item.router_id,
                      "public_key":item.client_public_key,"allowed_ips":f"{address}/32",
                      "status":"pending_not_connected"})
    config_lines=["# Generated by RADIUS MANAGER PRO - review before applying",
                  "[Interface]","Address = "+settings.server_interface,
                  "ListenPort = "+str(settings.listen_port),
                  "PrivateKey = [REDACTED - retained encrypted in database]",
                  "MTU = "+str(settings.mtu)]
    for peer in peers:
        config_lines.extend(["","[Peer]","# "+peer["name"],
                             "PublicKey = "+peer["public_key"],
                             "AllowedIPs = "+peer["allowed_ips"]])
    return {"protocol":"wireguard","interface":"wg0","config_preview":"\n".join(config_lines),
            "private_key_included":False,"peer_count":len(peers),"peers":peers,
            "service_state":"not_installed_or_unverified",
            "notice":"معاينة فقط؛ المفتاح الخاص محجوب ولا يتم تطبيق الإعداد على النظام."}

@app.post("/api/vpn/server-settings/wireguard/regenerate-keys")
def regenerate_wireguard_server_keys(request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    item=db.query(VPNServerSetting).filter_by(protocol="wireguard").first()
    if item is None or not item.encrypted_private_key:
        raise HTTPException(409,"احفظ إعدادات خادم WireGuard أولاً")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح التشفير RADIUS_FERNET_KEY غير مهيأ")
    try:
        pair=x25519.X25519PrivateKey.generate()
        private_raw=pair.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
        public_raw=pair.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        encrypted=Fernet(key.encode()).encrypt(base64.b64encode(private_raw)).decode()
    except Exception:
        raise HTTPException(503,"تعذر إنشاء مفاتيح WireGuard الجديدة")
    item.encrypted_private_key=encrypted
    item.public_key=base64.b64encode(public_raw).decode()
    # Keep every registered client's generated RouterOS script aligned with the
    # new server key. Existing running peers still need the updated script applied.
    updated_clients=db.query(VPNClient).filter_by(protocol="wireguard").update(
        {VPNClient.server_public_key:item.public_key},synchronize_session=False)
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.wireguard.keys_regenerated",
        target="wg0",details=f"Server keypair regenerated; {updated_clients} registered client profiles updated. Existing routers must reapply their generated scripts."))
    db.commit()
    db.refresh(item)
    return {"success":True,"public_key":item.public_key,
            "message":"تم توليد مفاتيح جديدة وتخزين المفتاح الخاص مشفراً. يجب تحديث المفتاح العام في جميع العملاء ثم تطبيق إعداد الخادم."}

@app.get("/api/vpn/server-settings/{protocol}")
def get_vpn_server_settings(protocol:str,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    if protocol not in {"wireguard","l2tp","sstp"}:
        raise HTTPException(422,"بروتوكول VPN غير صالح")
    item=db.query(VPNServerSetting).filter_by(protocol=protocol).first()
    if item is None:
        defaults={"wireguard":(51820,"10.254.254.1/24","10.254.254.0/24",1420),
                  "l2tp":(1701,"10.201.0.1/24","10.201.0.0/24",1400),
                  "sstp":(443,"10.202.0.1/24","10.202.0.0/24",1400)}
        port,interface,pool,mtu=defaults[protocol]
        return {"protocol":protocol,"endpoint":"","listen_port":port,"server_interface":interface,
                "client_pool":pool,"dns_servers":"1.1.1.1,8.8.8.8","mtu":mtu,"domain":"",
                "certificate_path":"","public_key":"","service_state":"not_configured"}
    return _vpn_server_public(item)

@app.put("/api/vpn/server-settings/{protocol}")
def save_vpn_server_settings(protocol:str,payload:VPNServerSettingIn,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    if protocol not in {"wireguard","l2tp","sstp"} or payload.protocol!=protocol:
        raise HTTPException(422,"بروتوكول VPN غير متطابق")
    endpoint=_validate_vpn_endpoint(payload.endpoint)
    try:
        interface=ipaddress.ip_interface(payload.server_interface.strip())
        pool=ipaddress.ip_network(payload.client_pool.strip(),strict=False)
        if interface.version!=4 or pool.version!=4 or interface.ip not in pool or interface.ip==pool.network_address or interface.ip==pool.broadcast_address:
            raise ValueError()
    except ValueError:
        raise HTTPException(422,"عنوان الخادم ومجال العملاء يجب أن يكونا IPv4 متوافقين ضمن الشبكة نفسها")
    dns=[]
    for value in payload.dns_servers.split(","):
        try:
            dns.append(str(ipaddress.ip_address(value.strip())))
        except ValueError:
            raise HTTPException(422,"عناوين DNS يجب أن تكون عناوين IP مفصولة بفواصل")
    if not dns or len(dns)>4:
        raise HTTPException(422,"حدد من 1 إلى 4 عناوين DNS")
    if protocol=="sstp":
        _validate_vpn_endpoint(payload.domain)
        for cert_path in (payload.certificate_path,payload.certificate_key_path):
            if not cert_path.startswith("/") or any(ch in cert_path for ch in "\n\r;") or ".." in cert_path.split("/"):
                raise HTTPException(422,"مسارا شهادة ومفتاح SSTP يجب أن يكونا مسارين مطلقين وآمنين على Ubuntu")
        if not payload.certificate_key_path:
            raise HTTPException(422,"مسار المفتاح الخاص لشهادة SSTP مطلوب")
    if protocol=="l2tp" and len(payload.shared_secret)<16:
        raise HTTPException(422,"مفتاح IPsec المشترك يجب ألا يقل عن 16 حرفاً")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح التشفير RADIUS_FERNET_KEY غير مهيأ")
    item=db.query(VPNServerSetting).filter_by(protocol=protocol).first()
    managed_routers=db.query(MikrotikRouter).filter_by(vpn_protocol=protocol).all()
    for managed_router in managed_routers:
        if managed_router.vpn_ip and ipaddress.ip_address(managed_router.vpn_ip) not in pool:
            raise HTTPException(409,"مجال العملاء الجديد لا يتضمن عنوان VPN للراوتر "+managed_router.name)
    if item:
        try:
            old_gateway=str(ipaddress.ip_interface(item.server_interface).ip)
        except ValueError:
            old_gateway=""
        active_forward=any(router.remote_forward_active for router in managed_routers)
        if active_forward and old_gateway!=str(interface.ip):
            raise HTTPException(409,"لا يمكن تغيير عنوان بوابة VPN أثناء وجود تحويل منافذ بعيد مفعّل؛ أوقف التحويل أولاً")
    public_key=""
    encrypted_private=""
    encrypted_secret=""
    if protocol=="wireguard":
        if item and item.encrypted_private_key:
            encrypted_private=item.encrypted_private_key
            public_key=item.public_key
        else:
            pair=x25519.X25519PrivateKey.generate()
            private_raw=pair.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
            public_raw=pair.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
            encrypted_private=Fernet(key.encode()).encrypt(base64.b64encode(private_raw)).decode()
            public_key=base64.b64encode(public_raw).decode()
    if protocol=="l2tp":
        encrypted_secret=Fernet(key.encode()).encrypt(payload.shared_secret.encode()).decode()
    if item is None:
        item=VPNServerSetting(protocol=protocol,listen_port=payload.listen_port,server_interface=str(interface),
            client_pool=str(pool),endpoint=endpoint,dns_servers=",".join(dns),mtu=payload.mtu,
            domain=payload.domain.strip(),certificate_path=payload.certificate_path.strip(),certificate_key_path=payload.certificate_key_path.strip(),
            public_key=public_key,encrypted_private_key=encrypted_private,encrypted_secret=encrypted_secret)
        db.add(item)
    else:
        item.endpoint=endpoint;item.listen_port=payload.listen_port;item.server_interface=str(interface)
        item.client_pool=str(pool);item.dns_servers=",".join(dns);item.mtu=payload.mtu
        item.domain=payload.domain.strip();item.certificate_path=payload.certificate_path.strip();item.certificate_key_path=payload.certificate_key_path.strip()
        if protocol=="wireguard":
            item.public_key=public_key;item.encrypted_private_key=encrypted_private
        if protocol=="l2tp":
            item.encrypted_secret=encrypted_secret
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="vpn.server_settings_saved",
        target=protocol,details=f"port={item.listen_port};pool={item.client_pool}"))
    db.commit();db.refresh(item)
    return {**_vpn_server_public(item),"message":"تم حفظ إعدادات الخادم وتشفير الأسرار. لم يتم تثبيت الخدمة أو تشغيلها."}

@app.get("/api/vpn/profiles")
def list_vpn_profiles(db:Session=Depends(db_session)):
    rows=db.query(VPNProfile).order_by(VPNProfile.id.desc()).limit(200).all()
    result=[]
    for x in rows:
        router=db.get(MikrotikRouter,x.router_id)
        result.append({"id":x.id,"router_id":x.router_id,"router_name":router.name if router else "","name":x.name,"protocol":x.protocol,"endpoint":x.endpoint,"endpoint_port":x.endpoint_port,"interface_address":x.interface_address,"allowed_addresses":x.allowed_addresses,"status":x.status,"created_at":x.created_at.isoformat()})
    return result

@app.post("/api/vpn/profiles",status_code=201)
def create_vpn_profile(payload:VPNProfileIn,request:Request,db:Session=Depends(db_session)):
    router=db.get(MikrotikRouter,payload.router_id)
    if router is None: raise HTTPException(404,"جهاز MikroTik المحدد غير موجود")
    if payload.protocol in {"l2tp","sstp"} and (not payload.username.strip() or len(payload.password)<8):
        raise HTTPException(422,"اسم المستخدم وكلمة المرور مطلوبان لبروتوكول VPN المحدد")
    if payload.protocol=="l2tp" and len(payload.ipsec_secret)<8:
        raise HTTPException(422,"مفتاح IPsec يجب ألا يقل عن 8 أحرف")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key: raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    credentials={"username":payload.username,"password":payload.password,"ipsec_secret":payload.ipsec_secret}
    encrypted=Fernet(key.encode()).encrypt(json.dumps(credentials).encode()).decode()
    item=VPNProfile(router_id=router.id,name=payload.name.strip(),protocol=payload.protocol,endpoint=payload.endpoint.strip(),endpoint_port=payload.endpoint_port,interface_address=payload.interface_address.strip(),allowed_addresses=payload.allowed_addresses.strip(),server_public_key=payload.server_public_key.strip(),encrypted_credentials=encrypted,status="draft")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    db.add(item);db.flush()
    db.add(AuditEvent(actor=actor,action="vpn.profile_created",target=item.name,details=f"router={router.name};protocol={item.protocol}"))
    db.commit();db.refresh(item)
    return {"id":item.id,"name":item.name,"protocol":item.protocol,"status":item.status,"message":"تم حفظ ملف الاتصال مشفراً. لم يتم إنشاء النفق أو تشغيله بعد."}

@app.get("/api/vpn/profiles/{profile_id}/routeros-script")
def vpn_routeros_script(profile_id:int,request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network"}:
        raise HTTPException(403,"توليد إعدادات العملاء متاح للمدير وفريق الشبكة فقط")
    item=db.get(VPNProfile,profile_id)
    if item is None: raise HTTPException(404,"ملف VPN غير موجود")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key: raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    try:
        credentials=json.loads(Fernet(key.encode()).decrypt(item.encrypted_credentials.encode()).decode())
    except (InvalidToken,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"تعذر فك تشفير بيانات VPN")
    def q(value):
        return '"' + str(value).replace("\\","\\\\").replace('"','\\"') + '"'
    iface="rmp-"+item.protocol+"-"+str(item.id)
    if item.protocol=="wireguard":
        if not item.server_public_key:
            raise HTTPException(422,"ولّد إعداد خادم WireGuard أولاً حتى يتم إنشاء مفتاح الخادم")
        if not item.interface_address:
            raise HTTPException(422,"أدخل عنوان IP للواجهة مثل 10.200.0.2/24 قبل توليد الأوامر")
        if not credentials.get("client_private_key"):
            raise HTTPException(422,"ولّد إعداد خادم WireGuard من النظام أولاً لإنشاء مفاتيح الخادم والراوتر")
        client_ip=ipaddress.ip_interface(item.interface_address).ip
        network=ipaddress.ip_interface(item.interface_address).network
        server_ip=network.network_address+1
        if client_ip==server_ip: server_ip=network.network_address+2
        script=f"/interface wireguard add name={q(iface)} private-key={q(credentials['client_private_key'])} comment={q('RADIUS Manager Pro VPN client')}\n/ip address add address={q(item.interface_address)} interface={q(iface)}\n/interface wireguard peers add interface={q(iface)} public-key={q(item.server_public_key)} endpoint-address={q(item.endpoint)} endpoint-port={item.endpoint_port} allowed-address={q(item.allowed_addresses or str(network))} persistent-keepalive=25\n/interface wireguard print detail where name={q(iface)}"
    elif item.protocol=="l2tp":
        script=f"/interface l2tp-client add name={q(iface)} connect-to={q(item.endpoint)} port={item.endpoint_port} user={q(credentials['username'])} password={q(credentials['password'])} use-ipsec=yes ipsec-secret={q(credentials['ipsec_secret'])} profile=default-encryption add-default-route=no disabled=no"
    else:
        script=f"/interface sstp-client add name={q(iface)} connect-to={q(item.endpoint)} port={item.endpoint_port} user={q(credentials['username'])} password={q(credentials['password'])} profile=default-encryption add-default-route=no verify-server-certificate=yes disabled=no"
    router=db.get(MikrotikRouter,item.router_id)
    return {"profile_id":item.id,"protocol":item.protocol,"router":router.name if router else "","script":script,"warning":"الأوامر لم تُنفذ تلقائياً. راجعها وتأكد من إعداد خادم VPN والجدار الناري والشهادات والمسارات قبل تنفيذها على الراوتر."}


@app.get("/api/vpn/profiles/{profile_id}/server-config")
def vpn_server_config(profile_id:int,request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network"}:
        raise HTTPException(403,"توليد إعدادات الخادم متاح للمدير وفريق الشبكة فقط")
    item=db.get(VPNProfile,profile_id)
    if item is None: raise HTTPException(404,"ملف VPN غير موجود")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key: raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    try:
        cipher=Fernet(key.encode())
        credentials=json.loads(cipher.decrypt(item.encrypted_credentials.encode()).decode())
    except (InvalidToken,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"تعذر فك تشفير بيانات VPN")
    files={}
    notes=[]
    if item.protocol=="wireguard":
        if not item.interface_address:
            raise HTTPException(422,"أدخل عنوان واجهة العميل مثل 10.200.0.2/24 أولاً")
        try:
            client_iface=ipaddress.ip_interface(item.interface_address)
            network=client_iface.network
            server_ip=network.network_address+1
            if client_iface.ip==server_ip:
                server_ip=network.network_address+2
            if server_ip not in network or server_ip==client_iface.ip:
                raise ValueError("لا يوجد عنوان خادم متاح ضمن الشبكة")
        except ValueError:
            raise HTTPException(422,"عنوان WireGuard غير صالح أو لا يترك عنواناً للخادم")
        if not credentials.get("server_private_key") or not credentials.get("client_private_key"):
            server_private=x25519.X25519PrivateKey.generate()
            client_private=x25519.X25519PrivateKey.generate()
            def wg_keys(pair):
                private_raw=pair.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
                public_raw=pair.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
                return base64.b64encode(private_raw).decode(),base64.b64encode(public_raw).decode()
            credentials["server_private_key"],server_public=wg_keys(server_private)
            credentials["client_private_key"],credentials["client_public_key"]=wg_keys(client_private)
            item.server_public_key=server_public
            item.encrypted_credentials=cipher.encrypt(json.dumps(credentials).encode()).decode()
            db.add(AuditEvent(actor=decode_token(request.headers.get("authorization","")[7:])["sub"],action="vpn.server_generated",target=item.name,details="protocol=wireguard;server_and_router_keys_generated"))
            db.commit()
        files["/etc/wireguard/wg0.conf"]=(
            "[Interface]\n"
            f"Address = {server_ip}/{network.prefixlen}\n"
            f"ListenPort = {item.endpoint_port}\n"
            f"PrivateKey = {credentials['server_private_key']}\n\n"
            "[Peer]\n"
            f"PublicKey = {credentials['client_public_key']}\n"
            f"AllowedIPs = {client_iface.ip}/32\n"
        )
        notes.append(f"تم إنشاء مفاتيح الخادم والراوتر داخل النظام. انسخ ملف wg0.conf إلى Ubuntu ثم افتح UDP/{item.endpoint_port} وفعّل خدمة wg-quick@wg0. ولّد سكربت MikroTik من زر ربط الراوتر.")
    elif item.protocol=="l2tp":
        if not credentials.get("username") or not credentials.get("password") or not credentials.get("ipsec_secret"):
            raise HTTPException(422,"بيانات L2TP/IPsec غير مكتملة")
        files["/etc/ipsec.conf"]=(
            "config setup\n    uniqueids=no\n\n"
            "conn rmp-l2tp\n    keyexchange=ikev1\n    authby=secret\n"
            "    type=transport\n    auto=add\n    rekey=no\n"
            "    keyingtries=%forever\n    left=%any\n    leftprotoport=17/1701\n"
            f"    leftid=@{item.endpoint}\n    right=%any\n    rightprotoport=17/%any\n"
            "    ike=aes256-sha256-modp2048!\n    esp=aes256-sha256!\n"
        )
        files["/etc/ipsec.secrets"]=f": PSK \"{credentials['ipsec_secret']}\"\n"
        files["/etc/xl2tpd/xl2tpd.conf"]=(
            "[global]\n"
            f"port = {item.endpoint_port}\n\n"
            "[lns default]\n"
            "ip range = 10.250.0.10-10.250.0.200\n"
            "local ip = 10.250.0.1\n"
            "require chap = yes\n"
            "refuse pap = yes\n"
            "require authentication = yes\n"
            "name = RADIUS-MANAGER-PRO\n"
            "ppp debug = no\n"
            "pppoptfile = /etc/ppp/options.xl2tpd\n"
            "length bit = yes\n"
        )
        files["/etc/ppp/chap-secrets"]=f"\"{credentials['username']}\" l2tpd \"{credentials['password']}\" *\n"
        files["/etc/ppp/options.xl2tpd"]="require-mschap-v2\nrefuse-pap\nrefuse-chap\nrequire-mppe-128\nms-dns 1.1.1.1\nmtu 1400\nmru 1400\n"
        notes.append("هذه ملفات إعداد مبدئية لخادم strongSwan وxl2tpd؛ راجع عناوين الشبكات والجدار الناري واسم واجهة WAN قبل تشغيل الخدمات.")
    else:
        if not credentials.get("username") or not credentials.get("password"):
            raise HTTPException(422,"بيانات SSTP غير مكتملة")
        files["/etc/accel-ppp.conf"]=(
            "[modules]\nlog_file\nsstp\nppp\nauth_pap\nauth_chap_md5\nradius\n\n"
            "[log]\nlog-file=/var/log/accel-ppp.log\n\n"
            "[sstp]\n"
            f"bind=0.0.0.0:{item.endpoint_port}\n"
            "accept=ssl\n"
            "cert=/etc/ssl/certs/rmp-sstp-fullchain.pem\n"
            "key=/etc/ssl/private/rmp-sstp.key\n"
            "ssl-protocol= tlsv1.2,tlsv1.3\n\n"
            "[ppp]\nverbose=1\nmtu=1400\nmru=1400\n\n"
            "[auth]\nauth=mschap-v2\n\n"
            "[ip-pool]\n10.251.0.10-10.251.0.200\n\n"
            "[radius]\n# أضف عنوان FreeRADIUS والـ shared secret بعد تثبيت accel-ppp\n"
        )
        files["/etc/ppp/chap-secrets"]=f"\"{credentials['username']}\" * \"{credentials['password']}\" *\n"
        notes.append("يلزم تثبيت accel-ppp وإصدار شهادة TLS موثوقة ووضع ملفات الشهادة في المسارات المحددة قبل تشغيل SSTP.")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    if item.protocol!="wireguard":
        db.add(AuditEvent(actor=actor,action="vpn.server_config_generated",target=item.name,details=f"protocol={item.protocol}"))
        db.commit()
    return {
        "profile_id":item.id,"protocol":item.protocol,"server":item.endpoint,
        "files":files,"notes":notes,
        "warning":"تم توليد ملفات إعداد فقط؛ لم يتم تثبيت خدمات VPN أو فتح المنافذ أو تشغيل الخادم تلقائياً."
    }


@app.delete("/api/vpn/profiles/{profile_id}")
def delete_vpn_profile(profile_id:int,request:Request,db:Session=Depends(db_session)):
    item=db.get(VPNProfile,profile_id)
    if item is None: raise HTTPException(404,"ملف VPN غير موجود")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    db.add(AuditEvent(actor=actor,action="vpn.profile_deleted",target=item.name,details=f"router_id={item.router_id};protocol={item.protocol}"))
    db.delete(item);db.commit()
    return {"success":True}

@app.get("/api/nas")
def list_nas():
    if radius_engine is None: raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    with radius_engine.connect() as conn:
        rows=conn.execute(text("SELECT id,nasname,shortname,type,description FROM nas ORDER BY id DESC LIMIT 200")).mappings().all()
    return [dict(row) for row in rows]

@app.post("/api/nas",status_code=201)
def create_nas(payload:NASIn):
    if radius_engine is None: raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    try:
        ip=str(ipaddress.ip_address(payload.ip_address.strip()))
    except ValueError:
        raise HTTPException(422,"يجب إدخال عنوان IPv4 أو IPv6 صحيح للجهاز")
    with radius_engine.begin() as conn:
        existing=conn.execute(text("SELECT id FROM nas WHERE nasname=:ip"),{"ip":ip}).first()
        if existing: raise HTTPException(409,"عنوان NAS مسجل مسبقاً")
        result=conn.execute(text("INSERT INTO nas (nasname,shortname,type,secret,description) VALUES (:ip,:short,:vendor,:secret,'RADIUS Manager Pro')"),{"ip":ip,"short":payload.shortname,"vendor":payload.vendor,"secret":payload.secret})
        nas_id=result.lastrowid
    return {"id":nas_id,"nasname":ip,"shortname":payload.shortname,"type":payload.vendor,"requires_radius_restart":True}

@app.get("/api/radius/sessions")
def list_radius_sessions(request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network","support"}:
        raise HTTPException(403,"عرض جلسات RADIUS متاح للمدير والشبكة والدعم الفني فقط")
    if radius_engine is None: raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    with radius_engine.connect() as conn:
        rows=conn.execute(text("SELECT radacctid,username,nasipaddress,framedipaddress,acctstarttime,acctupdatetime,acctsessiontime,acctinputoctets,acctoutputoctets,callingstationid FROM radacct WHERE acctstoptime IS NULL ORDER BY acctstarttime DESC LIMIT 500")).mappings().all()
    subscribers={item.username:item for item in db.query(Subscriber).filter(Subscriber.username.in_([row["username"] for row in rows])).all()} if rows else {}
    result=[]
    for row in rows:
        item=dict(row)
        subscriber=subscribers.get(row["username"])
        item["subscriber_id"]=subscriber.id if subscriber else None
        item["full_name"]=subscriber.full_name if subscriber else None
        item["phone"]=subscriber.phone if subscriber else None
        item["download_bytes"]=int(row["acctoutputoctets"] or 0)
        item["upload_bytes"]=int(row["acctinputoctets"] or 0)
        item["session_seconds"]=int(row["acctsessiontime"] or 0)
        result.append(item)
    return result


@app.post("/api/radius/disconnect/{username}")
async def disconnect_radius_user(username:str,request:Request,db:Session=Depends(db_session)):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network"}:
        raise HTTPException(403,"فصل جلسات RADIUS متاح للمدير وفريق الشبكة فقط")
    if radius_engine is None: raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{2,64}",username): raise HTTPException(422,"اسم المستخدم غير صالح")
    if shutil.which("radclient") is None: raise HTTPException(503,"أداة radclient غير مثبتة")
    with radius_engine.connect() as conn:
        rows=conn.execute(text("SELECT r.acctsessionid,r.nasipaddress,n.secret FROM radacct r LEFT JOIN nas n ON n.nasname=r.nasipaddress WHERE r.username=:u AND r.acctstoptime IS NULL"),{"u":username}).mappings().all()
    if not rows: raise HTTPException(404,"لا توجد جلسات نشطة لهذا المشترك")
    coa_port=_radius_coa_port()
    results=[]
    for row in rows:
        if not row["secret"]:
            results.append({"nas":row["nasipaddress"],"success":False,"detail":"NAS غير مسجل أو لا يملك Shared Secret"})
            continue
        try:
            nas_address=ipaddress.ip_address(str(row["nasipaddress"]).strip())
            if not isinstance(nas_address,ipaddress.IPv4Address):
                raise ValueError("NAS-IP-Address must be IPv4")
        except ValueError:
            results.append({"nas":str(row["nasipaddress"])[:80],"success":False,"detail":"عنوان NAS غير صالح؛ تم تجاهل طلب الفصل"})
            continue
        nas_ip=str(nas_address)
        session_id=str(row["acctsessionid"] or "")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",session_id):
            results.append({"nas":row["nasipaddress"],"success":False,"detail":"Acct-Session-Id غير صالح"})
            continue
        packet=f'User-Name = "{username}"\nAcct-Session-Id = "{session_id}"\nNAS-IP-Address = {nas_ip}\n'
        secret_path=None
        try:
            with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",delete=False) as secret_file:
                secret_file.write(str(row["secret"]))
                secret_path=secret_file.name
            os.chmod(secret_path,0o600)
            proc=await asyncio.create_subprocess_exec(
                "radclient","-r","1","-t","3","-S",secret_path,f'{nas_ip}:{coa_port}',"disconnect",
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
            )
            stdout,stderr=await asyncio.wait_for(proc.communicate(packet.encode()),timeout=5)
            ok=proc.returncode==0 and b"Disconnect-ACK" in stdout
            results.append({"nas":row["nasipaddress"],"success":ok,"detail":(stdout+stderr).decode(errors="replace")[-500:]})
        except Exception as exc:
            results.append({"nas":row["nasipaddress"],"success":False,"detail":str(exc)[:300]})
        finally:
            if secret_path and os.path.exists(secret_path): os.unlink(secret_path)
    disconnected=sum(1 for item in results if item["success"])
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="radius.sessions.disconnect",target=username,
        details=f"sessions_found={len(rows)}; disconnected={disconnected}"))
    db.commit()
    return {"username":username,"sessions_found":len(rows),"disconnected":disconnected,"results":results}

@app.get("/api/radius/auth-events")
def radius_auth_events(request:Request,limit:int=100):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network","support"}:
        raise HTTPException(403,"سجل محاولات المصادقة متاح للمدير والشبكة والدعم فقط")
    if radius_engine is None:
        raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    limit=max(1,min(limit,500))
    with radius_engine.connect() as conn:
        rows=conn.execute(text("""SELECT id,username,reply,authdate,nasipaddress,
            callingstationid,calledstationid FROM radpostauth
            ORDER BY authdate DESC LIMIT :limit"""),{"limit":limit}).mappings().all()
    return [dict(row) for row in rows]


@app.get("/api/radius/groups")
def radius_group_attributes(request:Request):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","network"}:
        raise HTTPException(403,"إدارة مجموعات RADIUS متاحة للمدير وفريق الشبكة فقط")
    if radius_engine is None:
        raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ")
    with radius_engine.connect() as conn:
        rows=conn.execute(text("""SELECT 'check' AS kind,groupname,attribute,op,value
            FROM radgroupcheck UNION ALL
            SELECT 'reply' AS kind,groupname,attribute,op,value
            FROM radgroupreply ORDER BY groupname,kind,attribute""")).mappings().all()
    return [dict(row) for row in rows]


@app.get("/api/radius/health")
def radius_health():
    if radius_engine is None: return {"status":"not_configured"}
    try:
        with radius_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            tables=conn.execute(text("SHOW TABLES LIKE 'radacct'")).first()
        return {"status":"connected","accounting_table":bool(tables)}
    except Exception:
        raise HTTPException(503,"قاعدة FreeRADIUS غير متاحة")

@app.get("/api/subscribers",response_model=list[SubscriberOut])
def list_subscribers(db:Session=Depends(db_session)):
    return db.query(Subscriber).order_by(Subscriber.id.desc()).limit(500).all()

@app.post("/api/subscribers",response_model=SubscriberOut,status_code=201)
def create_subscriber(payload:SubscriberIn,db:Session=Depends(db_session)):
    if db.query(Subscriber).filter_by(username=payload.username).first():
        raise HTTPException(409,"اسم المستخدم موجود مسبقاً")
    data=payload.model_dump()
    if data.get("calling_station_id"):
        mac=re.sub(r"[^0-9A-Fa-f]","",data["calling_station_id"]).upper()
        if len(mac)!=12:
            raise HTTPException(422,"عنوان MAC للمشترك غير صالح")
        data["calling_station_id"]=":".join(mac[i:i+2] for i in range(0,12,2))
    if data.get("framed_ip_address"):
        try:
            data["framed_ip_address"]=str(ipaddress.ip_address(data["framed_ip_address"]))
        except ValueError:
            raise HTTPException(422,"عنوان IP الثابت للمشترك غير صالح")
    item=Subscriber(**data)
    db.add(item); db.commit(); db.refresh(item)
    return item

@app.patch("/api/subscribers/{subscriber_id}/toggle",response_model=SubscriberOut)
def toggle_subscriber(subscriber_id:int,db:Session=Depends(db_session)):
    item=db.get(Subscriber,subscriber_id)
    if not item: raise HTTPException(404,"المشترك غير موجود")
    item.active=not item.active; db.commit(); db.refresh(item)
    _resync_saved_radius_credential(db,item)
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

@app.put("/api/plans/{plan_id}",response_model=PlanOut)
def update_plan(plan_id:int,payload:PlanIn,request:Request,db:Session=Depends(db_session)):
    claims=_finance_claims(request)
    plan=db.query(Plan).filter_by(id=plan_id).with_for_update().first()
    if plan is None:
        raise HTTPException(404,"الباقة غير موجودة")
    duplicate=db.query(Plan.id).filter(Plan.name==payload.name,Plan.id!=plan_id).first()
    if duplicate:
        raise HTTPException(409,"اسم الباقة مستخدم في باقة أخرى")
    for key,value in payload.model_dump().items():
        setattr(plan,key,value)
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="plan.updated",target=str(plan_id),
        details=f"plan={payload.name}; download={payload.download_mbps}; upload={payload.upload_mbps}"))
    db.commit()
    db.refresh(plan)
    active=db.query(Subscription).filter(
        Subscription.plan_id==plan_id,Subscription.status=="active",
        Subscription.start_date<=date.today(),Subscription.end_date>=date.today()
    ).order_by(Subscription.id.desc()).all()
    seen=set()
    sync_results=[]
    for subscription in active:
        if subscription.subscriber_id in seen:
            continue
        seen.add(subscription.subscriber_id)
        subscriber=db.get(Subscriber,subscription.subscriber_id)
        if subscriber is None or not subscriber.active:
            continue
        try:
            result=_resync_saved_radius_credential(db,subscriber)
            sync_results.append({"subscriber_id":subscriber.id,"success":bool(result)})
        except HTTPException as exc:
            sync_results.append({"subscriber_id":subscriber.id,"success":False,"detail":exc.detail})
    return plan


@app.get("/api/subscriptions",response_model=list[SubscriptionOut])
def list_subscriptions(db:Session=Depends(db_session)):
    return db.query(Subscription).order_by(Subscription.id.desc()).limit(500).all()

def _finance_claims(request:Request):
    claims=decode_token(request.headers.get("authorization","")[7:])
    if not claims or claims.get("role") not in {"admin","finance"}:
        raise HTTPException(403,"هذه العملية متاحة للمدير والمالية فقط")
    return claims


@app.get("/api/resellers")
def list_resellers(request:Request,db:Session=Depends(db_session)):
    _finance_claims(request)
    rows=db.query(Reseller).order_by(Reseller.id.desc()).limit(500).all()
    return [{"id":x.id,"name":x.name,"parent_reseller_id":x.parent_reseller_id,
        "commission_percent":str(x.commission_percent),"wallet_balance":str(x.wallet_balance),
        "active":x.active} for x in rows]


@app.post("/api/resellers",status_code=201)
def create_reseller(payload:ResellerIn,request:Request,db:Session=Depends(db_session)):
    claims=_finance_claims(request)
    name=payload.name.strip()
    if db.query(Reseller).filter_by(name=name).first():
        raise HTTPException(409,"اسم الوكيل موجود مسبقاً")
    if payload.parent_reseller_id:
        parent=db.get(Reseller,payload.parent_reseller_id)
        if parent is None or not parent.active:
            raise HTTPException(404,"الوكيل الرئيسي غير موجود أو موقوف")
    item=Reseller(name=name,parent_reseller_id=payload.parent_reseller_id,
        commission_percent=payload.commission_percent,wallet_balance=Decimal("0"))
    db.add(item)
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="reseller.created",target=name,details="Reseller account created"))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"اسم الوكيل أو بياناته متعارضة")
    db.refresh(item)
    return {"id":item.id,"name":item.name,"wallet_balance":str(item.wallet_balance)}


@app.post("/api/resellers/{reseller_id}/wallet/credit")
def credit_reseller_wallet(reseller_id:int,payload:WalletCreditIn,request:Request,db:Session=Depends(db_session)):
    claims=_finance_claims(request)
    reseller=db.query(Reseller).filter_by(id=reseller_id).with_for_update().first()
    if reseller is None: raise HTTPException(404,"الوكيل غير موجود")
    if not reseller.active: raise HTTPException(409,"حساب الوكيل موقوف")
    reseller.wallet_balance=Decimal(reseller.wallet_balance)+payload.amount
    db.add(ResellerLedger(reseller_id=reseller.id,entry_type="credit",amount=payload.amount,
        balance_after=reseller.wallet_balance,reference_type="wallet_credit",note=payload.note))
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="reseller.wallet.credit",target=str(reseller.id),
        details=f"amount={payload.amount}"))
    db.commit()
    return {"reseller_id":reseller.id,"wallet_balance":str(reseller.wallet_balance)}


@app.post("/api/resellers/{reseller_id}/subscriptions/{subscription_id}/renew",status_code=201)
def reseller_renew_subscription(reseller_id:int,subscription_id:int,payload:ResellerRenewalIn,
    request:Request,db:Session=Depends(db_session)):
    claims=_finance_claims(request)
    reseller=db.query(Reseller).filter_by(id=reseller_id).with_for_update().first()
    if reseller is None or not reseller.active:
        raise HTTPException(404,"الوكيل غير موجود أو موقوف")
    current=db.query(Subscription).filter_by(id=subscription_id).with_for_update().first()
    if current is None:
        raise HTTPException(404,"الاشتراك غير موجود")
    subscriber=db.query(Subscriber).filter_by(id=current.subscriber_id).with_for_update().first()
    if subscriber is None or not subscriber.active:
        raise HTTPException(409,"المشترك غير موجود أو موقوف")
    newer=db.query(Subscription.id).filter(
        Subscription.subscriber_id==subscriber.id,Subscription.id>current.id,
        Subscription.status=="active").first()
    if newer:
        raise HTTPException(409,"يوجد تجديد أحدث لهذا المشترك بالفعل")
    plan=db.get(Plan,payload.plan_id or current.plan_id)
    if plan is None or not plan.active:
        raise HTTPException(404,"الباقة غير موجودة أو موقوفة")
    amount=Decimal(plan.price).quantize(Decimal("0.01"))
    if Decimal(reseller.wallet_balance)<amount:
        raise HTTPException(409,"رصيد محفظة الوكيل لا يكفي لتجديد الاشتراك")
    start_date=max(date.today(),current.end_date+timedelta(days=1)) if current.status=="active" else date.today()
    end_date=start_date+timedelta(days=plan.validity_days-1)
    renewed=Subscription(subscriber_id=subscriber.id,plan_id=plan.id,start_date=start_date,
        end_date=end_date,status="active")
    db.add(renewed);db.flush()
    reseller.wallet_balance=Decimal(reseller.wallet_balance)-amount
    invoice=Invoice(subscription_id=renewed.id,
        invoice_number=f"RMP-AG-{datetime.now(timezone.utc):%Y%m%d}-{renewed.id:06d}",
        amount=amount,currency="IQD",issue_date=start_date,due_date=start_date)
    db.add(invoice);db.flush()
    db.add(Payment(invoice_id=invoice.id,amount=amount,method="wallet",
        reference=payload.reference or f"Reseller {reseller.id}"))
    db.add(ResellerLedger(reseller_id=reseller.id,entry_type="debit",amount=amount,
        balance_after=reseller.wallet_balance,reference_type="subscription_renewal",
        reference_id=renewed.id,note=f"تجديد اشتراك {subscriber.username}"))
    if reseller.parent_reseller_id:
        parent=db.query(Reseller).filter_by(id=reseller.parent_reseller_id).with_for_update().first()
        if parent and parent.active and Decimal(parent.commission_percent)>0:
            commission=(amount*Decimal(parent.commission_percent)/Decimal("100")).quantize(Decimal("0.01"))
            if commission:
                parent.wallet_balance=Decimal(parent.wallet_balance)+commission
                db.add(ResellerLedger(reseller_id=parent.id,entry_type="commission",amount=commission,
                    balance_after=parent.wallet_balance,reference_type="subscription_renewal",
                    reference_id=renewed.id,note=f"عمولة تجديد فرعي للمشترك {subscriber.username}"))
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="reseller.subscription.renewed",
        target=str(subscriber.id),details=f"reseller={reseller.id};subscription={renewed.id};amount={amount}"))
    db.commit();db.refresh(renewed)
    radius_synced=False
    radius_error=""
    try:
        radius_synced=bool(_resync_saved_radius_credential(db,subscriber))
    except HTTPException as exc:
        radius_error=str(exc.detail)
    return {"subscription_id":renewed.id,"subscriber_id":subscriber.id,"plan_id":plan.id,
        "start_date":start_date.isoformat(),"end_date":end_date.isoformat(),"amount":str(amount),
        "reseller_id":reseller.id,"wallet_balance":str(reseller.wallet_balance),
        "radius_synced":radius_synced,"radius_error":radius_error,
        "message":"تم اعتماد التجديد والخصم محاسبياً." if radius_synced else "تم اعتماد التجديد والخصم؛ مزامنة RADIUS تحتاج متابعة."}


@app.get("/api/resellers/{reseller_id}/ledger")
def reseller_ledger(reseller_id:int,request:Request,db:Session=Depends(db_session)):
    _finance_claims(request)
    if db.get(Reseller,reseller_id) is None: raise HTTPException(404,"الوكيل غير موجود")
    rows=db.query(ResellerLedger).filter_by(reseller_id=reseller_id).order_by(ResellerLedger.id.desc()).limit(500).all()
    return [{"id":x.id,"entry_type":x.entry_type,"amount":str(x.amount),"balance_after":str(x.balance_after),
        "reference_type":x.reference_type,"reference_id":x.reference_id,"note":x.note,
        "created_at":x.created_at.isoformat()} for x in rows]


@app.post("/api/vouchers/batch",status_code=201)
def generate_voucher_batch(payload:VoucherBatchIn,request:Request,db:Session=Depends(db_session)):
    claims=_finance_claims(request)
    plan=db.get(Plan,payload.plan_id)
    if plan is None or not plan.active: raise HTTPException(404,"الباقة غير موجودة أو موقوفة")
    reseller=None
    parent=None
    total=(Decimal(plan.price)*payload.quantity).quantize(Decimal("0.01"))
    if payload.reseller_id:
        reseller=db.query(Reseller).filter_by(id=payload.reseller_id).with_for_update().first()
        if reseller is None or not reseller.active: raise HTTPException(404,"الوكيل غير موجود أو موقوف")
        if Decimal(reseller.wallet_balance)<total: raise HTTPException(409,"رصيد محفظة الوكيل لا يكفي لإصدار البطاقات")
        reseller.wallet_balance=Decimal(reseller.wallet_balance)-total
        db.add(ResellerLedger(reseller_id=reseller.id,entry_type="debit",amount=total,
            balance_after=reseller.wallet_balance,reference_type="voucher_batch",note=f"إصدار {payload.quantity} بطاقة"))
        if reseller.parent_reseller_id:
            parent=db.query(Reseller).filter_by(id=reseller.parent_reseller_id).with_for_update().first()
            if parent and parent.active and Decimal(parent.commission_percent)>0:
                commission=(total*Decimal(parent.commission_percent)/Decimal("100")).quantize(Decimal("0.01"))
                if commission:
                    parent.wallet_balance=Decimal(parent.wallet_balance)+commission
                    db.add(ResellerLedger(reseller_id=parent.id,entry_type="commission",amount=commission,
                        balance_after=parent.wallet_balance,reference_type="voucher_batch",note=f"عمولة وكيل فرعي: {payload.quantity} بطاقة"))
    expires=datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(days=payload.expires_in_days)
    codes=[]
    for _ in range(payload.quantity):
        code=secrets.token_hex(12).upper()
        digest=hashlib.sha256(code.encode("ascii")).hexdigest()
        db.add(PrepaidVoucher(code_hash=digest,code_last4=code[-4:],plan_id=plan.id,
            reseller_id=reseller.id if reseller else None,expires_at=expires))
        codes.append(code)
    db.add(AuditEvent(actor=claims.get("sub","admin"),action="voucher.batch.created",target=str(plan.id),
        details=f"quantity={payload.quantity}; reseller_id={reseller.id if reseller else 'direct'}"))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"تعارض أثناء إصدار البطاقات؛ لم يتم اعتماد العملية")
    return {"plan_id":plan.id,"quantity":len(codes),"expires_at":expires.isoformat(),
        "reseller_id":reseller.id if reseller else None,"codes":codes,
        "message":"تُعرض الرموز مرة واحدة فقط؛ احفظها واطبعها بأمان."}


@app.get("/api/vouchers")
def list_vouchers(request:Request,db:Session=Depends(db_session),limit:int=200):
    _finance_claims(request)
    limit=max(1,min(limit,500))
    rows=db.query(PrepaidVoucher).order_by(PrepaidVoucher.id.desc()).limit(limit).all()
    return [{"id":x.id,"code_last4":x.code_last4,"plan_id":x.plan_id,"reseller_id":x.reseller_id,
        "expires_at":x.expires_at.isoformat(),"redeemed_at":x.redeemed_at.isoformat() if x.redeemed_at else None,
        "radius_synced":bool(x.radius_synced_at),"subscriber_id":x.subscriber_id} for x in rows]


@app.post("/api/vouchers/redeem",status_code=201)
def redeem_voucher(payload:VoucherRedeemIn,db:Session=Depends(db_session)):
    if radius_engine is None:
        raise HTTPException(503,"اتصال FreeRADIUS غير مهيأ؛ لم يتم استرداد البطاقة")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير RADIUS غير مهيأ")
    code=payload.code.upper()
    digest=hashlib.sha256(code.encode("ascii")).hexdigest()
    voucher=db.query(PrepaidVoucher).filter_by(code_hash=digest).with_for_update().first()
    now=datetime.now(timezone.utc).replace(tzinfo=None)
    if voucher is None or not hmac.compare_digest(voucher.code_hash,digest):
        raise HTTPException(404,"رمز البطاقة غير صحيح")
    if voucher.redeemed_at is not None: raise HTTPException(409,"تم استخدام البطاقة مسبقاً")
    if voucher.expires_at<now: raise HTTPException(410,"انتهت صلاحية البطاقة")
    plan=db.get(Plan,voucher.plan_id)
    if plan is None or not plan.active: raise HTTPException(409,"الباقة المرتبطة بالبطاقة موقوفة")
    subscriber=db.query(Subscriber).filter_by(username=payload.username).with_for_update().first()
    if subscriber is None:
        subscriber=Subscriber(username=payload.username,full_name=payload.full_name,phone=payload.phone,active=True)
        db.add(subscriber);db.flush()
    else:
        active=db.query(Subscription.id).filter(Subscription.subscriber_id==subscriber.id,
            Subscription.status=="active",Subscription.start_date<=now.date(),Subscription.end_date>=now.date()).first()
        if active: raise HTTPException(409,"المشترك لديه اشتراك سارٍ بالفعل")
        subscriber.full_name=payload.full_name
        subscriber.phone=payload.phone
        subscriber.active=True
    start=now.date()
    end=start+timedelta(days=plan.validity_days-1)
    subscription=Subscription(subscriber_id=subscriber.id,plan_id=plan.id,start_date=start,end_date=end,status="active")
    db.add(subscription);db.flush()
    invoice=Invoice(subscription_id=subscription.id,
        invoice_number=f"RMP-VCH-{now:%Y%m%d}-{subscription.id:06d}",
        amount=plan.price,currency="IQD",issue_date=start,due_date=start)
    db.add(invoice);db.flush()
    db.add(Payment(invoice_id=invoice.id,amount=plan.price,method="voucher",reference="Voucher ****"+voucher.code_last4))
    encrypted=Fernet(key.encode()).encrypt(code.encode("ascii")).decode()
    credential=db.query(SubscriberCredential).filter_by(subscriber_id=subscriber.id).first()
    if credential is None:
        db.add(SubscriberCredential(subscriber_id=subscriber.id,encrypted_password=encrypted))
    else:
        credential.encrypted_password=encrypted
    voucher.redeemed_at=now
    voucher.subscriber_id=subscriber.id
    voucher.subscription_id=subscription.id
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"تم استرداد البطاقة بالتزامن؛ تحقق من حالة البطاقة قبل إعادة المحاولة")
    try:
        _sync_radius_credential(db,subscriber,code)
        voucher.radius_synced_at=datetime.now(timezone.utc).replace(tzinfo=None)
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(502,"تم تسجيل الاسترداد بأمان، لكن مزامنة FreeRADIUS لم تكتمل؛ سيعيد عامل المزامنة المحاولة تلقائياً.") from exc
    return {"success":True,"username":subscriber.username,"subscription_id":subscription.id,
        "end_date":end.isoformat(),"radius_synced":True,"message":"تم تفعيل البطاقة وتسجيلها في FreeRADIUS."}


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
    db.add(item); db.flush()
    invoice=Invoice(subscription_id=item.id,invoice_number=f"RMP-{datetime.now(timezone.utc):%Y%m%d}-{item.id:06d}",amount=plan.price,currency="IQD",issue_date=payload.start_date,due_date=payload.start_date)
    db.add(invoice); db.commit(); db.refresh(item)
    _resync_saved_radius_credential(db,subscriber)
    return item


@app.post("/api/subscriptions/{subscription_id}/renew",response_model=SubscriptionOut,status_code=201)
def renew_subscription(subscription_id:int,request:Request,db:Session=Depends(db_session)):
    current=db.query(Subscription).filter_by(id=subscription_id).with_for_update().first()
    if current is None: raise HTTPException(404,"الاشتراك غير موجود")
    subscriber=db.query(Subscriber).filter_by(id=current.subscriber_id).with_for_update().first()
    if subscriber is None: raise HTTPException(404,"المشترك غير موجود")
    newer_active=db.query(Subscription.id).filter(
        Subscription.subscriber_id==subscriber.id,
        Subscription.id>current.id,
        Subscription.status=="active",
    ).first()
    if newer_active:
        raise HTTPException(409,"تم إنشاء تجديد أحدث لهذا المشترك بالفعل؛ افتح الاشتراك الأحدث لتجديده")
    if not subscriber.active: raise HTTPException(409,"لا يمكن تجديد اشتراك لمشترك موقوف")
    plan=db.get(Plan,current.plan_id)
    if plan is None or not plan.active: raise HTTPException(409,"الباقة غير موجودة أو موقوفة")
    start_date=max(date.today(),current.end_date+timedelta(days=1)) if current.status=="active" else date.today()
    end_date=start_date+timedelta(days=plan.validity_days-1)
    renewed=Subscription(subscriber_id=subscriber.id,plan_id=plan.id,start_date=start_date,end_date=end_date,status="active")
    db.add(renewed)
    db.flush()
    invoice=Invoice(
        subscription_id=renewed.id,
        invoice_number=f"RMP-{datetime.now(timezone.utc):%Y%m%d}-{renewed.id:06d}",
        amount=plan.price,currency="IQD",issue_date=start_date,due_date=start_date
    )
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    db.add(invoice)
    db.add(AuditEvent(actor=actor,action="subscription.renewed",target=str(subscriber.id),details=f"subscription={renewed.id};from={start_date};to={end_date};plan={plan.id}"))
    db.commit()
    db.refresh(renewed)
    _resync_saved_radius_credential(db,subscriber)
    return renewed


@app.get("/api/reports/financial")
def financial_report(start_date:date|None=None,end_date:date|None=None,db:Session=Depends(db_session)):
    if start_date and end_date and end_date<start_date:
        raise HTTPException(422,"تاريخ النهاية يسبق تاريخ البداية")
    payment_query=db.query(Payment)
    invoice_query=db.query(Invoice)
    if start_date:
        payment_query=payment_query.filter(Payment.paid_at>=datetime.combine(start_date,datetime.min.time()))
        invoice_query=invoice_query.filter(Invoice.issue_date>=start_date)
    if end_date:
        payment_query=payment_query.filter(Payment.paid_at<datetime.combine(end_date+timedelta(days=1),datetime.min.time()))
        invoice_query=invoice_query.filter(Invoice.issue_date<=end_date)
    collected=payment_query.with_entities(func.coalesce(func.sum(Payment.amount),0)).scalar()
    payment_count=payment_query.count()
    invoiced=invoice_query.with_entities(func.coalesce(func.sum(Invoice.amount),0)).scalar()
    methods=payment_query.with_entities(Payment.method,func.sum(Payment.amount),func.count(Payment.id)).group_by(Payment.method).all()
    expense_query=db.query(Expense)
    if start_date:
        expense_query=expense_query.filter(Expense.expense_date>=start_date)
    if end_date:
        expense_query=expense_query.filter(Expense.expense_date<=end_date)
    expenses=expense_query.with_entities(func.coalesce(func.sum(Expense.amount),0)).scalar()
    expense_count=expense_query.count()
    outstanding=Decimal("0.00")
    overdue=Decimal("0.00")
    for invoice in db.query(Invoice).all():
        paid=db.query(func.coalesce(func.sum(Payment.amount),0)).filter(Payment.invoice_id==invoice.id).scalar()
        balance=max(Decimal("0.00"),invoice.amount-Decimal(str(paid or 0)))
        outstanding+=balance
        if invoice.due_date<date.today():
            overdue+=balance
    return {
        "start_date":start_date,
        "end_date":end_date,
        "currency":"IQD",
        "collected":collected,
        "payment_count":payment_count,
        "expenses":expenses,
        "expense_count":expense_count,
        "net_collected":Decimal(str(collected or 0))-Decimal(str(expenses or 0)),
        "invoiced":invoiced,
        "outstanding":outstanding,
        "overdue":overdue,
        "by_method":[{"method":method,"amount":amount,"count":count} for method,amount,count in methods],
    }

@app.get("/api/invoices")
def list_invoices(db:Session=Depends(db_session)):
    invoices=db.query(Invoice).order_by(Invoice.id.desc()).limit(500).all()
    result=[]
    for inv in invoices:
        rows=db.query(Payment.amount).filter_by(invoice_id=inv.id).all()
        total_paid=sum((row[0] for row in rows),Decimal("0.00"))
        balance=max(Decimal("0.00"),inv.amount-total_paid)
        result.append({"id":inv.id,"invoice_number":inv.invoice_number,"subscription_id":inv.subscription_id,"amount":inv.amount,"paid":total_paid,"balance":balance,"currency":inv.currency,"issue_date":inv.issue_date,"due_date":inv.due_date,"status":"paid" if balance==0 else ("partial" if total_paid>0 else "unpaid")})
    return result

@app.get("/api/debts")
def list_debts(db:Session=Depends(db_session)):
    invoices=db.query(Invoice,Subscription,Subscriber).join(Subscription,Invoice.subscription_id==Subscription.id).join(Subscriber,Subscription.subscriber_id==Subscriber.id).order_by(Invoice.due_date.asc(),Invoice.id.asc()).limit(1000).all()
    today=date.today()
    result=[]
    for invoice,subscription,subscriber in invoices:
        paid=db.query(func.coalesce(func.sum(Payment.amount),0)).filter(Payment.invoice_id==invoice.id).scalar()
        balance=max(Decimal("0.00"),invoice.amount-Decimal(str(paid or 0)))
        if balance<=0: continue
        overdue_days=max(0,(today-invoice.due_date).days)
        result.append({"invoice_id":invoice.id,"invoice_number":invoice.invoice_number,"subscriber_id":subscriber.id,"subscriber_name":subscriber.full_name,"username":subscriber.username,"phone":subscriber.phone,"amount":invoice.amount,"paid":Decimal(str(paid or 0)),"balance":balance,"due_date":invoice.due_date,"overdue_days":overdue_days,"status":"overdue" if overdue_days else ("partial" if paid else "unpaid")})
    return result

@app.get("/api/expenses")
def list_expenses(db:Session=Depends(db_session)):
    rows=db.query(Expense).order_by(Expense.expense_date.desc(),Expense.id.desc()).limit(500).all()
    return [{"id":x.id,"category":x.category,"description":x.description,"amount":x.amount,"method":x.method,"reference":x.reference,"expense_date":x.expense_date,"created_by":x.created_by,"created_at":x.created_at} for x in rows]

@app.post("/api/expenses",status_code=201)
def create_expense(payload:ExpenseIn,request:Request,db:Session=Depends(db_session)):
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    if payload.method=="cash":
        _lock_cashbox(db)
    if payload.method=="cash" and db.query(CashClosing).filter_by(closing_date=payload.expense_date).first():
        raise HTTPException(409,"تم إغلاق الصندوق لهذا اليوم؛ لا يمكن إضافة مصروف نقدي بأثر رجعي")
    item=Expense(**payload.model_dump(),created_by=actor)
    db.add(item)
    db.flush()
    db.add(AuditEvent(actor=actor,action="expense.created",target=str(item.id),details=f"category={item.category};amount={item.amount};method={item.method};date={item.expense_date}"))
    db.commit()
    db.refresh(item)
    return {"id":item.id,"category":item.category,"description":item.description,"amount":item.amount,"method":item.method,"reference":item.reference,"expense_date":item.expense_date,"created_by":item.created_by,"created_at":item.created_at}

@app.post("/api/invoices/{invoice_id}/payments",status_code=201)
def record_payment(invoice_id:int,payload:PaymentIn,request:Request,db:Session=Depends(db_session)):
    invoice=db.query(Invoice).filter_by(id=invoice_id).with_for_update().first()
    if not invoice: raise HTTPException(404,"الفاتورة غير موجودة")
    if payload.method=="cash":
        _lock_cashbox(db)
    rows=db.query(Payment.amount).filter_by(invoice_id=invoice_id).all()
    total_paid=sum((row[0] for row in rows),Decimal("0.00"))
    if payload.amount > invoice.amount-total_paid: raise HTTPException(409,"قيمة الدفعة تتجاوز المبلغ المتبقي")
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    today=date.today()
    if payload.method=="cash" and db.query(CashClosing).filter_by(closing_date=today).first():
        raise HTTPException(409,"تم إغلاق الصندوق لهذا اليوم؛ لا يمكن تسجيل دفعة نقدية جديدة")
    payment=Payment(invoice_id=invoice_id,**payload.model_dump())
    db.add(payment)
    db.flush()
    receipt_number=f"RCP-{payment.paid_at.date().strftime('%Y%m%d')}-{payment.id:08d}"
    receipt=PaymentReceipt(payment_id=payment.id,receipt_number=receipt_number,issued_by=actor)
    db.add(receipt)
    db.add(AuditEvent(actor=actor,action="payment.received",target=str(payment.id),details=f"invoice={invoice.invoice_number};amount={payment.amount};method={payment.method};receipt={receipt_number}"))
    db.commit(); db.refresh(payment); db.refresh(receipt)
    return {"id":payment.id,"invoice_id":invoice_id,"amount":payment.amount,"method":payment.method,"reference":payment.reference,"paid_at":payment.paid_at,"receipt_id":receipt.id,"receipt_number":receipt.receipt_number}

@app.get("/api/receipts")
def list_receipts(db:Session=Depends(db_session)):
    rows=db.query(PaymentReceipt,Payment,Invoice).join(Payment,PaymentReceipt.payment_id==Payment.id).join(Invoice,Payment.invoice_id==Invoice.id).order_by(PaymentReceipt.id.desc()).limit(500).all()
    return [{"id":receipt.id,"receipt_number":receipt.receipt_number,"payment_id":payment.id,"invoice_number":invoice.invoice_number,"amount":payment.amount,"method":payment.method,"paid_at":payment.paid_at,"issued_by":receipt.issued_by} for receipt,payment,invoice in rows]

@app.get("/api/receipts/{receipt_id}")
def get_receipt(receipt_id:int,db:Session=Depends(db_session)):
    row=db.query(PaymentReceipt,Payment,Invoice,Subscription,Subscriber).join(Payment,PaymentReceipt.payment_id==Payment.id).join(Invoice,Payment.invoice_id==Invoice.id).join(Subscription,Invoice.subscription_id==Subscription.id).join(Subscriber,Subscription.subscriber_id==Subscriber.id).filter(PaymentReceipt.id==receipt_id).first()
    if not row: raise HTTPException(404,"إيصال القبض غير موجود")
    receipt,payment,invoice,subscription,subscriber=row
    return {"id":receipt.id,"receipt_number":receipt.receipt_number,"payment_id":payment.id,"invoice_number":invoice.invoice_number,"subscriber_name":subscriber.full_name,"username":subscriber.username,"phone":subscriber.phone,"amount":payment.amount,"currency":invoice.currency,"method":payment.method,"reference":payment.reference,"paid_at":payment.paid_at,"issued_by":receipt.issued_by}

def _lock_cashbox(db:Session):
    # The single mutex row serializes cash payments, cash expenses, and daily close
    # on MariaDB/InnoDB. The migration creates this row before application traffic.
    mutex=db.query(CashboxMutex).filter_by(id=1).with_for_update().first()
    if mutex is None:
        mutex=CashboxMutex(id=1)
        db.add(mutex)
        db.flush()
    return mutex


def _cashbox_totals(db:Session,closing_date:date):
    start=datetime.combine(closing_date,datetime.min.time(),tzinfo=timezone.utc)
    end=start+timedelta(days=1)
    received=db.query(func.coalesce(func.sum(Payment.amount),0)).filter(Payment.method=="cash",Payment.paid_at>=start,Payment.paid_at<end).scalar()
    expenses=db.query(func.coalesce(func.sum(Expense.amount),0)).filter(Expense.method=="cash",Expense.expense_date==closing_date).scalar()
    received=Decimal(str(received or 0)); expenses=Decimal(str(expenses or 0))
    return {"closing_date":closing_date,"cash_received":received,"cash_expenses":expenses,"expected_cash":received-expenses}

@app.get("/api/cashbox/preview")
def preview_cashbox(closing_date:date|None=None,db:Session=Depends(db_session)):
    day=closing_date or date.today()
    existing=db.query(CashClosing).filter_by(closing_date=day).first()
    return {**_cashbox_totals(db,day),"closed":existing is not None,"closing":({"id":existing.id,"counted_cash":existing.counted_cash,"difference":existing.difference,"created_by":existing.created_by,"created_at":existing.created_at} if existing else None)}

@app.post("/api/cashbox/close",status_code=201)
def close_cashbox(payload:CashClosingIn,request:Request,db:Session=Depends(db_session)):
    _lock_cashbox(db)
    if payload.closing_date>date.today(): raise HTTPException(422,"لا يمكن إغلاق صندوق تاريخ مستقبلي")
    if db.query(CashClosing).filter_by(closing_date=payload.closing_date).first(): raise HTTPException(409,"تم إغلاق الصندوق لهذا اليوم مسبقاً")
    totals=_cashbox_totals(db,payload.closing_date)
    actor=decode_token(request.headers.get("authorization","")[7:])["sub"]
    item=CashClosing(closing_date=payload.closing_date,cash_received=totals["cash_received"],cash_expenses=totals["cash_expenses"],expected_cash=totals["expected_cash"],counted_cash=payload.counted_cash,difference=payload.counted_cash-totals["expected_cash"],note=payload.note,created_by=actor)
    db.add(item)
    db.add(AuditEvent(actor=actor,action="cashbox.closed",target=payload.closing_date.isoformat(),details=f"expected={item.expected_cash};counted={item.counted_cash};difference={item.difference}"))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"تم إغلاق الصندوق لهذا اليوم بواسطة مستخدم آخر")
    db.refresh(item)
    return {"id":item.id,"closing_date":item.closing_date,"cash_received":item.cash_received,"cash_expenses":item.cash_expenses,"expected_cash":item.expected_cash,"counted_cash":item.counted_cash,"difference":item.difference,"note":item.note,"created_by":item.created_by,"created_at":item.created_at}

@app.get("/api/cashbox/closings")
def list_cashbox_closings(db:Session=Depends(db_session)):
    rows=db.query(CashClosing).order_by(CashClosing.closing_date.desc()).limit(180).all()
    return [{"id":x.id,"closing_date":x.closing_date,"cash_received":x.cash_received,"cash_expenses":x.cash_expenses,"expected_cash":x.expected_cash,"counted_cash":x.counted_cash,"difference":x.difference,"note":x.note,"created_by":x.created_by,"created_at":x.created_at} for x in rows]

@app.patch("/api/subscriptions/{subscription_id}/cancel",response_model=SubscriptionOut)
def cancel_subscription(subscription_id:int,db:Session=Depends(db_session)):
    item=db.get(Subscription,subscription_id)
    if not item: raise HTTPException(404,"الاشتراك غير موجود")
    item.status="cancelled"; db.commit(); db.refresh(item)
    subscriber=db.get(Subscriber,item.subscriber_id)
    if subscriber: _resync_saved_radius_credential(db,subscriber)
    return item

@app.patch("/api/plans/{plan_id}/toggle",response_model=PlanOut)
def toggle_plan(plan_id:int,db:Session=Depends(db_session)):
    item=db.get(Plan,plan_id)
    if not item: raise HTTPException(404,"الباقة غير موجودة")
    item.active=not item.active; db.commit(); db.refresh(item)
    subscribers=db.query(Subscriber).join(Subscription,Subscription.subscriber_id==Subscriber.id).filter(Subscription.plan_id==item.id,Subscription.status=="active").all()
    for subscriber in subscribers:
        _resync_saved_radius_credential(db,subscriber)
    return item


def _apply_accel_ppp_configuration(protocol:str,request:Request,db:Session):
    accel_ppp_server_action({"action":"apply","protocol":protocol},request,db)
    status=accel_ppp_server_action({"action":"status","protocol":protocol},request,db)
    state=status.get("service_state")
    if state=="active":
        restarted=accel_ppp_server_action({"action":"restart","protocol":protocol},request,db)
        return {"state":"applied","message":restarted.get("message","تم إعادة تشغيل خادم ACCEL-PPP بالإعداد الجديد.")}
    if state=="inactive":
        return {"state":"configured","message":"تم حفظ إعداد ACCEL-PPP والتحقق منه، لكن الخدمة متوقفة؛ شغّل خادم SSTP بعد مراجعة إعداداته."}
    return {"state":"pending","message":"تم حفظ إعداد ACCEL-PPP، لكن حالة الخدمة غير مؤكدة؛ تحقق من مدير الخدمة قبل تشغيل الراوتر."}


@app.post("/api/routers/{router_id}/remote-vpn/provision",status_code=201)
def provision_remote_router_vpn(router_id:int,payload:RemoteVPNProvisionIn,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None or not router.active:
        raise HTTPException(404,"جهاز MikroTik غير موجود أو موقوف")
    if router.vpn_protocol or db.query(VPNClient.id).filter_by(router_id=router_id).first():
        raise HTTPException(409,"هذا الراوتر لديه إعداد VPN مسبق؛ احذف الربط القديم أولاً")
    settings=db.query(VPNServerSetting).filter_by(protocol=payload.protocol).first()
    if settings is None:
        raise HTTPException(409,"احفظ إعدادات خادم البروتوكول أولاً")
    key=os.getenv("RADIUS_FERNET_KEY","")
    if not key:
        raise HTTPException(503,"مفتاح تشفير بيانات الأجهزة غير مهيأ")
    radius_required=payload.protocol in {"l2tp","sstp"} or payload.client_type=="managed_nas"
    if radius_required and radius_engine is None:
        raise HTTPException(503,"اتصال قاعدة FreeRADIUS غير مهيأ؛ لا يمكن إنشاء بيانات مصادقة SSTP أو NAS")
    radius_inserted=False
    db_committed=False
    credentials={}
    radius_secret=""
    vpn_ip=""
    vpn_client=None
    def rollback_radius_records():
        if not radius_inserted or radius_engine is None:
            return
        with radius_engine.begin() as conn:
            if payload.protocol in {"l2tp","sstp"} and credentials:
                conn.execute(text("DELETE FROM radcheck WHERE username=:username AND attribute='Cleartext-Password' AND value=:password"),
                    {"username":credentials.get("username",""),"password":credentials.get("password","")})
                conn.execute(text("DELETE FROM radreply WHERE username=:username AND attribute='Framed-IP-Address' AND value=:ip"),
                    {"username":credentials.get("username",""),"ip":vpn_ip})
            if payload.client_type=="managed_nas":
                conn.execute(text("DELETE FROM nas WHERE nasname=:ip AND description=:description"),
                    {"ip":vpn_ip,"description":"RMP VPN Client "+str(vpn_client.id if vpn_client else "")})
    try:
        service=VpnProvisioningService(db,MikrotikRouter,key,VPNClient)
        server_ip=str(ipaddress.ip_interface(settings.server_interface).ip)
        vpn_ip=service.allocate_ip(settings.client_pool,server_ip)
        pool=ipaddress.ip_network(settings.client_pool,strict=False)
        if ipaddress.ip_address(vpn_ip) not in pool:
            raise HTTPException(409,"تعذر تخصيص عنوان من مجال العملاء المحفوظ لخادم VPN")
        api_port,winbox_port=service.allocate_ports()
        endpoint=_validate_vpn_endpoint(settings.endpoint)
        if not endpoint:
            raise HTTPException(409,"احفظ عنوان IP العام أو اسم نطاق خادم VPN قبل تجهيز الراوتر")
        if payload.protocol=="sstp" and (not settings.domain or not settings.certificate_path or not settings.certificate_key_path):
            raise HTTPException(409,"أكمل إعداد نطاق وشهادة SSTP ومفتاحها الخاص أولاً")
        client_public=""
        if payload.protocol=="wireguard":
            private_key,client_public=service.generate_wireguard_keys()
            credentials["client_private_key"]=private_key
        else:
            credentials["username"]="rmp-"+str(router.id)
            credentials["password"]=service.generate_password(40)
        radius_secret=os.urandom(32).hex() if payload.client_type=="managed_nas" else ""
        if radius_secret:
            credentials["radius_secret"]=radius_secret
        encrypted=Fernet(key.encode()).encrypt(json.dumps(credentials).encode()).decode()
        vpn_client=VPNClient(router_id=router.id,name=router.name,protocol=payload.protocol,
            client_type=payload.client_type,tunnel_ip=vpn_ip,endpoint=endpoint,
            endpoint_port=settings.listen_port,server_public_key=settings.public_key if payload.protocol=="wireguard" else "",
            client_public_key=client_public,encrypted_credentials=encrypted,status="pending")
        router.vpn_protocol=payload.protocol
        router.vpn_ip=vpn_ip
        router.wg_public_key=client_public if payload.protocol=="wireguard" else ""
        router.encrypted_wg_private_key=service.encrypt(credentials.get("client_private_key","")) if payload.protocol=="wireguard" else ""
        router.vpn_username=credentials.get("username","")
        router.encrypted_vpn_password=service.encrypt(credentials.get("password","")) if payload.protocol=="sstp" else ""
        router.remote_api_port=api_port
        router.remote_winbox_port=winbox_port
        router.connection_status="pending"
        db.add(vpn_client)
        db.flush()
        if radius_required:
            with radius_engine.begin() as conn:
                if payload.protocol in {"l2tp","sstp"}:
                    exists_user=conn.execute(text("SELECT id FROM radcheck WHERE username=:username LIMIT 1"),{"username":credentials["username"]}).first()
                    if exists_user:
                        raise HTTPException(409,"اسم مستخدم SSTP موجود مسبقاً في FreeRADIUS")
                    conn.execute(text("INSERT INTO radcheck (username,attribute,op,value) VALUES (:username,'Cleartext-Password',':=',:password)"),{"username":credentials["username"],"password":credentials["password"]})
                    conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:username,'Framed-IP-Address',':=',:ip)"),{"username":credentials["username"],"ip":vpn_ip})
                if payload.client_type=="managed_nas":
                    exists=conn.execute(text("SELECT id FROM nas WHERE nasname=:ip LIMIT 1"),{"ip":vpn_ip}).first()
                    if exists:
                        raise HTTPException(409,"عنوان VPN مسجل مسبقاً في FreeRADIUS")
                    conn.execute(text("INSERT INTO nas (nasname,shortname,type,secret,description) VALUES (:ip,:short,'mikrotik',:secret,:description)"),{"ip":vpn_ip,"short":"rmp-router-"+str(router.id),"secret":radius_secret,"description":"RMP VPN Client "+str(vpn_client.id)})
            radius_inserted=True
        db.add(AuditEvent(actor=claims.get("sub","admin"),action="router.remote_vpn_provisioned",
            target=router.name,details=f"protocol={payload.protocol};vpn_ip={vpn_ip};api_port={api_port};winbox_port={winbox_port}"))
        db.commit()
        db_committed=True
        db.refresh(vpn_client)
        server_peer_status="pending"
        server_apply_message="لم يتم تطبيق إعداد الخادم تلقائياً؛ استخدم زر تطبيق إعدادات البروتوكول."
        try:
            if payload.protocol=="wireguard":
                wireguard_server_action({"action":"apply"},request,db)
                server_peer_status="applied"
                server_apply_message="تم تطبيق Peer على خادم WireGuard وإعادة تحميل الخدمة."
            else:
                accel_result=_apply_accel_ppp_configuration(payload.protocol,request,db)
                server_peer_status=accel_result["state"]
                server_apply_message=accel_result["message"]
        except Exception as apply_error:
            server_peer_status="pending"
            server_apply_message="حُفظت بيانات العميل، لكن تطبيق إعداد الخادم تعذر: "+(str(apply_error.detail) if isinstance(apply_error,HTTPException) else "تحقق من حالة مدير VPN وإعداداته.")
        iface="rmp-"+payload.protocol+"-"+str(vpn_client.id)
        def q(value):
            return '"'+str(value).replace("\\","\\\\").replace('"','\\"')+'"'
        if payload.protocol=="wireguard":
            script=(f"/interface wireguard remove [find name={q(iface)}]\n"
                f"/interface wireguard add name={q(iface)} private-key={q(credentials['client_private_key'])} comment={q('RADIUS Manager Pro')}\n"
                f"/ip address remove [find interface={q(iface)}]\n/ip address add address={q(vpn_ip+'/32')} interface={q(iface)}\n"
                f"/interface wireguard peers remove [find interface={q(iface)}]\n/interface wireguard peers add interface={q(iface)} public-key={q(settings.public_key)} endpoint-address={q(endpoint)} endpoint-port={settings.listen_port} allowed-address={q(server_ip+'/32')} persistent-keepalive=25")
        elif payload.protocol=="sstp":
            script=(f"/interface sstp-client remove [find name={q(iface)}]\n"
                f"/interface sstp-client add name={q(iface)} connect-to={q(endpoint)} port={settings.listen_port} user={q(credentials['username'])} password={q(credentials['password'])} profile=default-encryption add-default-route=no verify-server-certificate=yes disabled=no")
        else:
            if not settings.encrypted_secret:
                raise HTTPException(409,"مفتاح IPsec المشترك غير محفوظ لإعداد L2TP")
            try:
                ipsec_secret=Fernet(key.encode()).decrypt(settings.encrypted_secret.encode()).decode("utf-8")
            except (InvalidToken,UnicodeDecodeError):
                raise HTTPException(503,"تعذر فك تشفير مفتاح IPsec المشترك")
            script=(f"/interface l2tp-client remove [find name={q(iface)}]\n"
                f"/interface l2tp-client add name={q(iface)} connect-to={q(endpoint)} port={settings.listen_port} user={q(credentials['username'])} password={q(credentials['password'])} use-ipsec=yes ipsec-secret={q(ipsec_secret)} profile=default-encryption add-default-route=no disabled=no")
        script+=("\n/ip service set api address="+q(server_ip+"/32")+" disabled=no"
                 "\n/ip service set winbox address="+q(server_ip+"/32")+" port=8291 disabled=no"
                 "\n/ip firewall filter remove [find comment=RMP-VPN-MGMT]"
                 "\n/ip firewall filter remove [find comment=RMP-DENY-WAN-MGMT]"
                 "\n/ip firewall filter add chain=input protocol=tcp dst-port=8728,8291 action=drop comment=RMP-DENY-WAN-MGMT place-before=0"
                 "\n/ip firewall filter add chain=input src-address="+q(server_ip+"/32")+" protocol=tcp dst-port=8728,8291 action=accept comment=RMP-VPN-MGMT place-before=0")
        if payload.client_type=="managed_nas":
            script+=("\n/radius remove [find comment="+q("RADIUS MANAGER PRO VPN "+str(vpn_client.id))+"]"
                "\n/radius add address="+q(server_ip)+" secret="+q(radius_secret)+" service=ppp,hotspot,login src-address="+q(vpn_ip)+" timeout=3s comment="+q("RADIUS MANAGER PRO VPN "+str(vpn_client.id))+
                "\n/radius incoming set accept=yes port="+str(_radius_coa_port())+
                "\n/ppp aaa set use-radius=yes accounting=yes interim-update=5m"+
                "\n/ip hotspot profile set [find] use-radius=yes")
        return {"router_id":router.id,"vpn_client_id":vpn_client.id,"protocol":payload.protocol,
            "vpn_ip":vpn_ip,"remote_api_port":api_port,"remote_winbox_port":winbox_port,
            "connection_status":"pending","routeros_script":script,"one_line_command":script.replace("\n",";"),
            "server_peer_status":server_peer_status,"message":"تم إنشاء بيانات الربط وتوليد الأمر. "+server_apply_message+" نفّذ الأمر على MikroTik بعد التأكد من حالة الخادم."}
    except HTTPException:
        if db_committed:
            raise
        db.rollback()
        try:
            rollback_radius_records()
        except Exception:
            raise HTTPException(503,"تعذر التراجع عن سجلات RADIUS بعد فشل تجهيز الراوتر؛ يلزم فحص FreeRADIUS")
        raise
    except IntegrityError:
        if db_committed:
            raise HTTPException(503,"تم حفظ بيانات الربط لكن حدث تعارض لاحق؛ راجع سجل VPN لهذا الراوتر")
        db.rollback()
        try:
            rollback_radius_records()
        except Exception:
            raise HTTPException(503,"تعذر التراجع عن سجلات RADIUS بعد تعارض التخصيص؛ يلزم فحص FreeRADIUS")
        raise HTTPException(409,"تعارض في تخصيص عنوان VPN أو أحد المنافذ؛ أعد المحاولة")
    except Exception as exc:
        if db_committed:
            raise HTTPException(503,"تم حفظ بيانات الربط، لكن تعذر إكمال إنشاء أمر MikroTik؛ افتح سجل عميل VPN لاستعادته") from exc
        db.rollback()
        try:
            rollback_radius_records()
        except Exception:
            raise HTTPException(503,"تعذر التراجع عن سجلات RADIUS بعد فشل تجهيز الراوتر؛ يلزم فحص FreeRADIUS") from exc
        raise HTTPException(503,"تعذر إكمال تجهيز VPN؛ لم يتم اعتماد الربط في قاعدة البيانات") from exc


@app.get("/api/routers/{router_id}/remote-vpn")
def get_remote_router_vpn(router_id:int,request:Request,db:Session=Depends(db_session)):
    _vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None:
        raise HTTPException(404,"الراوتر غير موجود")
    return {"router_id":router.id,"vpn_protocol":router.vpn_protocol,"vpn_ip":router.vpn_ip,
        "remote_api_port":router.remote_api_port,"remote_winbox_port":router.remote_winbox_port,"remote_forward_active":router.remote_forward_active,"remote_access_cidr":router.remote_access_cidr,
        "connection_status":router.connection_status,"last_seen_at":router.last_seen_at}


def _remote_port_forward_control(action:str,router:MikrotikRouter,server_ip:str,server_network:str,source_cidr:str|None=None,winbox_enabled:bool|None=None):
    payload={"action":action,"router_id":router.id,"vpn_ip":router.vpn_ip,
        "server_ip":server_ip,"server_network":server_network,"api_port":router.remote_api_port,
        "winbox_port":router.remote_winbox_port,
        "winbox_enabled":router.remote_winbox_enabled if winbox_enabled is None else winbox_enabled,
        "source_cidr":source_cidr if source_cidr is not None else router.remote_access_cidr}
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
            control.settimeout(45)
            control.connect("/run/rmp-remote-port-forward.sock")
            control.sendall((json.dumps(payload)+"\n").encode("utf-8"))
            chunks=[]
            while True:
                part=control.recv(8192)
                if not part:
                    break
                chunks.append(part)
                if b"\n" in part:
                    break
        result=json.loads(b"".join(chunks).split(b"\n",1)[0].decode("utf-8"))
    except (FileNotFoundError,ConnectionRefusedError,TimeoutError,OSError,ValueError,json.JSONDecodeError):
        raise HTTPException(503,"مدير تحويل المنافذ غير مثبت أو لم يستجب؛ لم يتم تغيير حالة الوصول البعيد")
    if not result.get("success"):
        message=result.get("error","تعذر تنفيذ قواعد تحويل المنافذ")
        if "IPv4 forwarding is disabled" in message:
            raise HTTPException(409,"تحويل IPv4 غير مفعّل على الخادم. راجع إعداد net.ipv4.ip_forward يدوياً قبل التفعيل.")
        raise HTTPException(503,"تعذر تطبيق قواعد DNAT/SNAT: "+message)
    return result


@app.post("/api/routers/{router_id}/remote-vpn/port-forward")
def set_remote_router_port_forward(router_id:int,payload:RemotePortForwardIn,request:Request,db:Session=Depends(db_session)):
    claims=_vpn_operator(request)
    router=db.get(MikrotikRouter,router_id)
    if router is None or not router.vpn_ip or not router.remote_api_port or not router.remote_winbox_port:
        raise HTTPException(409,"لا توجد بيانات VPN مكتملة لهذا الراوتر")
    settings=db.query(VPNServerSetting).filter_by(protocol=router.vpn_protocol).first()
    if settings is None:
        raise HTTPException(409,"إعدادات خادم VPN غير موجودة")
    try:
        server_interface=ipaddress.ip_interface(settings.server_interface)
        server_ip=str(server_interface.ip)
        server_network=str(server_interface.network)
        peer_ip=ipaddress.ip_address(router.vpn_ip)
        if (server_interface.version!=4 or not server_interface.network.is_private
                or peer_ip.version!=4 or peer_ip not in server_interface.network
                or peer_ip==server_interface.ip):
            raise ValueError()
    except ValueError:
        raise HTTPException(409,"عنوان بوابة VPN وعنوان الراوتر يجب أن يكونا ضمن شبكة IPv4 خاصة واحدة")
    was_active=router.remote_forward_active
    source_for_audit=router.remote_access_cidr
    if payload.action=="activate":
        try:
            allowed_source=ipaddress.ip_network(payload.source_cidr.strip(),strict=False)
            if allowed_source.version!=4 or allowed_source.prefixlen<16 or not allowed_source.network_address.is_global:
                raise ValueError()
        except ValueError:
            raise HTTPException(422,"أدخل عنوان IP عاماً أو شبكة عامة موثوقة بصيغة CIDR وببادئة /16 أو أضيق")
        source_for_audit=str(allowed_source)
        if router.remote_forward_active and router.remote_access_cidr!=str(allowed_source):
            raise HTTPException(409,"أوقف تحويل المنافذ الحالي قبل تغيير شبكة السماح")
        if router.connection_status!="online":
            raise HTTPException(409,"لا يمكن تفعيل الوصول البعيد قبل نجاح فحص منفذ API عبر نفق VPN")
        if not settings.endpoint:
            raise HTTPException(409,"عنوان الخادم العام غير محفوظ")
        try:
            public_ip=ipaddress.ip_address(settings.endpoint)
            if public_ip.version!=4:
                raise HTTPException(409,"مدير تحويل المنافذ الحالي يدعم عنوان الخادم العام IPv4 فقط")
        except ValueError:
            pass
        result=_remote_port_forward_control("activate",router,server_ip,server_network,str(allowed_source),payload.winbox_enabled)
        router.remote_forward_active=True
        router.remote_winbox_enabled=payload.winbox_enabled
        router.remote_access_cidr=str(allowed_source)
        action_name="router.remote_port_forward_activated"
    else:
        if not router.remote_forward_active:
            return {"success":True,"active":False,"message":"تحويل المنافذ غير مفعّل لهذا الراوتر"}
        result=_remote_port_forward_control("deactivate",router,server_ip,server_network,winbox_enabled=router.remote_winbox_enabled)
        router.remote_forward_active=False
        router.remote_access_cidr=""
        action_name="router.remote_port_forward_deactivated"
    db.add(AuditEvent(actor=claims.get("sub","admin"),action=action_name,target=router.name,
        details=f"vpn_ip={router.vpn_ip};api_port={router.remote_api_port};winbox_port={router.remote_winbox_port};source_cidr={source_for_audit}"))
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        try:
            _remote_port_forward_control("activate" if was_active else "deactivate",router,server_ip,server_network,source_for_audit,router.remote_winbox_enabled)
        except Exception:
            raise HTTPException(503,"فشل حفظ حالة تحويل المنافذ وتعذر إعادة مزامنة قواعد الخادم؛ يلزم فحص قواعد NAT") from exc
        raise HTTPException(503,"تعذر حفظ حالة تحويل المنافذ؛ تمت إعادة قواعد الخادم إلى حالتها السابقة") from exc
    return {"success":True,"active":router.remote_forward_active,
        "remote_api_address":settings.endpoint+":"+str(router.remote_api_port),
        "remote_winbox_address":settings.endpoint+":"+str(router.remote_winbox_port) if router.remote_winbox_enabled else None,
        "remote_winbox_enabled":router.remote_winbox_enabled,
        "manager":result,"message":"تم تحديث قواعد DNAT/SNAT على Ubuntu. يلزم التأكد من سماح AWS Security Group وNetwork ACL للمنافذ الخارجية؛ لم يتم تعديلهما تلقائياً."}




async def _remote_vpn_health_loop():
    """Synchronize VPN handshakes, RouterOS API reachability and accounting counters every minute."""
    while True:
        db=SessionLocal()
        try:
            now=datetime.now(timezone.utc)
            wg_peers={}
            try:
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
                    control.settimeout(8)
                    control.connect("/run/rmp-vpn-wireguard.sock")
                    control.sendall((json.dumps({"action":"peers"})+"\n").encode("utf-8"))
                    raw=control.recv(65536)
                response=json.loads(raw.split(b"\n",1)[0].decode("utf-8"))
                if response.get("success"):
                    peers=json.loads(response.get("output","[]"))
                    wg_peers={p.get("public_key"):p for p in peers if isinstance(p,dict)}
            except (OSError,ValueError,TypeError,json.JSONDecodeError):
                wg_peers={}
            routers=db.query(MikrotikRouter).filter(
                MikrotikRouter.vpn_ip.isnot(None),
                MikrotikRouter.vpn_ip!="",
                MikrotikRouter.remote_api_port.isnot(None)
            ).all()
            for router in routers:
                client=db.query(VPNClient).filter_by(router_id=router.id).first()
                api_online=False
                try:
                    _,writer=await asyncio.wait_for(asyncio.open_connection(router.vpn_ip,8728),timeout=4.0)
                    api_online=True
                    writer.close()
                    await writer.wait_closed()
                except (OSError,asyncio.TimeoutError):
                    pass
                tunnel_online=False
                if client and client.protocol=="wireguard":
                    peer=wg_peers.get(client.client_public_key)
                    if peer:
                        handshake=int(peer.get("latest_handshake") or 0)
                        tunnel_online=bool(handshake and now.timestamp()-handshake<=180)
                        client.rx_bytes=int(peer.get("rx_bytes") or 0)
                        client.tx_bytes=int(peer.get("tx_bytes") or 0)
                        client.last_handshake_at=datetime.fromtimestamp(handshake,timezone.utc).replace(tzinfo=None) if handshake else None
                elif client and radius_engine is not None:
                    try:
                        with radius_engine.connect() as conn:
                            usage=conn.execute(text("""SELECT COUNT(*) AS sessions,
                                COALESCE(SUM((COALESCE(acctinputgigawords,0)<<32)+COALESCE(acctinputoctets,0)),0) AS rx,
                                COALESCE(SUM((COALESCE(acctoutputgigawords,0)<<32)+COALESCE(acctoutputoctets,0)),0) AS tx
                                FROM radacct WHERE acctstoptime IS NULL
                                AND (nasipaddress=:ip OR framedipaddress=:ip)"""),{"ip":router.vpn_ip}).mappings().first()
                        if usage:
                            tunnel_online=int(usage["sessions"] or 0)>0
                            client.rx_bytes=int(usage["rx"] or 0)
                            client.tx_bytes=int(usage["tx"] or 0)
                    except Exception:
                        pass
                online=api_online or tunnel_online
                router.connection_status="online" if api_online else "offline"
                if api_online:
                    router.last_seen_at=now.replace(tzinfo=None)
                if client:
                    client.status="online" if online else "offline"
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()
        await asyncio.sleep(60)


def _disconnect_radius_username(username:str)->dict:
    """Send real RFC 5176 Disconnect-Requests to every NAS with an active session."""
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{2,64}",username):
        return {"sent":0,"acknowledged":0,"errors":["Invalid RADIUS username"]}
    if radius_engine is None or shutil.which("radclient") is None:
        return {"sent":0,"acknowledged":0,"errors":["FreeRADIUS SQL or radclient is unavailable"]}
    with radius_engine.connect() as conn:
        rows=conn.execute(text("""SELECT r.acctsessionid,r.nasipaddress,n.secret
            FROM radacct r LEFT JOIN nas n ON n.nasname=r.nasipaddress
            WHERE r.username=:username AND r.acctstoptime IS NULL"""),{"username":username}).mappings().all()
    acknowledged=0
    errors=[]
    for row in rows:
        secret_path=None
        try:
            nas_ip=str(ipaddress.IPv4Address(str(row["nasipaddress"]).strip()))
            session_id=str(row["acctsessionid"] or "")
            secret=str(row["secret"] or "")
            if (not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",secret)
                    or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",session_id)):
                raise ValueError("NAS shared secret or Acct-Session-Id is missing/invalid")
            with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",delete=False) as secret_file:
                secret_file.write(secret)
                secret_path=secret_file.name
            os.chmod(secret_path,0o600)
            packet=f'User-Name = "{username}"\nAcct-Session-Id = "{session_id}"\nNAS-IP-Address = {nas_ip}\n'
            proc=subprocess.run(["radclient","-r","1","-t","3","-S",secret_path,
                f"{nas_ip}:{_radius_coa_port()}","disconnect"],input=packet,text=True,
                capture_output=True,timeout=5,check=False,
                env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"})
            if proc.returncode==0 and "Disconnect-ACK" in proc.stdout:
                acknowledged+=1
            else:
                errors.append(f"{nas_ip}: {(proc.stdout+proc.stderr)[-300:]}")
        except Exception as exc:
            errors.append(str(exc)[:300])
        finally:
            if secret_path and os.path.exists(secret_path):
                os.unlink(secret_path)
    return {"sent":len(rows),"acknowledged":acknowledged,"errors":errors}


def _send_radius_coa_username(username:str, attributes:dict[str,str])->dict:
    """Send RFC 5176 CoA-Request packets to active NAS sessions using their SQL secrets."""
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{2,64}",username):
        return {"sent":0,"acknowledged":0,"errors":["Invalid RADIUS username"]}
    if radius_engine is None or shutil.which("radclient") is None:
        return {"sent":0,"acknowledged":0,"errors":["FreeRADIUS SQL or radclient is unavailable"]}
    allowed={"Mikrotik-Rate-Limit","WISPr-Bandwidth-Max-Up","WISPr-Bandwidth-Max-Down"}
    if not attributes or any(name not in allowed or not re.fullmatch(r"[A-Za-z0-9./: -]{1,96}",str(value)) for name,value in attributes.items()):
        raise ValueError("Unsupported or unsafe CoA attributes")
    with radius_engine.connect() as conn:
        rows=conn.execute(text("""SELECT r.acctsessionid,r.nasipaddress,n.secret
            FROM radacct r LEFT JOIN nas n ON n.nasname=r.nasipaddress
            WHERE r.username=:username AND r.acctstoptime IS NULL"""),{"username":username}).mappings().all()
    acknowledged=0
    errors=[]
    for row in rows:
        secret_path=None
        try:
            nas_ip=str(ipaddress.IPv4Address(str(row["nasipaddress"]).strip()))
            session_id=str(row["acctsessionid"] or "")
            secret=str(row["secret"] or "")
            if not secret or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",session_id):
                raise ValueError("NAS shared secret or Acct-Session-Id is missing/invalid")
            with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",delete=False) as secret_file:
                secret_file.write(secret)
                secret_path=secret_file.name
            os.chmod(secret_path,0o600)
            packet=f'User-Name = "{username}"\nAcct-Session-Id = "{session_id}"\nNAS-IP-Address = {nas_ip}\n'
            for name,value in attributes.items():
                packet+=f'{name} = "{value}"\n'
            proc=subprocess.run(["radclient","-r","1","-t","3","-S",secret_path,
                f"{nas_ip}:{_radius_coa_port()}","coa"],input=packet,text=True,
                capture_output=True,timeout=5,check=False,
                env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"})
            if proc.returncode==0 and "CoA-ACK" in proc.stdout:
                acknowledged+=1
            else:
                errors.append(f"{nas_ip}: {(proc.stdout+proc.stderr)[-300:]}")
        except Exception as exc:
            errors.append(str(exc)[:300])
        finally:
            if secret_path and os.path.exists(secret_path):
                os.unlink(secret_path)
    return {"sent":len(rows),"acknowledged":acknowledged,"errors":errors}


def _radius_accounting_total(row, octets_key, gigawords_key):
    octets=int(row[octets_key] or 0)
    gigawords=int(row[gigawords_key] or 0)
    if octets<0 or gigawords<0:
        return 0
    return gigawords*4294967296+octets


def _radius_datetime(value):
    if isinstance(value,datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    if isinstance(value,str):
        try:
            return datetime.fromisoformat(value.replace("Z","+00:00")).replace(tzinfo=None)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S","%Y-%m-%dT%H:%M:%S"):
                try:
                    return datetime.strptime(value,fmt)
                except ValueError:
                    pass
    return None


def _sample_radius_usage(db:Session, now:datetime):
    """Persist deltas from cumulative radacct octet counters; handles sessions crossing midnight."""
    if radius_engine is None:
        return 0
    sampled_at=now.astimezone(timezone.utc).replace(tzinfo=None) if now.tzinfo else now
    day_start=datetime.combine(sampled_at.date(),datetime.min.time())
    month_start=datetime(sampled_at.year,sampled_at.month,1)
    cutoff=sampled_at-timedelta(minutes=3)
    with radius_engine.connect() as conn:
        rows=conn.execute(text("""SELECT radacctid,username,nasipaddress,acctsessionid,acctstarttime,
            acctinputoctets,acctinputgigawords,acctoutputoctets,acctoutputgigawords
            FROM radacct WHERE acctstoptime IS NULL OR acctstoptime>=:cutoff"""),
            {"cutoff":cutoff}).mappings().all()
    sampled=0
    for row in rows:
        username=str(row["username"] or "")
        nas_ip=str(row["nasipaddress"] or "")
        session_id=str(row["acctsessionid"] or row["radacctid"] or "")
        if not username or not session_id:
            continue
        session_key=hashlib.sha256((username+"|"+nas_ip+"|"+session_id).encode("utf-8")).hexdigest()
        input_total=_radius_accounting_total(row,"acctinputoctets","acctinputgigawords")
        output_total=_radius_accounting_total(row,"acctoutputoctets","acctoutputgigawords")
        total=input_total+output_total
        started=_radius_datetime(row["acctstarttime"])
        previous=db.query(RadiusUsageSession).filter_by(session_key=session_key).with_for_update().first()
        if previous is None:
            daily_delta=total if started is not None and started>=day_start else 0
            monthly_delta=total if started is not None and started>=month_start else 0
            previous=RadiusUsageSession(session_key=session_key,username=username,nasipaddress=nas_ip,
                acctsessionid=session_id,last_input_bytes=input_total,last_output_bytes=output_total,
                last_sampled_at=sampled_at)
            db.add(previous)
        else:
            delta_input=input_total-previous.last_input_bytes
            delta_output=output_total-previous.last_output_bytes
            if delta_input<0: delta_input=input_total
            if delta_output<0: delta_output=output_total
            delta=max(0,delta_input)+max(0,delta_output)
            gap=sampled_at-previous.last_sampled_at
            daily_delta=delta if previous.last_sampled_at>=day_start or gap<=timedelta(minutes=3) else 0
            monthly_delta=delta if previous.last_sampled_at>=month_start or gap<=timedelta(minutes=3) else 0
            previous.username=username
            previous.nasipaddress=nas_ip
            previous.acctsessionid=session_id
            previous.last_input_bytes=input_total
            previous.last_output_bytes=output_total
            previous.last_sampled_at=sampled_at
        if daily_delta or monthly_delta:
            db.add(RadiusUsageSample(session_key=session_key,username=username,sampled_at=sampled_at,
                daily_bytes=daily_delta,monthly_bytes=monthly_delta))
        sampled+=1
    db.query(RadiusUsageSession).filter(RadiusUsageSession.last_sampled_at<sampled_at-timedelta(days=45)).delete(synchronize_session=False)
    db.query(RadiusUsageSample).filter(RadiusUsageSample.sampled_at<sampled_at-timedelta(days=40)).delete(synchronize_session=False)
    db.commit()
    return sampled


async def _subscriber_fup_loop():
    """Sample real RADIUS octet counters and enforce daily/monthly data caps every minute."""
    while True:
        db=SessionLocal()
        try:
            if radius_engine is not None:
                now=datetime.now(timezone.utc)
                _sample_radius_usage(db,now)
                day_start=datetime.combine(now.date(),datetime.min.time())
                month_start=datetime(now.year,now.month,1)
                active=db.query(Subscription).filter(
                    Subscription.status=="active",Subscription.start_date<=now.date(),
                    Subscription.end_date>=now.date()).order_by(
                    Subscription.subscriber_id,Subscription.end_date.desc(),Subscription.id.desc()).all()
                seen_subscribers=set()
                for subscription in active:
                    if subscription.subscriber_id in seen_subscribers:
                        continue
                    seen_subscribers.add(subscription.subscriber_id)
                    subscriber=db.get(Subscriber,subscription.subscriber_id)
                    plan=db.get(Plan,subscription.plan_id)
                    if not subscriber or not plan or not subscriber.active:
                        continue
                    daily_used=int(db.query(func.coalesce(func.sum(RadiusUsageSample.daily_bytes),0)).filter(
                        RadiusUsageSample.username==subscriber.username,
                        RadiusUsageSample.sampled_at>=day_start).scalar() or 0) if plan.daily_quota_bytes else 0
                    monthly_used=int(db.query(func.coalesce(func.sum(RadiusUsageSample.monthly_bytes),0)).filter(
                        RadiusUsageSample.username==subscriber.username,
                        RadiusUsageSample.sampled_at>=month_start).scalar() or 0) if plan.monthly_quota_bytes else 0
                    exceeded_month=bool(plan.monthly_quota_bytes and monthly_used>=plan.monthly_quota_bytes)
                    exceeded_day=bool(plan.daily_quota_bytes and daily_used>=plan.daily_quota_bytes)
                    apply_fup=exceeded_month or exceeded_day
                    if apply_fup==bool(subscription.fup_applied):
                        continue
                    down=int(plan.fup_download_mbps if apply_fup else plan.download_mbps)
                    up=int(plan.fup_upload_mbps if apply_fup else plan.upload_mbps)
                    if apply_fup and (down<1 or up<1):
                        continue
                    rate=f"{up}M/{down}M"
                    with radius_engine.begin() as conn:
                        conn.execute(text("DELETE FROM radreply WHERE username=:u AND attribute IN ('Mikrotik-Rate-Limit','WISPr-Bandwidth-Max-Up','WISPr-Bandwidth-Max-Down')"),{"u":subscriber.username})
                        conn.execute(text("INSERT INTO radreply (username,attribute,op,value) VALUES (:u,'Mikrotik-Rate-Limit',':=',:rate),(:u,'WISPr-Bandwidth-Max-Down',':=',:down),(:u,'WISPr-Bandwidth-Max-Up',':=',:up)"),
                            {"u":subscriber.username,"rate":rate,"down":down*1000000,"up":up*1000000})
                    attributes={"Mikrotik-Rate-Limit":rate,"WISPr-Bandwidth-Max-Down":str(down*1000000),"WISPr-Bandwidth-Max-Up":str(up*1000000)}
                    outcome=_send_radius_coa_username(subscriber.username,attributes)
                    if outcome.get("errors") and any("unavailable" in str(error).lower() for error in outcome["errors"]):
                        continue
                    if outcome["sent"]==0 or outcome["acknowledged"]==outcome["sent"]:
                        subscription.fup_applied=apply_fup
                        subscription.fup_updated_at=now.replace(tzinfo=None)
                        db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()
        await asyncio.sleep(60)


async def _subscriber_expiration_loop():
    """Enforce expired subscriptions against FreeRADIUS and disconnect live NAS sessions."""
    while True:
        db=SessionLocal()
        try:
            today=date.today()
            expired=db.query(Subscription).filter(
                Subscription.status=="active",Subscription.end_date<today).all()
            for subscription in expired:
                subscription.status="expired"
            db.commit()
            pending=db.query(Subscription).filter(
                Subscription.status=="expired",
                ((Subscription.radius_enforced_at.is_(None)) | (Subscription.disconnect_sent_at.is_(None)))
            ).all()
            for subscription in pending:
                subscriber=db.get(Subscriber,subscription.subscriber_id)
                if subscriber is None:
                    continue
                replacement=db.query(Subscription.id).filter(
                    Subscription.subscriber_id==subscriber.id,
                    Subscription.status=="active",
                    Subscription.start_date<=today,
                    Subscription.end_date>=today,
                    Subscription.id!=subscription.id
                ).first()
                if replacement:
                    continue
                try:
                    if subscription.radius_enforced_at is None:
                        _resync_saved_radius_credential(db,subscriber)
                        subscription.radius_enforced_at=datetime.now(timezone.utc).replace(tzinfo=None)
                        db.commit()
                    if subscription.disconnect_sent_at is None and radius_engine is not None and shutil.which("radclient"):
                        outcome=_disconnect_radius_username(subscriber.username)
                        if outcome["sent"]==0 or outcome["acknowledged"]==outcome["sent"]:
                            subscription.disconnect_sent_at=datetime.now(timezone.utc).replace(tzinfo=None)
                            db.commit()
                except Exception:
                    db.rollback()
        except Exception:
            db.rollback()
        finally:
            db.close()
        await asyncio.sleep(60)


async def _voucher_radius_sync_loop():
    """Retry FreeRADIUS synchronization for already-redeemed voucher credentials."""
    while True:
        db=SessionLocal()
        try:
            pending=db.query(PrepaidVoucher).filter(
                PrepaidVoucher.redeemed_at.isnot(None),
                PrepaidVoucher.radius_synced_at.is_(None),
                PrepaidVoucher.subscriber_id.isnot(None)
            ).order_by(PrepaidVoucher.id.asc()).limit(50).all()
            for voucher in pending:
                subscriber=db.get(Subscriber,voucher.subscriber_id)
                if subscriber is None:
                    continue
                try:
                    _resync_saved_radius_credential(db,subscriber)
                    voucher.radius_synced_at=datetime.now(timezone.utc).replace(tzinfo=None)
                    db.commit()
                except Exception:
                    db.rollback()
        except Exception:
            db.rollback()
        finally:
            db.close()
        await asyncio.sleep(60)


@app.on_event("startup")
async def start_remote_vpn_health_monitor():
    app.state.remote_vpn_health_task=asyncio.create_task(_remote_vpn_health_loop())
    app.state.subscriber_expiration_task=asyncio.create_task(_subscriber_expiration_loop())
    app.state.subscriber_fup_task=asyncio.create_task(_subscriber_fup_loop())
    app.state.voucher_radius_sync_task=asyncio.create_task(_voucher_radius_sync_loop())


@app.on_event("shutdown")
async def stop_remote_vpn_health_monitor():
    for task_name in ("remote_vpn_health_task","subscriber_expiration_task","subscriber_fup_task","voucher_radius_sync_task"):
        task=getattr(app.state,task_name,None)
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
