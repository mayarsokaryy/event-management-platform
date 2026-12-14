import os, time, uuid, json
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import FastAPI, Depends, HTTPException, Header, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from sqlalchemy import (create_engine, String, Integer, Boolean, DateTime, ForeignKey,
                        UniqueConstraint, Text, select, update, func, case)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg://emp:emp@db:5432/emp")
JWT_SECRET = os.getenv("JWT_SECRET", "dev-only-change-this-secret")
JWT_ALGORITHM = "HS256"
TOKEN_MINUTES = 8 * 60
password_hash = PasswordHash.recommended()
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

class Base(DeclarativeBase): pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(30))

class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    organizer_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    title: Mapped[str] = mapped_column(String(180))
    description: Mapped[str] = mapped_column(Text, default="")
    venue: Mapped[str] = mapped_column(String(180), default="TBA")
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    capacity: Mapped[int] = mapped_column(Integer)
    ticket_price_egp: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reserved: Mapped[int] = mapped_column(Integer, default=0)
    published: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Booking(Base):
    __tablename__ = "bookings"
    __table_args__ = (UniqueConstraint("attendee_id", "idempotency_key", name="uq_booking_idempotency"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("events.id"), index=True)
    attendee_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    quantity: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30), default="PENDING_PAYMENT")
    idempotency_key: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Payment(Base):
    __tablename__ = "payments"
    id: Mapped[int] = mapped_column(primary_key=True)
    booking_id: Mapped[int] = mapped_column(ForeignKey("bookings.id"), unique=True)
    provider_event_id: Mapped[Optional[str]] = mapped_column(String(150), unique=True, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="PENDING")
    provider_reference: Mapped[str] = mapped_column(String(100), default="")

class DigitalTicket(Base):
    __tablename__ = "digital_tickets"
    id: Mapped[int] = mapped_column(primary_key=True)
    booking_id: Mapped[int] = mapped_column(ForeignKey("bookings.id"), unique=True)
    code: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    used: Mapped[bool] = mapped_column(Boolean, default=False)

class Outbox(Base):
    __tablename__ = "notification_outbox"
    id: Mapped[int] = mapped_column(primary_key=True)
    topic: Mapped[str] = mapped_column(String(100))
    payload: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="PENDING")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class LoginIn(BaseModel): email: str; password: str
class EventIn(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str = ""
    venue: str = "TBA"
    starts_at: datetime
    capacity: int = Field(gt=0, le=100000)
    ticket_price_egp: int = Field(ge=0, le=1000000)
    published: bool = False
class BookingIn(BaseModel): event_id: int; quantity: int = Field(gt=0, le=10)
class PaymentIn(BaseModel): outcome: str = Field(pattern="^(success|fail)$")
class CheckinIn(BaseModel): ticket_code: str

app = FastAPI(title="Event Management Platform API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def make_token(user: User):
    payload = {"sub": str(user.id), "role": user.role, "exp": datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES)}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def current_user(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    try: data = jwt.decode(authorization[7:], JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError: raise HTTPException(401, "Invalid or expired token")
    user = db.get(User, int(data["sub"]))
    if not user: raise HTTPException(401, "User not found")
    return user

def require_role(*roles):
    def checker(user: User = Depends(current_user)):
        if user.role not in roles: raise HTTPException(403, "Insufficient role")
        return user
    return checker

def audit(db, actor, action, detail=""):
    db.add(AuditLog(actor_id=actor.id, action=action, detail=detail))

def event_json(e, db):
    return {"id":e.id,"title":e.title,"description":e.description,"venue":e.venue,
            "starts_at":e.starts_at.isoformat(),"capacity":e.capacity,"remaining":e.capacity-e.reserved,"ticket_price_egp":e.ticket_price_egp,"published":e.published}

@app.on_event("startup")
def startup():
    for _ in range(20):
        try:
            Base.metadata.create_all(engine)
            # Safe migration for existing databases: preserve rows and set old events to EGP 0.
            from sqlalchemy import inspect, text
            columns = {c["name"] for c in inspect(engine).get_columns("events")}
            if "ticket_price_egp" not in columns:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE events ADD COLUMN ticket_price_egp INTEGER NOT NULL DEFAULT 0"))
            with SessionLocal() as db:
                defaults = [("attendee@emp.test","Attendee123!","ATTENDEE"),
                            ("organizer@emp.test","Organizer123!","ORGANIZER"),
                            ("admin@emp.test","Admin123!","ADMIN"),
                            ("staff@emp.test","Staff123!","STAFF"),
]
                for email,pw,role in defaults:
                    if not db.scalar(select(User).where(User.email==email)):
                        db.add(User(email=email,password_hash=password_hash.hash(pw),role=role))
                db.commit()
            return
        except Exception:
            time.sleep(2)
    raise RuntimeError("Database unavailable")

@app.get("/health")
def health(): return {"status":"ok"}

@app.post("/api/v1/auth/login")
def login(data: LoginIn, db: Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.email==data.email.lower()))
    if not user or not password_hash.verify(data.password,user.password_hash): raise HTTPException(401,"Invalid email or password")
    if user.role in {"SPONSOR", "SPEAKER"}:
        raise HTTPException(403, "This role is no longer available.")
    return {"access_token":make_token(user),"token_type":"bearer","role":user.role,"email":user.email}

@app.get("/api/v1/events")
def list_events(category: Optional[str]=None, db: Session=Depends(get_db)):
    rows=db.scalars(select(Event).where(Event.published==True).order_by(Event.starts_at)).all()
    return [event_json(e,db) for e in rows]

@app.get("/api/v1/events/{event_id}")
def event_details(event_id:int,db:Session=Depends(get_db)):
    e=db.get(Event,event_id)
    if not e or not e.published: raise HTTPException(404,"Event not found")
    return event_json(e,db)

@app.post("/api/v1/events",status_code=201)
def create_event(data:EventIn, user:User=Depends(require_role("ORGANIZER")),db:Session=Depends(get_db)):
    e=Event(organizer_id=user.id,**data.model_dump())
    db.add(e); db.flush(); audit(db,user,"EVENT_CREATED",str(e.id)); db.commit(); db.refresh(e)
    return event_json(e,db)

@app.patch("/api/v1/events/{event_id}")
def update_event(event_id:int,data:EventIn,user:User=Depends(require_role("ORGANIZER")),db:Session=Depends(get_db)):
    e=db.get(Event,event_id)
    if not e: raise HTTPException(404,"Event not found")
    if e.organizer_id!=user.id: raise HTTPException(403,"You do not own this event")
    if data.capacity < e.reserved: raise HTTPException(409,"Capacity cannot be lower than already reserved tickets")
    for k,v in data.model_dump().items(): setattr(e,k,v)
    audit(db,user,"EVENT_UPDATED",str(e.id)); db.commit(); db.refresh(e); return event_json(e,db)

@app.post("/api/v1/bookings",status_code=201)
def create_booking(data:BookingIn, idempotency_key:Optional[str]=Header(default=None,alias="Idempotency-Key"), user:User=Depends(require_role("ATTENDEE")),db:Session=Depends(get_db)):
    if not idempotency_key: raise HTTPException(400,"Idempotency-Key header is required")
    existing=db.scalar(select(Booking).where(Booking.attendee_id==user.id,Booking.idempotency_key==idempotency_key))
    if existing:
        existing_event=db.get(Event, existing.event_id)
        return {"booking_id":existing.id,"status":existing.status,"quantity":existing.quantity,"unit_price_egp":existing_event.ticket_price_egp,"total_price_egp":existing_event.ticket_price_egp*existing.quantity,"idempotent_replay":True}
    # Atomic conditional UPDATE is the consistency boundary: competing requests cannot reserve beyond capacity.
    result=db.execute(update(Event).where(Event.id==data.event_id,Event.published==True,
                         Event.reserved + data.quantity <= Event.capacity).values(reserved=Event.reserved+data.quantity))
    if result.rowcount != 1:
        db.rollback()
        if not db.get(Event,data.event_id): raise HTTPException(404,"Event not found")
        raise HTTPException(409,"Event is sold out or has insufficient remaining capacity")
    event = db.get(Event, data.event_id)
    booking=Booking(event_id=data.event_id,attendee_id=user.id,quantity=data.quantity,idempotency_key=idempotency_key)
    db.add(booking); db.flush(); db.add(Payment(booking_id=booking.id)); audit(db,user,"BOOKING_CREATED",str(booking.id)); db.commit()
    return {"booking_id":booking.id,"status":booking.status,"quantity":booking.quantity,"unit_price_egp":event.ticket_price_egp,"total_price_egp":event.ticket_price_egp*booking.quantity,"idempotent_replay":False}

@app.get("/api/v1/bookings/me")
def my_bookings(user:User=Depends(require_role("ATTENDEE")),db:Session=Depends(get_db)):
    rows=db.scalars(select(Booking).where(Booking.attendee_id==user.id).order_by(Booking.id.desc())).all()
    return [{"booking_id":b.id,"event_id":b.event_id,"quantity":b.quantity,"status":b.status} for b in rows]

@app.post("/api/v1/bookings/{booking_id}/payments")
def simulate_payment(booking_id:int,data:PaymentIn,user:User=Depends(require_role("ATTENDEE")),db:Session=Depends(get_db)):
    b=db.get(Booking,booking_id)
    if not b: raise HTTPException(404,"Booking not found")
    if b.attendee_id!=user.id: raise HTTPException(403,"Not your booking")
    if b.status=="CONFIRMED":
        t=db.scalar(select(DigitalTicket).where(DigitalTicket.booking_id==b.id))
        return {"booking_id":b.id,"status":b.status,"ticket_code":t.code if t else None}
    if b.status!="PENDING_PAYMENT": raise HTTPException(409,"Booking is not payable")
    p=db.scalar(select(Payment).where(Payment.booking_id==b.id))
    provider_event_id="sim-"+str(uuid.uuid4())
    p.provider_event_id=provider_event_id; p.provider_reference="SIM-"+str(b.id)
    if data.outcome=="success":
        p.status="PAID"; b.status="CONFIRMED"
        ticket=DigitalTicket(booking_id=b.id,code="EMP-"+uuid.uuid4().hex[:16].upper()); db.add(ticket)
        db.add(Outbox(topic="BOOKING_CONFIRMED",payload=json.dumps({"booking_id":b.id,"attendee_id":user.id,"event_id":b.event_id})))
    else:
        p.status="FAILED"; b.status="PAYMENT_FAILED"
        # Release reserved inventory after a failed simulated payment.
        db.execute(update(Event).where(Event.id==b.event_id).values(reserved=case((Event.reserved >= b.quantity, Event.reserved-b.quantity), else_=0)))
    audit(db,user,"PAYMENT_"+data.outcome.upper(),str(b.id)); db.commit()
    ticket=db.scalar(select(DigitalTicket).where(DigitalTicket.booking_id==b.id))
    return {"booking_id":b.id,"status":b.status,"payment_status":p.status,"ticket_code":ticket.code if ticket else None}

@app.post("/api/v1/check-ins")
def checkin(data:CheckinIn,user:User=Depends(require_role("STAFF","ORGANIZER")),db:Session=Depends(get_db)):
    ticket=db.scalar(select(DigitalTicket).where(DigitalTicket.code==data.ticket_code))
    if not ticket: raise HTTPException(404,"Invalid ticket")
    if ticket.used: raise HTTPException(409,"Ticket has already been used")
    booking=db.get(Booking,ticket.booking_id)
    if user.role=="ORGANIZER":
        event=db.get(Event,booking.event_id)
        if event.organizer_id!=user.id: raise HTTPException(403,"Not your event")
    ticket.used=True; audit(db,user,"TICKET_CHECKED_IN",ticket.code); db.commit()
    return {"valid":True,"status":"CHECKED_IN","ticket_code":ticket.code}

@app.get("/api/v1/organizer/events")
def organizer_events(user:User=Depends(require_role("ORGANIZER")),db:Session=Depends(get_db)):
    rows=db.scalars(select(Event).where(Event.organizer_id==user.id)).all()
    return [{**event_json(e,db),"bookings":db.scalar(select(func.count()).select_from(Booking).where(Booking.event_id==e.id))} for e in rows]

@app.get("/api/v1/organizer/events/{event_id}/bookings")
def organizer_bookings(event_id:int,user:User=Depends(require_role("ORGANIZER")),db:Session=Depends(get_db)):
    e=db.get(Event,event_id)
    if not e: raise HTTPException(404,"Event not found")
    if e.organizer_id!=user.id: raise HTTPException(403,"Not your event")
    rows=db.scalars(select(Booking).where(Booking.event_id==event_id)).all()
    return [{"booking_id":b.id,"attendee_id":b.attendee_id,"quantity":b.quantity,"status":b.status} for b in rows]

@app.get("/api/v1/admin/audit")
def audit_records(user:User=Depends(require_role("ADMIN")),db:Session=Depends(get_db)):
    rows=db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200)).all()
    return [{"actor_id":r.actor_id,"action":r.action,"detail":r.detail,"created_at":r.created_at.isoformat()} for r in rows]

@app.post("/api/v1/admin/seed-demo-event")
def seed_demo_event(user:User=Depends(require_role("ADMIN")),db:Session=Depends(get_db)):
    org=db.scalar(select(User).where(User.role=="ORGANIZER"))
    e=Event(organizer_id=org.id,title="Architecture Demo Event",description="Seed event for EMP prototype",venue="Cairo",starts_at=datetime.now(timezone.utc)+timedelta(days=14),capacity=10,ticket_price_egp=250,published=True)
    db.add(e); db.commit(); db.refresh(e); return event_json(e,db)
