"""
AXO STORE — Production Backend (my.py)
Separate Modules:
  1. Home + Shop (Products, Cart Orders, Razorpay, Shiprocket Hook)
  2. Rent / Tools (Unlimited Tools, Separate Razorpay Flow, 6-Hr Timer, READY/RENTED/MANUAL_NEEDED Pool)
  3. My Card Pro (Encrypted 2-ID KYC Upload, Admin Verify/Block/Unblock)
  4. Auth (Register, Login by Email or 10-digit Phone, Email OTP, Domain Check, JWT Session Limit)
"""

import os
import re
import hmac
import json
import uuid
import time
import secrets
import smtplib
import random
import hashlib
import logging
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
import bcrypt
import razorpay
import requests
from dotenv import load_dotenv
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from cryptography.fernet import Fernet
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean, Text, DateTime, ForeignKey, text
)
from sqlalchemy.orm import declarative_base, sessionmaker, scoped_session

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("axo-backend")

# ---------------------------------------------------------------------------
# Environment Configuration (All secrets stay ONLY in Railway Variables!)
# ---------------------------------------------------------------------------
JWT_SECRET = os.environ.get("AXO_JWT_SECRET") or "dev-change-this-secret-in-railway"
ADMIN_API_KEY = os.environ.get("AXO_ADMIN_API_KEY", "").strip()
ADMIN_EMAIL = os.environ.get("AXO_ADMIN_EMAIL", "").strip().lower()
ALLOWED_ORIGIN = os.environ.get("AXO_ALLOWED_ORIGIN", "*")
MAX_SESSIONS = max(1, int(os.environ.get("AXO_MAX_SESSIONS", "1")))
RENTAL_HOURS = max(1, int(os.environ.get("AXO_RENTAL_HOURS", "6")))
KYC_DIR = os.environ.get("KYC_STORAGE_DIR", "private_kyc_docs")
os.makedirs(KYC_DIR, exist_ok=True)

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "").replace(" ", "")
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
BREVO_SENDER_EMAIL = os.environ.get("BREVO_SENDER_EMAIL", "").strip() or SMTP_USER
BREVO_SENDER_NAME = os.environ.get("BREVO_SENDER_NAME", "AXO STORE").strip()

RAZORPAY_KEY_ID = os.environ.get("RAZORPAY_KEY_ID", "")
RAZORPAY_KEY_SECRET = os.environ.get("RAZORPAY_KEY_SECRET", "")
rzp_client = razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET)) if (RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET) else None

SHIPROCKET_EMAIL = os.environ.get("SHIPROCKET_EMAIL", "")
SHIPROCKET_PASSWORD = os.environ.get("SHIPROCKET_PASSWORD", "")

# Fernet encryption key for private KYC docs
_raw_kyc_key = os.environ.get("AXO_KYC_ENCRYPTION_KEY", "")
if _raw_kyc_key:
    fernet = Fernet(_raw_kyc_key.encode() if isinstance(_raw_kyc_key, str) else _raw_kyc_key)
else:
    log.warning("AXO_KYC_ENCRYPTION_KEY not set — generating temporary key (set permanently in Railway!).")
    fernet = Fernet(Fernet.generate_key())

# Database (Railway PostgreSQL or SQLite fallback)
db_url = os.environ.get("DATABASE_URL", "sqlite:///axo_store.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

engine = create_engine(db_url, pool_pre_ping=True, future=True)
SessionLocal = scoped_session(sessionmaker(bind=engine, autoflush=False, autocommit=False))
Base = declarative_base()

# ---------------------------------------------------------------------------
# Database Models (Zero fake/dummy records inserted!)
# ---------------------------------------------------------------------------
def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    phone = Column(String(10), unique=True, nullable=False, index=True)
    email = Column(String(180), unique=True, nullable=False, index=True)
    password_hash = Column(String(200), nullable=False)
    is_verified = Column(Boolean, default=False)
    is_blocked = Column(Boolean, default=False)
    active_sessions_json = Column(Text, default="[]")
    address_json = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class EmailOTP(Base):
    __tablename__ = "email_otps"
    id = Column(Integer, primary_key=True)
    email = Column(String(180), index=True, nullable=False)
    code_hash = Column(String(128), nullable=False)
    purpose = Column(String(24), default="login")
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False)


class Product(Base):
    __tablename__ = "products"
    id = Column(Integer, primary_key=True)
    name = Column(String(180), nullable=False)
    category = Column(String(60), nullable=False, index=True)
    price = Column(Float, nullable=False)
    rating = Column(Float, default=0)
    in_stock = Column(Boolean, default=True)
    image = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    order_code = Column(String(40), unique=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    items_json = Column(Text, nullable=False)
    total = Column(Float, nullable=False)
    address_json = Column(Text, default="")
    status = Column(String(40), default="Order Placed")  # Order Placed | Dispatched | Out for Delivery | Delivered
    razorpay_order_id = Column(String(100), default="")
    razorpay_payment_id = Column(String(100), default="")
    shiprocket_awb = Column(String(100), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Tool(Base):
    __tablename__ = "tools"
    id = Column(Integer, primary_key=True)
    name = Column(String(160), nullable=False)
    price_per_day = Column(Float, nullable=False)
    rating = Column(Float, default=0)
    available = Column(Boolean, default=True)
    duration_hours = Column(Integer, default=RENTAL_HOURS)
    reset_mode = Column(String(20), default="manual")  # manual | auto
    image = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ToolAccount(Base):
    __tablename__ = "tool_accounts"
    id = Column(Integer, primary_key=True)
    tool_id = Column(Integer, ForeignKey("tools.id"), nullable=False, index=True)
    tool_name = Column(String(160), nullable=False)
    username = Column(String(180), nullable=False)
    password_enc = Column(Text, nullable=False)  # Encrypted at rest with Fernet
    status = Column(String(24), default="READY", index=True)  # READY | RENTED | RESETTING | MANUAL_NEEDED
    rented_to_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    razorpay_payment_id = Column(String(100), default="")
    sent_at = Column(DateTime(timezone=True), nullable=True)
    reset_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class CardProKYC(Base):
    __tablename__ = "card_pro_kyc"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False, index=True)
    id_type = Column(String(40), default="")
    id_file_path = Column(String(260), default="")
    id2_type = Column(String(40), default="")
    id2_file_path = Column(String(260), default="")
    status = Column(String(30), default="Not Verified")  # Not Verified | In Review | Verified | Rejected | Blocked
    block_reason = Column(Text, default="")
    verified_name = Column(String(120), default="")
    verified_phone = Column(String(20), default="")
    verified_email = Column(String(180), default="")
    verified_address = Column(Text, default="")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"
    key = Column(String(80), primary_key=True)
    value = Column(Text, default="")
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


def get_app_setting(db, key: str, default: str = "") -> str:
    row = db.query(AppSetting).filter(AppSetting.key == key).first()
    return row.value if row and row.value is not None else default


def set_app_setting(db, key: str, value: str) -> None:
    row = db.query(AppSetting).filter(AppSetting.key == key).first()
    if row:
        row.value = value
        row.updated_at = datetime.utcnow()
    else:
        db.add(AppSetting(key=key, value=value, updated_at=datetime.utcnow()))
    db.commit()


def iso_utc(dt):
    if not dt:
        return ""
    if dt.tzinfo is None:
        return dt.isoformat() + "Z"
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def sweep_expired_rentals(db):
    now = utcnow()
    rows = db.query(ToolAccount).filter(ToolAccount.status == "RENTED", ToolAccount.reset_at != None).all()
    changed = False
    for acc in rows:
        ra = acc.reset_at
        if ra.tzinfo is None:
            ra = ra.replace(tzinfo=timezone.utc)
        if ra <= now:
            acc.status = "MANUAL_NEEDED"
            changed = True
    if changed:
        db.commit()


Base.metadata.create_all(bind=engine)

# ---------------------------------------------------------------------------
# Flask App, CORS & Rate Limiter
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload size
origins_list = [o.strip() for o in ALLOWED_ORIGIN.split(",") if o.strip()] if ALLOWED_ORIGIN != "*" else "*"
CORS(app, resources={r"/api/*": {"origins": origins_list}})
limiter = Limiter(get_remote_address, app=app, default_limits=["120 per minute"])


@app.errorhandler(413)
def handle_file_too_large(_exc):
    return jsonify({"error": "File size too large. Maximum total upload is 16 MB."}), 413


@app.teardown_appcontext
def remove_session(_exc=None):
    SessionLocal.remove()


@app.after_request
def ensure_cors_headers(resp):
    origin = request.headers.get("Origin")
    if ALLOWED_ORIGIN == "*":
        resp.headers["Access-Control-Allow-Origin"] = origin if origin else "*"
    elif origin and origin in origins_list:
        resp.headers["Access-Control-Allow-Origin"] = origin
    resp.headers.setdefault("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin-Key")
    resp.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
    return resp


@app.errorhandler(Exception)
def handle_unexpected_error(exc):
    from werkzeug.exceptions import HTTPException
    if isinstance(exc, HTTPException):
        return jsonify({"error": exc.description}), exc.code
    log.exception("Unhandled backend error: %s", exc)
    return jsonify({"error": f"Server error: {exc}"}), 500


# ---------------------------------------------------------------------------
# Helpers: Domain Check, Email OTP, Encryption, Auth Decorators
# ---------------------------------------------------------------------------
DISPOSABLE_DOMAINS = {
    "tempmail.com", "temp-mail.org", "mailinator.com", "10minutemail.com",
    "guerrillamail.com", "yopmail.com", "throwawaymail.com", "sharklasers.com",
    "getnada.com", "trashmail.com", "fakeinbox.com"
}
ALLOWED_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.in",
    "outlook.com", "hotmail.com", "live.com", "icloud.com", "proton.me", "protonmail.com"
}


def validate_real_email(email: str):
    email = (email or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return False, "Invalid email format"
    domain = email.split("@", 1)[1]
    if domain in DISPOSABLE_DOMAINS:
        return False, "Temporary / fake email domains are not allowed"
    if domain not in ALLOWED_EMAIL_DOMAINS:
        return False, "Please use a valid email provider (Gmail, Yahoo, Outlook, etc.)"
    return True, email


def hash_otp(code: str) -> str:
    return hashlib.sha256(f"{JWT_SECRET}:{code}".encode()).hexdigest()


def send_email_otp(to_email: str, otp_code: str, purpose: str = "login", read_timeout: int = 12):
    subject = f"AXO STORE OTP Verification ({purpose.title()})"
    body_text = (
        f"Your AXO STORE 6-digit verification OTP is: {otp_code}\n\n"
        f"This OTP expires in 10 minutes. Do not share this code with anyone."
    )
    # Primary: Brevo HTTPS Email API (port 443 — never blocked by Railway Free/Hobby!)
    if BREVO_API_KEY:
        sender_email = BREVO_SENDER_EMAIL
        if not sender_email:
            return False, "BREVO_SENDER_EMAIL missing in Railway Variables"
        last_err = ""
        for attempt in range(2):
            try:
                resp = requests.post(
                    "https://api.brevo.com/v3/smtp/email",
                    headers={
                        "api-key": BREVO_API_KEY,
                        "Content-Type": "application/json",
                        "accept": "application/json",
                        "Connection": "close",
                        "User-Agent": "AXO-STORE-Backend/1.0",
                    },
                    json={
                        "sender": {"name": BREVO_SENDER_NAME, "email": sender_email},
                        "to": [{"email": to_email}],
                        "subject": subject,
                        "textContent": body_text,
                    },
                    timeout=(8, read_timeout),
                )
                if 200 <= resp.status_code < 300:
                    return True, ""
                log.error("Brevo API error %s: %s", resp.status_code, resp.text)
                last_err = f"Brevo error ({resp.status_code}): {resp.text[:160]}"
                if resp.status_code < 500:
                    return False, last_err
            except Exception as exc:
                log.exception("Brevo API request failed for %s (attempt %d): %s", to_email, attempt + 1, exc)
                last_err = f"Brevo OTP failed: {exc}"
            if attempt == 0:
                import time as _t
                _t.sleep(0.8)
        return False, last_err

    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    if resend_key:
        try:
            r_from = os.environ.get("RESEND_SENDER_EMAIL", "").strip() or "AXO STORE <onboarding@resend.dev>"
            r_resp = requests.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
                json={"from": r_from, "to": [to_email], "subject": subject, "text": body_text},
                timeout=(8, read_timeout),
            )
            if 200 <= r_resp.status_code < 300:
                return True, ""
            log.error("Resend API error %s: %s", r_resp.status_code, r_resp.text)
        except Exception as r_exc:
            log.exception("Resend API request failed: %s", r_exc)

        # Fallback: SMTP (only works on Railway Pro or local machine)
    if not (SMTP_USER and SMTP_PASS):
        log.warning("BREVO_API_KEY and SMTP credentials not set in Railway.")
        return False, "Set BREVO_API_KEY in Railway Variables to send OTP"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = to_email
    msg.set_content(body_text)
    try:
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15) as server:
                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
                server.starttls()
                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(msg)
        return True, ""
    except Exception as exc:
        log.exception("Failed to send OTP email to %s: %s", to_email, exc)
        return False, f"Email OTP failed: {exc}"


def issue_jwt(user: User, db) -> str:
    sid = uuid.uuid4().hex
    try:
        sessions = json.loads(user.active_sessions_json or "[]")
    except Exception:
        sessions = []
    sessions.append(sid)
    if len(sessions) > MAX_SESSIONS:
        sessions = sessions[-MAX_SESSIONS:]
    user.active_sessions_json = json.dumps(sessions)
    db.commit()
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "sid": sid,
        "exp": utcnow() + timedelta(days=30),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def get_auth_user(db):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        uid = int(payload["sub"])
        sid = payload.get("sid")
    except Exception:
        return None
    user = db.query(User).filter(User.id == uid).first()
    if not user or user.is_blocked:
        return None
    try:
        sessions = json.loads(user.active_sessions_json or "[]")
    except Exception:
        sessions = []
    if sid not in sessions:
        return None
    return user


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        db = SessionLocal()
        try:
            user = get_auth_user(db)
            if not user:
                return jsonify({"error": "Login required or session expired"}), 401
            db.expunge(user)
            request.current_user = user
        finally:
            db.close()
        return fn(*args, **kwargs)
    return wrapper


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        # 1. Check 2-step OTP signed Admin JWT Bearer token
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            tok = auth[7:].strip()
            try:
                payload = jwt.decode(tok, JWT_SECRET, algorithms=["HS256"])
                if payload.get("role") == "admin":
                    return fn(*args, **kwargs)
            except Exception:
                return jsonify({"error": "Admin session expired — please login again"}), 401
        # 2. Fallback: direct X-Admin-Key header
        key = request.headers.get("X-Admin-Key", "")
        if ADMIN_API_KEY and key and hmac.compare_digest(key, ADMIN_API_KEY):
            return fn(*args, **kwargs)
        return jsonify({"error": "Unauthorized admin access"}), 403
    return wrapper


def encrypt_bytes(raw: bytes) -> bytes:
    return fernet.encrypt(raw)


def decrypt_bytes(enc: bytes) -> bytes:
    return fernet.decrypt(enc)


def enc_text(val: str) -> str:
    return fernet.encrypt((val or "").encode()).decode()


def dec_text(val: str) -> str:
    try:
        return fernet.decrypt((val or "").encode()).decode()
    except Exception:
        return ""


def verify_razorpay_sig(order_id: str, payment_id: str, signature: str) -> bool:
    if not RAZORPAY_KEY_SECRET:
        return False
    body = f"{order_id}|{payment_id}".encode()
    expected = hmac.new(RAZORPAY_KEY_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature or "")


# ---------------------------------------------------------------------------
# Background 6-Hour Rental Timer (Auto Fallback -> MANUAL_NEEDED)
# ---------------------------------------------------------------------------
def run_auto_reset_bot(account: ToolAccount) -> bool:
    """
    Hook for per-tool automated password reset bots (IMAP OTP / API / Playwright).
    Return True ONLY if password was actually changed and saved to account.password_enc.
    Returning False safely marks the account MANUAL_NEEDED in the Admin Panel.
    """
    return False


def expire_rentals_job():
    db = SessionLocal()
    try:
        now = utcnow()
        expired = (
            db.query(ToolAccount)
            .filter(ToolAccount.status == "RENTED", ToolAccount.reset_at <= now)
            .all()
        )
        for acc in expired:
            log.info("Rental expired for ToolAccount #%s (%s)", acc.id, acc.tool_name)
            acc.status = "RESETTING"
            acc.rented_to_user_id = None
            db.commit()
            if run_auto_reset_bot(acc):
                acc.status = "READY"
                acc.sent_at = None
                acc.reset_at = None
            else:
                acc.status = "MANUAL_NEEDED"
            db.commit()
    except Exception as exc:
        log.error("expire_rentals_job error: %s", exc)
    finally:
        SessionLocal.remove()


scheduler = BackgroundScheduler(daemon=True)
scheduler.add_job(expire_rentals_job, "interval", seconds=60, id="axo_rental_expiry", replace_existing=True)
scheduler.start()


# ---------------------------------------------------------------------------
# Health Check
# ---------------------------------------------------------------------------
@app.get("/")
@app.get("/api/health")
def health():
    return jsonify({"ok": True, "service": "AXO STORE Backend", "time": utcnow().isoformat()})


# ---------------------------------------------------------------------------
# AUTH: Register, Login (Email or 10-digit Phone), Email OTP Verify & Resend
# ---------------------------------------------------------------------------

@app.get("/api/status")
def public_status():
    db = SessionLocal()
    try:
        raw = get_app_setting(db, "remote_sharing_enabled", "0")
        enabled = str(raw).strip().lower() in ("1", "true", "yes", "on")
        return jsonify({
            "ok": True,
            "remote_sharing_enabled": enabled,
        })
    finally:
        db.close()

@app.post("/api/auth/register")
@limiter.limit("10 per minute")
def auth_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    phone = re.sub(r"\D", "", str(data.get("phone") or ""))
    raw_email = (data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")

    if not name or len(phone) != 10 or len(password) < 6:
        return jsonify({"error": "Valid name, 10-digit mobile number, and 6+ char password required"}), 400
    ok, email_or_err = validate_real_email(raw_email)
    if not ok:
        return jsonify({"error": email_or_err}), 400
    email = email_or_err

    db = SessionLocal()
    existing_email = db.query(User).filter(User.email == email).first()
    if existing_email and existing_email.is_verified:
        return jsonify({"error": "Email already registered"}), 409
    existing_phone = db.query(User).filter(User.phone == phone).first()
    if existing_phone and existing_phone.is_verified and (not existing_email or existing_phone.id != existing_email.id):
        return jsonify({"error": "Mobile number already registered"}), 409

    otp = f"{random.SystemRandom().randint(0, 999999):06d}"
    sent, err = send_email_otp(email, otp, "register")
    if not sent:
        return jsonify({"error": err}), 503

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    if existing_email and not existing_email.is_verified:
        existing_email.name = name
        existing_email.phone = phone
        existing_email.password_hash = pw_hash
    else:
        db.add(User(name=name, phone=phone, email=email, password_hash=pw_hash, is_verified=False))
    db.add(EmailOTP(email=email, code_hash=hash_otp(otp), purpose="register", expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()
    return jsonify({"otp_required": True, "email": email})


@app.post("/api/auth/login")
@limiter.limit("12 per minute")
def auth_login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip()
    password = str(data.get("password") or "")
    if not identifier or not password:
        return jsonify({"error": "Email/Mobile and password required"}), 400

    db = SessionLocal()
    if "@" in identifier:
        user = db.query(User).filter(User.email == identifier.lower()).first()
    else:
        digits = re.sub(r"\D", "", identifier)
        user = db.query(User).filter(User.phone == digits).first()

    if not user or not bcrypt.checkpw(password.encode(), user.password_hash.encode()):
        return jsonify({"error": "Invalid email/mobile or password"}), 401
    if user.is_blocked:
        return jsonify({"error": "Account is blocked by admin"}), 403

    # Already OTP-verified during signup -> allow direct login without OTP every time!
    if user.is_verified:
        token = issue_jwt(user, db)
        return jsonify({
            "otp_required": False,
            "token": token,
            "user": {"name": user.name, "phone": user.phone, "email": user.email},
        })

    # Unverified account -> send one-time Email OTP to finish verification
    otp = f"{random.SystemRandom().randint(0, 999999):06d}"
    db.add(EmailOTP(email=user.email, code_hash=hash_otp(otp), purpose="login", expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()

    sent, err = send_email_otp(user.email, otp, "login")
    if not sent:
        return jsonify({"error": err}), 503
    return jsonify({"otp_required": True, "email": user.email})


@app.post("/api/auth/resend-otp")
@limiter.limit("5 per minute")
def auth_resend_otp():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip()
    purpose = (data.get("purpose") or "login").strip()
    db = SessionLocal()
    if "@" in identifier:
        user = db.query(User).filter(User.email == identifier.lower()).first()
    else:
        user = db.query(User).filter(User.phone == re.sub(r"\D", "", identifier)).first()
    if not user:
        return jsonify({"error": "Invalid Email ID or Mobile Number"}), 404

    otp = f"{random.SystemRandom().randint(0, 999999):06d}"
    db.add(EmailOTP(email=user.email, code_hash=hash_otp(otp), purpose=purpose, expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()
    sent, err = send_email_otp(user.email, otp, purpose)
    if not sent:
        return jsonify({"error": err}), 503
    return jsonify({"message": "New OTP sent to your email"})


@app.post("/api/auth/verify-otp")
@limiter.limit("12 per minute")
def auth_verify_otp():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip()
    otp = (data.get("otp") or "").strip()
    purpose = (data.get("purpose") or "login").strip()

    db = SessionLocal()
    if "@" in identifier:
        user = db.query(User).filter(User.email == identifier.lower()).first()
    else:
        user = db.query(User).filter(User.phone == re.sub(r"\D", "", identifier)).first()
    if not user:
        return jsonify({"error": "Account not found"}), 404

    db.expire_all()
    now_ts = utcnow()
    candidates = (
        db.query(EmailOTP)
        .filter(EmailOTP.email == user.email, EmailOTP.used == False, EmailOTP.expires_at >= now_ts)
        .order_by(EmailOTP.id.desc())
        .limit(10)
        .all()
    )
    if not candidates:
        return jsonify({"error": "OTP expired or not found"}), 400
    otp_digits = re.sub(r"\D", "", otp)
    target_hash = hash_otp(otp_digits)
    matched = next((r for r in candidates if hmac.compare_digest(r.code_hash, target_hash)), None)
    if not matched:
        log.warning("OTP mismatch for %s (purpose=%s, checked=%d active codes)", user.email, purpose, len(candidates))
        return jsonify({"error": "Invalid OTP"}), 400

    for r in candidates:
        r.used = True
    user.is_verified = True
    token = issue_jwt(user, db)
    return jsonify({
        "token": token,
        "user": {"name": user.name, "phone": user.phone, "email": user.email},
    })


@app.post("/api/auth/forgot-password")
@limiter.limit("6 per minute")
def auth_forgot_password():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip()
    if not identifier:
        return jsonify({"error": "Email or mobile number required"}), 400

    db = SessionLocal()
    if "@" in identifier:
        user = db.query(User).filter(User.email == identifier.lower()).first()
    else:
        digits = re.sub(r"\D", "", identifier)
        user = db.query(User).filter(User.phone == digits).first()

    if not user:
        return jsonify({"error": "Account not found"}), 404
    if user.is_blocked:
        return jsonify({"error": "Account is blocked by admin"}), 403

    otp = f"{random.SystemRandom().randint(0, 999999):06d}"
    db.add(EmailOTP(email=user.email, code_hash=hash_otp(otp), purpose="reset", expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()

    sent, err = send_email_otp(user.email, otp, "reset")
    if not sent:
        return jsonify({"error": err}), 503

    parts = user.email.split("@")
    masked = (parts[0][:2] + "***@" + parts[1]) if len(parts) == 2 else user.email
    return jsonify({"otp_required": True, "email": masked, "message": "OTP sent to your registered email"})


@app.post("/api/auth/reset-password")
@limiter.limit("10 per minute")
def auth_reset_password():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip()
    otp = (data.get("otp") or "").strip()
    new_password = str(data.get("new_password") or "")

    if not identifier or not otp or not new_password:
        return jsonify({"error": "Identifier, OTP, and new password are required"}), 400
    if len(new_password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400

    db = SessionLocal()
    if "@" in identifier:
        user = db.query(User).filter(User.email == identifier.lower()).first()
    else:
        digits = re.sub(r"\D", "", identifier)
        user = db.query(User).filter(User.phone == digits).first()

    if not user:
        return jsonify({"error": "Account not found"}), 404

    db.expire_all()
    now_ts = utcnow()
    candidates = (
        db.query(EmailOTP)
        .filter(EmailOTP.email == user.email, EmailOTP.used == False, EmailOTP.expires_at >= now_ts)
        .order_by(EmailOTP.id.desc())
        .limit(10)
        .all()
    )
    if not candidates:
        return jsonify({"error": "OTP expired or not found"}), 400
    otp_digits = re.sub(r"\D", "", otp)
    target_hash = hash_otp(otp_digits)
    matched = next((r for r in candidates if hmac.compare_digest(r.code_hash, target_hash)), None)
    if not matched:
        log.warning("Reset OTP mismatch for %s (checked=%d active codes)", user.email, len(candidates))
        return jsonify({"error": "Invalid OTP"}), 400

    for r in candidates:
        r.used = True
    user.password_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    user.is_verified = True
    db.commit()
    return jsonify({"message": "Password reset successfully. Please login with your new password."})


# ---------------------------------------------------------------------------
# MODULE 1: HOME + SHOP (Products, Orders, Razorpay Shop Payment, Shiprocket)
# ---------------------------------------------------------------------------
def get_product_qty(db, product_id: int):
    raw = (get_app_setting(db, f"product_qty:{product_id}", "") or "").strip()
    if raw == "":
        return None
    try:
        return max(0, int(float(raw)))
    except Exception:
        return None


def get_product_images(db, product_id: int, primary_image: str = "") -> list:
    raw = (get_app_setting(db, f"product_images:{product_id}", "") or "").strip()
    imgs = []
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                imgs = [str(u).strip() for u in parsed if str(u or "").strip()]
        except Exception:
            imgs = []
    if not imgs and primary_image:
        imgs = [primary_image.strip()]
    return imgs[:4]


@app.get("/api/products")
def list_products():
    db = SessionLocal()
    rows = db.query(Product).order_by(Product.id.desc()).all()
    out = []
    for p in rows:
        qty = get_product_qty(db, p.id)
        in_stock = bool(p.in_stock) if qty is None else (qty > 0 and bool(p.in_stock))
        imgs = get_product_images(db, p.id, p.image or "")
        mrp_raw = (get_app_setting(db, f"product_mrp:{p.id}", "") or "").strip()
        try:
            mrp_val = float(mrp_raw) if mrp_raw != "" else None
        except Exception:
            mrp_val = None
        out.append({
            "id": p.id, "name": p.name, "category": p.category,
            "price": p.price, "mrp": mrp_val, "rating": p.rating, "in_stock": in_stock,
            "image": (imgs[0] if imgs else (p.image or "")),
            "images": imgs,
            "description": get_app_setting(db, f"product_desc:{p.id}", ""),
            "stock_qty": qty,
        })
    return jsonify(out)



def get_delivery_otp_record(db, order_id: int) -> dict:
    raw = get_app_setting(db, f"order_delivery_otp:{order_id}", "")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_delivery_otp_record(db, order_id: int, rec: dict) -> None:
    set_app_setting(db, f"order_delivery_otp:{order_id}", json.dumps(rec))


def ensure_order_delivery_otp(db, order_id: int) -> dict:
    rec = get_delivery_otp_record(db, order_id)
    if rec.get("hash") or rec.get("verified"):
        return rec
    import secrets as _sec
    code = f"{_sec.randbelow(1000000):06d}"
    rec = {
        "code_enc": enc_text(code),
        "hash": hash_otp(code),
        "attempts": 0,
        "locked": False,
        "verified": False,
        "verified_at": None,
    }
    save_delivery_otp_record(db, order_id, rec)
    return rec


def clear_order_delivery_otp_secret(db, order_id: int) -> None:
    rec = get_delivery_otp_record(db, order_id)
    if rec and rec.get("code_enc"):
        rec["code_enc"] = ""
        save_delivery_otp_record(db, order_id, rec)



DEFAULT_LOCAL_OTP_PINCODES = ["854312"]


def get_local_otp_pincodes(db) -> list:
    raw = get_app_setting(db, "local_otp_pincodes", "")
    if not raw.strip():
        return list(DEFAULT_LOCAL_OTP_PINCODES)
    pins = []
    for p in raw.replace("\n", ",").split(","):
        d = "".join(ch for ch in p if ch.isdigit())
        if len(d) == 6 and d not in pins:
            pins.append(d)
    return pins if pins else list(DEFAULT_LOCAL_OTP_PINCODES)


def extract_order_pincode(address_json: str) -> str:
    try:
        ad = json.loads(address_json or "{}")
    except Exception:
        return ""
    if not isinstance(ad, dict):
        return ""
    raw = str(ad.get("pin") or ad.get("pincode") or ad.get("postal_code") or "")
    return "".join(ch for ch in raw if ch.isdigit())[:6]


def is_order_forced_courier(db, order_id: int) -> bool:
    return get_app_setting(db, f"order_force_courier:{order_id}", "") == "1"


def is_local_araria_order(db, address_json: str, order_id: int = None) -> bool:
    if order_id is not None and is_order_forced_courier(db, order_id):
        return False
    pin = extract_order_pincode(address_json)
    return bool(pin and pin in get_local_otp_pincodes(db))


def get_user_saved_addresses(db, user_id: int) -> list:
    raw = get_app_setting(db, f"user_addresses:{user_id}", "")
    if raw:
        try:
            arr = json.loads(raw)
            if isinstance(arr, list):
                return arr
        except Exception:
            pass
    u = db.query(User).filter(User.id == user_id).first()
    if u and u.address_json:
        try:
            single = json.loads(u.address_json)
            if isinstance(single, dict) and (single.get("pin") or single.get("road") or single.get("house") or single.get("street")):
                single = dict(single)
                single.setdefault("id", f"addr_{uuid.uuid4().hex[:8]}")
                set_app_setting(db, f"user_addresses:{user_id}", json.dumps([single]))
                db.commit()
                return [single]
        except Exception:
            pass
    return []



def _addr_match_key(ad: dict) -> str:
    if not isinstance(ad, dict):
        return ""
    pin = "".join(ch for ch in str(ad.get("pin") or ad.get("pincode") or "") if ch.isdigit())[:6]
    phone = "".join(ch for ch in str(ad.get("phone") or "") if ch.isdigit())[-10:]
    house = str(ad.get("house") or "").strip().lower()
    road = str(ad.get("road") or ad.get("street") or "").strip().lower()
    return f"{pin}|{phone}|{house}|{road}"


def get_active_order_address_locks(db, user_id: int) -> dict:
    """Returns {'ids': set(addr_id), 'keys': set(match_key)} for non-delivered orders."""
    rows = db.query(Order).filter(Order.user_id == user_id).all()
    ids, keys = set(), set()
    for o in rows:
        st = str(o.status or "").strip().lower()
        if st in ("delivered", "cancelled", "canceled", "refunded"):
            continue
        try:
            ad = json.loads(o.address_json or "{}")
        except Exception:
            ad = {}
        if not isinstance(ad, dict):
            continue
        if ad.get("id"):
            ids.add(str(ad["id"]))
        mk = _addr_match_key(ad)
        if mk and mk != "|||":
            keys.add(mk)
    return {"ids": ids, "keys": keys}


def annotate_addresses_with_lock(db, user_id: int, addrs: list) -> list:
    locks = get_active_order_address_locks(db, user_id)
    out = []
    for a in addrs:
        item = dict(a)
        if str(item.get("type") or "").strip().lower() == "work":
            item["type"] = "Office"
        aid = str(item.get("id") or "")
        mk = _addr_match_key(item)
        item["locked_for_order"] = bool((aid and aid in locks["ids"]) or (mk and mk in locks["keys"]))
        out.append(item)
    return out


@app.get("/api/addresses")
@require_auth
def list_user_addresses():
    db = SessionLocal()
    addrs = get_user_saved_addresses(db, request.current_user.id)
    return jsonify({"addresses": annotate_addresses_with_lock(db, request.current_user.id, addrs)})


@app.post("/api/addresses")
@require_auth
def save_user_address():
    d = request.get_json(silent=True) or {}
    name = str(d.get("name") or "").strip()[:120]
    phone = "".join(ch for ch in str(d.get("phone") or "") if ch.isdigit())[:10]
    pin = "".join(ch for ch in str(d.get("pin") or "") if ch.isdigit())[:6]
    state = str(d.get("state") or "").strip()[:80]
    city = str(d.get("city") or "").strip()[:80]
    house = str(d.get("house") or "").strip()[:180]
    road = str(d.get("road") or d.get("street") or "").strip()[:240]
    landmark = str(d.get("landmark") or "").strip()[:180]
    atype = "Office" if str(d.get("type") or "").strip().lower() in ("work", "office") else "Home"
    if len(phone) != 10 or len(pin) != 6 or not (city and house and road):
        return jsonify({"error": "कृपया नाम, 10 अंकों का मोबाइल, 6 अंकों का पिन कोड और पूरा पता भरें"}), 400
    db = SessionLocal()
    addrs = get_user_saved_addresses(db, request.current_user.id)
    req_id = str(d.get("id") or "").strip()
    rec = {
        "id": req_id if req_id else f"addr_{uuid.uuid4().hex[:8]}",
        "name": name, "phone": phone, "pin": pin, "state": state,
        "city": city, "house": house, "road": road, "street": road,
        "landmark": landmark, "type": atype,
    }
    locks = get_active_order_address_locks(db, request.current_user.id)
    updated = False
    for idx, existing in enumerate(addrs):
        if str(existing.get("id") or "") == rec["id"]:
            ek = _addr_match_key(existing)
            if (rec["id"] in locks["ids"]) or (ek and ek in locks["keys"]):
                return jsonify({"error": "इसी पते पर आपका कूरियर/ऑर्डर प्रक्रिया में है — डिलीवर होने तक इसे एडिट नहीं कर सकते"}), 409
            addrs[idx] = rec
            updated = True
            break
    if not updated:
        addrs.insert(0, rec)
        addrs = addrs[:15]
    set_app_setting(db, f"user_addresses:{request.current_user.id}", json.dumps(addrs))
    u = db.query(User).filter(User.id == request.current_user.id).first()
    if u:
        u.address_json = json.dumps(rec)
    db.commit()
    return jsonify({"ok": True, "address": rec, "addresses": annotate_addresses_with_lock(db, request.current_user.id, addrs)})


@app.delete("/api/addresses/<addr_id>")
@require_auth
def delete_user_address(addr_id: str):
    db = SessionLocal()
    addrs = get_user_saved_addresses(db, request.current_user.id)
    locks = get_active_order_address_locks(db, request.current_user.id)
    target = next((a for a in addrs if str(a.get("id") or "") == str(addr_id)), None)
    if target:
        tk = _addr_match_key(target)
        if (str(addr_id) in locks["ids"]) or (tk and tk in locks["keys"]):
            return jsonify({"error": "इसी पते पर आपका कूरियर/ऑर्डर प्रक्रिया में है — डिलीवर होने तक इसे डिलीट नहीं कर सकते"}), 409
    new_addrs = [a for a in addrs if str(a.get("id") or "") != str(addr_id)]
    set_app_setting(db, f"user_addresses:{request.current_user.id}", json.dumps(new_addrs))
    u = db.query(User).filter(User.id == request.current_user.id).first()
    if u:
        u.address_json = json.dumps(new_addrs[0]) if new_addrs else ""
    db.commit()
    return jsonify({"ok": True, "addresses": annotate_addresses_with_lock(db, request.current_user.id, new_addrs)})


@app.get("/api/admin/local-pincodes")
@require_admin
def admin_get_local_pincodes():
    db = SessionLocal()
    return jsonify({"pincodes": get_local_otp_pincodes(db)})


@app.put("/api/admin/local-pincodes")
@require_admin
def admin_set_local_pincodes():
    d = request.get_json(silent=True) or {}
    raw_list = d.get("pincodes")
    if isinstance(raw_list, list):
        raw_str = ",".join(str(x) for x in raw_list)
    else:
        raw_str = str(raw_list or "")
    pins = []
    for p in raw_str.replace("\n", ",").split(","):
        digits = "".join(ch for ch in p if ch.isdigit())
        if len(digits) == 6 and digits not in pins:
            pins.append(digits)
    if not pins:
        return jsonify({"error": "कम से कम एक 6-अंकों का पिन कोड डालें"}), 400
    db = SessionLocal()
    set_app_setting(db, "local_otp_pincodes", ",".join(pins))
    db.commit()
    return jsonify({"ok": True, "pincodes": pins})



def _enrich_order_items_with_images(db, items: list) -> list:
    if not isinstance(items, list):
        return []
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        row = dict(it)
        img = str(row.get("product_image_url") or row.get("image") or "").strip()
        pid_raw = row.get("id") if row.get("id") is not None else row.get("product_id")
        if not img and pid_raw is not None:
            try:
                pid_int = int(pid_raw)
                p = db.query(Product).filter(Product.id == pid_int).first()
                if p:
                    imgs = get_product_images(db, p.id, p.image or "")
                    img = imgs[0] if imgs else (p.image or "")
            except Exception:
                pass
        row["product_image_url"] = img
        row["image"] = img
        out.append(row)
    return out


@app.get("/api/support-config")
def get_public_support_config():
    db = SessionLocal()
    try:
        phone = (get_app_setting(db, "support_phone", "") or "").strip()
        wa = (get_app_setting(db, "support_whatsapp", "") or phone).strip()
        return jsonify({"support_phone": phone, "support_whatsapp": wa})
    finally:
        db.close()


@app.put("/api/admin/support-config")
@require_admin
def admin_update_support_config():
    d = request.get_json(silent=True) or {}
    phone = "".join(ch for ch in str(d.get("support_phone") or "") if ch.isdigit())[-10:]
    wa = "".join(ch for ch in str(d.get("support_whatsapp") or phone) if ch.isdigit())[-12:]
    db = SessionLocal()
    try:
        set_app_setting(db, "support_phone", phone)
        set_app_setting(db, "support_whatsapp", wa)
        db.commit()
        return jsonify({"ok": True, "support_phone": phone, "support_whatsapp": wa})
    finally:
        db.close()





def get_order_refund_record(db, order_id: int) -> dict:
    raw = get_app_setting(db, f"order_refund:{order_id}", "")
    if not raw:
        return {}
    try:
        d = json.loads(raw)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_order_refund_record(db, order_id: int, rec: dict) -> None:
    set_app_setting(db, f"order_refund:{order_id}", json.dumps(rec))


@app.post("/api/orders/<order_ref>/cancel")
@require_auth
def cancel_user_order(order_ref: str):
    db = SessionLocal()
    try:
        ref = (order_ref or "").strip()
        o = db.query(Order).filter(
            Order.user_id == request.current_user.id,
            Order.order_code == ref
        ).first()
        if not o and ref.isdigit():
            o = db.query(Order).filter(
                Order.user_id == request.current_user.id,
                Order.id == int(ref)
            ).first()
        if not o:
            return jsonify({"error": "ऑर्डर नहीं मिला।"}), 404
        st_low = str(o.status or "").strip().lower()
        if st_low == "cancelled":
            return jsonify({"ok": True, "id": o.order_code, "status": "Cancelled"})
        if st_low != "order placed":
            return jsonify({
                "error": "यह ऑर्डर डिस्पैच हो चुका है — अब ऐप से कैंसिल नहीं हो सकता। कैंसिल करवाने के लिए हेल्प नंबर पर कॉल करें।"
            }), 409
        o.status = "Cancelled"
        clear_order_delivery_otp_secret(db, o.id)
        existing_ref = get_order_refund_record(db, o.id)
        if existing_ref.get("status") != "initiated":
            save_order_refund_record(db, o.id, {
                "status": "pending",
                "amount": float(getattr(o, "total", 0) or getattr(o, "amount", 0) or 0),
                "cancelled_at": datetime.utcnow().isoformat() + "Z",
            })
        db.commit()
        return jsonify({"ok": True, "id": o.order_code, "status": "Cancelled"})
    finally:
        db.close()


@app.get("/api/orders")
@require_auth
def list_user_orders():
    db = SessionLocal()
    rows = db.query(Order).filter(Order.user_id == request.current_user.id).order_by(Order.id.desc()).all()
    out = []
    dirty = False
    for o in rows:
        is_delivered = str(o.status or "").strip().lower() in ("delivered", "cancelled")
        is_local = is_local_araria_order(db, o.address_json or "{}", o.id)
        rec = get_delivery_otp_record(db, o.id) if is_local else {}
        if is_local and not is_delivered and not rec.get("hash") and not rec.get("verified"):
            rec = ensure_order_delivery_otp(db, o.id)
            dirty = True
        otp_plain = ""
        if is_local and not is_delivered and not rec.get("verified") and not rec.get("locked") and rec.get("code_enc"):
            try:
                otp_plain = dec_text(rec["code_enc"])
            except Exception:
                otp_plain = ""
        try:
            addr_obj = json.loads(o.address_json or "{}")
            if not isinstance(addr_obj, dict):
                addr_obj = {}
        except Exception:
            addr_obj = {}
        out.append({
            "id": o.order_code,
            "status": o.status,
            "total": o.total,
            "items": _enrich_order_items_with_images(db, json.loads(o.items_json or "[]")),
            "shiprocket_awb": o.shiprocket_awb,
            "address": addr_obj,
            "created_at": o.created_at.isoformat() if getattr(o, "created_at", None) else None,
            "payment_id": getattr(o, "razorpay_payment_id", "") or "",
            "refund_status": (get_order_refund_record(db, o.id).get("status") or ""),
            "refund_id": (get_order_refund_record(db, o.id).get("refund_id") or ""),
            "refund_amount": get_order_refund_record(db, o.id).get("amount") or 0,
            "refund_at": (get_order_refund_record(db, o.id).get("refund_at") or ""),
            "is_local_otp": is_local,
            "delivery_otp": otp_plain,
            "delivery_verified": bool(rec.get("verified")),
            "delivery_otp_locked": bool(rec.get("locked")),
        })
    if dirty:
        db.commit()
    return jsonify(out)


@app.post("/api/payments/create-order")
@require_auth
def shop_create_order():
    if not rzp_client:
        return jsonify({"error": "Razorpay keys not configured on server"}), 503
    data = request.get_json(silent=True) or {}
    amount_inr = float(data.get("amount") or 0)
    if amount_inr <= 0:
        return jsonify({"error": "Invalid order amount"}), 400
    paise = int(round(amount_inr * 100))
    rzp_order = rzp_client.order.create({"amount": paise, "currency": "INR", "payment_capture": 1})
    return jsonify({
        "key_id": RAZORPAY_KEY_ID,
        "order_id": rzp_order["id"],
        "amount": paise,
        "currency": "INR",
    })


@app.post("/api/payments/verify")
@require_auth
def shop_verify_payment():
    data = request.get_json(silent=True) or {}
    oid = data.get("razorpay_order_id", "")
    pid = data.get("razorpay_payment_id", "")
    sig = data.get("razorpay_signature", "")
    if not verify_razorpay_sig(oid, pid, sig):
        return jsonify({"error": "Payment signature verification failed"}), 400

    items = data.get("items") or []
    address = data.get("address") or {}
    total = sum(float(i.get("price", 0)) * int(i.get("qty", 1)) for i in items)
    code = f"AXO{random.randint(1000, 9999)}{str(uuid.uuid4().int)[:3]}"

    db = SessionLocal()
    items = _enrich_order_items_with_images(db, items)
    order = Order(
        order_code=code,
        user_id=request.current_user.id,
        items_json=json.dumps(items),
        total=total,
        address_json=json.dumps(address),
        status="Order Placed",
        razorpay_order_id=oid,
        razorpay_payment_id=pid,
    )
    db.add(order)
    for it in items:
        pid_raw = it.get("id") if it.get("id") is not None else it.get("product_id")
        if pid_raw is None:
            continue
        try:
            prod_id = int(pid_raw)
            buy_qty = max(1, int(it.get("qty", 1)))
        except Exception:
            continue
        cur_qty = get_product_qty(db, prod_id)
        if cur_qty is not None:
            new_qty = max(0, cur_qty - buy_qty)
            set_app_setting(db, f"product_qty:{prod_id}", str(new_qty))
            if new_qty == 0:
                prod_obj = db.query(Product).filter(Product.id == prod_id).first()
                if prod_obj:
                    prod_obj.in_stock = False
    if address:
        u = db.query(User).filter(User.id == request.current_user.id).first()
        if u:
            u.address_json = json.dumps(address)
    db.flush()
    if is_local_araria_order(db, json.dumps(address)):
        ensure_order_delivery_otp(db, order.id)
    db.commit()
    return jsonify({"ok": True, "order_id": code, "status": "Order Placed"})


# ---------------------------------------------------------------------------
# MODULE 2: RENT / TOOLS (Completely Separate Payment + Credential Pool)
# ---------------------------------------------------------------------------
@app.get("/api/tools")
def list_tools():
    db = SessionLocal()
    sweep_expired_rentals(db)
    rows = db.query(Tool).order_by(Tool.id.desc()).all()
    out = []
    for t in rows:
        ready_cnt = db.query(ToolAccount).filter(ToolAccount.tool_id == t.id, ToolAccount.status == "READY").count()
        rented_cnt = db.query(ToolAccount).filter(ToolAccount.tool_id == t.id, ToolAccount.status == "RENTED").count()
        manual_cnt = db.query(ToolAccount).filter(ToolAccount.tool_id == t.id, ToolAccount.status == "MANUAL_NEEDED").count()
        out.append({
            "id": t.id, "name": t.name, "price_per_day": t.price_per_day,
            "rating": t.rating,
            "available": bool(t.available and ready_cnt > 0),
            "is_tool": True,
            "ready_count": ready_cnt,
            "rented_count": rented_cnt,
            "manual_needed_count": manual_cnt,
            "duration_hours": t.duration_hours,
            "reset_mode": getattr(t, "reset_mode", "manual"),
            "image": t.image,
            "username": get_app_setting(db, f"tool_username:{t.id}", ""),
        })
    return jsonify(out)


@app.post("/api/rent/create-order")
@require_auth
def rent_create_order():
    if not rzp_client:
        return jsonify({"error": "Razorpay keys not configured on server"}), 503
    data = request.get_json(silent=True) or {}
    tool_id = data.get("tool_id")
    db = SessionLocal()
    tool = db.query(Tool).filter(Tool.id == tool_id).first()
    if not tool:
        return jsonify({"error": "Tool not found"}), 404
    paise = int(round(float(tool.price_per_day) * 100))
    rzp_order = rzp_client.order.create({"amount": paise, "currency": "INR", "payment_capture": 1})
    return jsonify({
        "key_id": RAZORPAY_KEY_ID,
        "order_id": rzp_order["id"],
        "amount": paise,
        "currency": "INR",
    })


@app.post("/api/rent/verify")
@require_auth
def rent_verify_payment():
    data = request.get_json(silent=True) or {}
    oid = data.get("razorpay_order_id", "")
    pid = data.get("razorpay_payment_id", "")
    sig = data.get("razorpay_signature", "")
    tool_id = data.get("tool_id")
    if not verify_razorpay_sig(oid, pid, sig):
        return jsonify({"error": "Rental payment verification failed"}), 400

    db = SessionLocal()
    tool = db.query(Tool).filter(Tool.id == tool_id).first()
    hours = tool.duration_hours if tool else RENTAL_HOURS
    acc = (
        db.query(ToolAccount)
        .filter(ToolAccount.tool_id == tool_id, ToolAccount.status == "READY")
        .order_by(ToolAccount.id.asc())
        .first()
    )
    if not acc:
        return jsonify({"error": "No READY account in stock — admin notified"}), 409

    now = utcnow()
    acc.status = "RENTED"
    acc.rented_to_user_id = request.current_user.id
    acc.razorpay_payment_id = pid
    acc.sent_at = now
    acc.reset_at = now + timedelta(hours=hours)
    db.commit()
    return jsonify({
        "ok": True,
        "tool_name": acc.tool_name,
        "username": acc.username,
        "password": dec_text(acc.password_enc),
        "sent_at": iso_utc(acc.sent_at),
        "reset_at": iso_utc(acc.reset_at),
        "duration_hours": hours,
    })


@app.get("/api/rent/credentials")
@require_auth
def get_rent_credentials():
    db = SessionLocal()
    sweep_expired_rentals(db)
    now = utcnow()
    rows = (
        db.query(ToolAccount)
        .filter(
            ToolAccount.rented_to_user_id == request.current_user.id,
            ToolAccount.status == "RENTED",
            ToolAccount.reset_at > now,
        )
        .order_by(ToolAccount.sent_at.desc())
        .all()
    )
    return jsonify({
        "rentals": [
            {
                "tool_name": r.tool_name,
                "username": r.username,
                "password": dec_text(r.password_enc),
                "sent_at": iso_utc(r.sent_at),
                "reset_at": iso_utc(r.reset_at),
            }
            for r in rows
        ]
    })


# ---------------------------------------------------------------------------
# MODULE 3: MY CARD PRO (2-ID Encrypted KYC + Block / Active Status)
# ---------------------------------------------------------------------------


def get_card_pro_fee(db) -> int:
    raw = get_app_setting(db, "card_pro_fee", "50").strip()
    try:
        val = int(float(raw))
        return max(0, val)
    except Exception:
        return 50


def get_card_pro_payment(db, user_id: int) -> dict:
    raw = get_app_setting(db, f"card_pro_paid:{user_id}", "").strip()
    if not raw:
        return {"paid": False, "amount": 0, "payment_id": "", "order_id": "", "paid_at": ""}
    try:
        d = json.loads(raw)
        if isinstance(d, dict) and d.get("paid"):
            return d
    except Exception:
        pass
    return {"paid": False, "amount": 0, "payment_id": "", "order_id": "", "paid_at": ""}


def set_card_pro_paid(db, user_id: int, amount: int, payment_id: str, order_id: str):
    payload = {
        "paid": True,
        "amount": int(amount),
        "payment_id": payment_id,
        "order_id": order_id,
        "paid_at": iso_utc(utcnow()),
    }
    set_app_setting(db, f"card_pro_paid:{user_id}", json.dumps(payload))


def get_card_code(db, user_id: int) -> str:
    return get_app_setting(db, f"card_code:{user_id}", "").strip()


def get_or_create_card_code(db, user_id: int) -> str:
    existing = get_card_code(db, user_id)
    if existing and len(existing) == 6 and existing.isdigit():
        return existing
    for _ in range(50):
        code = str(secrets.randbelow(900000) + 100000)
        if not get_app_setting(db, f"card_code_map:{code}", "").strip():
            set_app_setting(db, f"card_code:{user_id}", code)
            set_app_setting(db, f"card_code_map:{code}", str(user_id))
            return code
    code = str(100000 + (int(user_id) % 900000))
    set_app_setting(db, f"card_code:{user_id}", code)
    set_app_setting(db, f"card_code_map:{code}", str(user_id))
    return code


@app.get("/api/card-pro")
@require_auth
def get_card_pro():
    db = SessionLocal()
    u = request.current_user
    fee_now = get_card_pro_fee(db)
    pay_info = get_card_pro_payment(db, u.id)
    if fee_now > 0 and not pay_info.get("paid"):
        return jsonify({"error": f"Please pay ₹{fee_now} Card Pro fee first.", "fee_required": True, "card_fee": fee_now}), 402
    kyc = db.query(CardProKYC).filter(CardProKYC.user_id == u.id).first()
    submitted_addr = get_app_setting(db, f"kyc_submitted_addr:{u.id}", "").strip()
    addr_str = ""
    if kyc and kyc.verified_address:
        addr_str = kyc.verified_address
    elif submitted_addr:
        addr_str = submitted_addr
    elif u.address_json:
        try:
            a = json.loads(u.address_json)
            addr_str = ", ".join(filter(None, [a.get("house"), a.get("road"), a.get("landmark"), a.get("city"), a.get("state"), a.get("pin")]))
        except Exception:
            addr_str = ""
    return jsonify({
        "name": (kyc.verified_name if kyc and kyc.verified_name else u.name),
        "phone": (kyc.verified_phone if kyc and kyc.verified_phone else u.phone),
        "email": (kyc.verified_email if kyc and kyc.verified_email else u.email),
        "address": addr_str,
        "submitted_address": submitted_addr,
        "card_code": get_card_code(db, u.id),
        "card_fee": get_card_pro_fee(db),
        "fee_paid": bool(get_card_pro_payment(db, u.id).get("paid")),
        "paid_amount": int(get_card_pro_payment(db, u.id).get("amount") or 0),
        "payment_id": get_card_pro_payment(db, u.id).get("payment_id") or "",
        "status": kyc.status if kyc else "Not Verified",
        "block_reason": kyc.block_reason if kyc else "",
    })


@app.post("/api/card-pro/create-order")
@require_auth
def create_card_pro_order():
    db = SessionLocal()
    u = request.current_user
    pay = get_card_pro_payment(db, u.id)
    if pay.get("paid"):
        return jsonify({"already_paid": True, "paid_amount": pay.get("amount", 0), "payment_id": pay.get("payment_id", "")})
    fee = get_card_pro_fee(db)
    if fee <= 0:
        return jsonify({"already_paid": True, "paid_amount": 0, "payment_id": "FREE"})
    if not rzp_client:
        return jsonify({"error": "Razorpay keys are not set in Railway Variables"}), 503
    paise = int(fee * 100)
    rzp_order = rzp_client.order.create({
        "amount": paise,
        "currency": "INR",
        "receipt": f"cardpro_{u.id}_{int(time.time())}",
        "notes": {"user_id": str(u.id), "purpose": "card_pro_fee"},
    })
    return jsonify({
        "key_id": RAZORPAY_KEY_ID,
        "order_id": rzp_order["id"],
        "amount": paise,
        "fee_rupees": fee,
        "currency": "INR",
    })


@app.post("/api/card-pro/verify-payment")
@require_auth
def verify_card_pro_payment():
    d = request.get_json(silent=True) or {}
    order_id = (d.get("razorpay_order_id") or "").strip()
    payment_id = (d.get("razorpay_payment_id") or "").strip()
    signature = (d.get("razorpay_signature") or "").strip()
    if not order_id or not payment_id or not signature:
        return jsonify({"error": "Missing Razorpay payment details"}), 400
    if not verify_razorpay_sig(order_id, payment_id, signature):
        return jsonify({"error": "Invalid Razorpay signature"}), 400
    db = SessionLocal()
    u = request.current_user
    fee = get_card_pro_fee(db)
    set_card_pro_paid(db, u.id, fee, payment_id, order_id)
    db.commit()
    return jsonify({"ok": True, "fee_paid": True, "paid_amount": fee, "payment_id": payment_id})


@app.post("/api/card-pro/upload")
@require_auth
def upload_card_pro_docs():
    id_type = (request.form.get("id_type") or "").strip()
    id2_type = (request.form.get("id2_type") or "").strip()
    f1 = request.files.get("id_document")
    f2 = request.files.get("id2_document")

    if not f1 or not f2 or not id_type or not id2_type:
        return jsonify({"error": "Both identity documents are required"}), 400
    if id_type == id2_type:
        return jsonify({"error": "Both identity documents must be different"}), 400

    b1 = f1.read()
    b2 = f2.read()
    if len(b1) < 1024 or len(b2) < 1024:
        return jsonify({"error": "Each file must be at least 1 KB"}), 400

    p1 = os.path.join(KYC_DIR, f"{uuid.uuid4().hex}.enc")
    p2 = os.path.join(KYC_DIR, f"{uuid.uuid4().hex}.enc")
    with open(p1, "wb") as out1:
        out1.write(encrypt_bytes(b1))
    with open(p2, "wb") as out2:
        out2.write(encrypt_bytes(b2))

    db = SessionLocal()
    u = request.current_user
    kyc = db.query(CardProKYC).filter(CardProKYC.user_id == u.id).first()
    if not kyc:
        kyc = CardProKYC(user_id=u.id)
        db.add(kyc)
    kyc.id_type = id_type
    kyc.id_file_path = p1
    kyc.id2_type = id2_type
    kyc.id2_file_path = p2
    kyc.status = "In Review"
    kyc.block_reason = ""
    addr_house = (request.form.get("addr_house") or "").strip()
    addr_post = (request.form.get("addr_post") or "").strip()
    addr_thana = (request.form.get("addr_thana") or "").strip()
    addr_district = (request.form.get("addr_district") or "").strip()
    addr_state = (request.form.get("addr_state") or "").strip()
    addr_pin = (request.form.get("addr_pin") or "").strip()
    full_addr = (request.form.get("full_address") or "").strip()
    if not full_addr:
        parts = []
        if addr_house: parts.append(addr_house)
        if addr_post: parts.append(f"PO: {addr_post}")
        if addr_thana: parts.append(f"PS: {addr_thana}")
        if addr_district: parts.append(f"Dist: {addr_district}")
        if addr_state and addr_pin:
            parts.append(f"{addr_state} - {addr_pin}")
        elif addr_state:
            parts.append(addr_state)
        elif addr_pin:
            parts.append(addr_pin)
        full_addr = ", ".join(parts)
    if full_addr:
        set_app_setting(db, f"kyc_submitted_addr:{u.id}", full_addr)
    sub_name = (request.form.get("holder_name") or "").strip()
    sub_phone = (request.form.get("holder_phone") or "").strip()
    sub_email = (request.form.get("holder_email") or "").strip()
    if sub_name:
        kyc.verified_name = sub_name
    if sub_phone:
        kyc.verified_phone = sub_phone
    if sub_email:
        kyc.verified_email = sub_email
    db.commit()
    return jsonify({"ok": True, "status": "In Review", "submitted_address": full_addr})


# ---------------------------------------------------------------------------
# ADMIN API (Protected by X-Admin-Key header)
# ---------------------------------------------------------------------------
@app.post("/api/admin/request-otp")
@limiter.limit("5 per minute")
def admin_request_otp():
    d = request.get_json(silent=True) or {}
    key = (d.get("admin_key") or request.headers.get("X-Admin-Key") or "").strip()
    if not ADMIN_API_KEY:
        return jsonify({"error": "Set AXO_ADMIN_API_KEY in Railway Variables first"}), 503
    if not hmac.compare_digest(key, ADMIN_API_KEY):
        return jsonify({"error": "Invalid Admin API Key"}), 401

    target_email = (ADMIN_EMAIL or BREVO_SENDER_EMAIL or SMTP_USER).strip().lower()
    if not target_email:
        return jsonify({"error": "Set AXO_ADMIN_EMAIL or BREVO_SENDER_EMAIL in Railway Variables"}), 503

    otp = f"{random.SystemRandom().randint(0, 999999):06d}"
    db = SessionLocal()
    db.add(EmailOTP(email=target_email, code_hash=hash_otp(otp), purpose="admin_login", expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()

    import threading

    def _deliver_admin_otp(email_addr: str, code: str):
        for try_no in range(3):
            ok, e_msg = send_email_otp(email_addr, code, "admin login", read_timeout=40)
            if ok:
                log.info("Admin OTP delivered to %s on attempt %d", email_addr, try_no + 1)
                return
            log.warning("Admin OTP attempt %d failed for %s: %s", try_no + 1, email_addr, e_msg)
            import time as _t
            _t.sleep(2.0)

    threading.Thread(target=_deliver_admin_otp, args=(target_email, otp), daemon=True).start()

    parts = target_email.split("@")
    masked = (parts[0][:2] + "***@" + parts[1]) if len(parts) == 2 else target_email
    return jsonify({"otp_required": True, "email": masked, "message": f"OTP भेज रहे हैं — 10–30 सेकंड में Gmail/Spam चेक करें ({masked})"})


@app.post("/api/admin/verify-otp")
@limiter.limit("10 per minute")
def admin_verify_otp():
    d = request.get_json(silent=True) or {}
    key = (d.get("admin_key") or request.headers.get("X-Admin-Key") or "").strip()
    otp_digits = re.sub(r"\D", "", str(d.get("otp") or ""))
    if not ADMIN_API_KEY or not hmac.compare_digest(key, ADMIN_API_KEY):
        return jsonify({"error": "Invalid Admin API Key"}), 401
    if len(otp_digits) != 6:
        return jsonify({"error": "Enter a valid 6-digit OTP"}), 400

    target_email = (ADMIN_EMAIL or BREVO_SENDER_EMAIL or SMTP_USER).strip().lower()
    db = SessionLocal()
    db.expire_all()
    now_ts = utcnow()
    candidates = (
        db.query(EmailOTP)
        .filter(
            EmailOTP.email == target_email,
            EmailOTP.purpose == "admin_login",
            EmailOTP.used == False,
            EmailOTP.expires_at >= now_ts,
        )
        .order_by(EmailOTP.id.desc())
        .limit(10)
        .all()
    )
    if not candidates:
        return jsonify({"error": "Admin OTP expired or not found"}), 400

    target_hash = hash_otp(otp_digits)
    matched = next((r for r in candidates if hmac.compare_digest(r.code_hash, target_hash)), None)
    if not matched:
        return jsonify({"error": "Invalid Admin OTP"}), 400

    for r in candidates:
        r.used = True
    db.commit()

    token = jwt.encode(
        {"role": "admin", "email": target_email, "exp": utcnow() + timedelta(hours=8)},
        JWT_SECRET,
        algorithm="HS256",
    )
    return jsonify({"token": token, "email": target_email, "expires_hours": 8})


@app.get("/api/admin/overview")
@require_admin
def admin_overview():
    db = SessionLocal()
    sweep_expired_rentals(db)
    return jsonify({
        "products": db.query(Product).count(),
        "tools": db.query(Tool).count(),
        "active_rentals": db.query(ToolAccount).filter(ToolAccount.status == "RENTED").count(),
        "manual_reset_needed": db.query(ToolAccount).filter(ToolAccount.status == "MANUAL_NEEDED").count(),
        "orders": db.query(Order).count(),
        "kyc_pending": db.query(CardProKYC).filter(CardProKYC.status == "In Review").count(),
        "users": db.query(User).count(),
        "remote_sharing_enabled": str(get_app_setting(db, "remote_sharing_enabled", "0")).strip().lower() in ("1", "true", "yes", "on"),
    })


@app.post("/api/admin/remote-sharing")
@require_admin
def admin_set_remote_sharing():
    data = request.get_json(silent=True) or {}
    if "enabled" not in data:
        return jsonify({"error": "Missing 'enabled' boolean"}), 400
    enabled = bool(data.get("enabled"))
    db = SessionLocal()
    try:
        set_app_setting(db, "remote_sharing_enabled", "1" if enabled else "0")
        return jsonify({
            "ok": True,
            "remote_sharing_enabled": enabled,
        })
    finally:
        db.close()


@app.post("/api/admin/products")
@require_admin
def admin_add_product():
    d = request.get_json(silent=True) or {}
    db = SessionLocal()
    p = Product(
        name=d["name"], category=d["category"], price=float(d["price"]),
        rating=float(d.get("rating", 0)), in_stock=bool(d.get("in_stock", True)),
        image=d.get("image", ""),
    )
    db.add(p)
    db.commit()
    desc = (d.get("description") or "").strip()[:2000]
    changed = False
    mrp_raw = d.get("mrp")
    if mrp_raw is not None and str(mrp_raw).strip() != "":
        try:
            mrp_f = max(0.0, float(mrp_raw))
            set_app_setting(db, f"product_mrp:{p.id}", str(mrp_f))
            changed = True
        except Exception:
            pass
    if desc:
        set_app_setting(db, f"product_desc:{p.id}", desc)
        changed = True
    qty_val = d.get("stock_qty")
    if qty_val is not None and str(qty_val).strip() != "":
        qty_int = max(0, int(float(qty_val)))
        set_app_setting(db, f"product_qty:{p.id}", str(qty_int))
        p.in_stock = (qty_int > 0)
        changed = True
    imgs_raw = d.get("images")
    if isinstance(imgs_raw, list):
        clean_imgs = [str(u).strip() for u in imgs_raw if str(u or "").strip()][:4]
        if clean_imgs:
            set_app_setting(db, f"product_images:{p.id}", json.dumps(clean_imgs, ensure_ascii=False))
            p.image = clean_imgs[0]
            changed = True
    if changed:
        db.commit()
    return jsonify({"ok": True, "id": p.id})


@app.patch("/api/admin/products/<int:product_id>")
@require_admin
def admin_update_product(product_id: int):
    d = request.get_json(silent=True) or {}
    db = SessionLocal()
    try:
        p = db.query(Product).filter(Product.id == product_id).first()
        if not p:
            return jsonify({"error": "Product not found"}), 404
        if "name" in d and str(d["name"]).strip():
            p.name = str(d["name"]).strip()[:180]
        if "category" in d and str(d["category"]).strip():
            p.category = str(d["category"]).strip()[:60]
        if "price" in d:
            p.price = float(d["price"])
        if "mrp" in d:
            mrp_raw = d.get("mrp")
            if mrp_raw is None or str(mrp_raw).strip() == "":
                set_app_setting(db, f"product_mrp:{p.id}", "")
            else:
                set_app_setting(db, f"product_mrp:{p.id}", str(max(0.0, float(mrp_raw))))
        if "in_stock" in d:
            p.in_stock = bool(d["in_stock"])
        if "image" in d:
            p.image = str(d["image"] or "").strip()
        if "description" in d:
            set_app_setting(db, f"product_desc:{p.id}", str(d["description"] or "").strip()[:2000])
        if "stock_qty" in d:
            qty_raw = d.get("stock_qty")
            if qty_raw is None or str(qty_raw).strip() == "":
                set_app_setting(db, f"product_qty:{p.id}", "")
            else:
                qty_int = max(0, int(float(qty_raw)))
                set_app_setting(db, f"product_qty:{p.id}", str(qty_int))
                p.in_stock = (qty_int > 0)
        if "images" in d and isinstance(d.get("images"), list):
            clean_imgs = [str(u).strip() for u in d.get("images") if str(u or "").strip()][:4]
            set_app_setting(db, f"product_images:{p.id}", json.dumps(clean_imgs, ensure_ascii=False))
            p.image = clean_imgs[0] if clean_imgs else ""
        db.commit()
        return jsonify({"ok": True, "id": p.id})
    finally:
        db.close()


@app.delete("/api/admin/products/<int:product_id>")
@require_admin
def admin_delete_product(product_id: int):
    db = SessionLocal()
    try:
        p = db.query(Product).filter(Product.id == product_id).first()
        if not p:
            return jsonify({"error": "Product not found"}), 404
        db.delete(p)
        set_app_setting(db, f"product_desc:{product_id}", "")
        set_app_setting(db, f"product_qty:{product_id}", "")
        set_app_setting(db, f"product_images:{product_id}", "")
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/admin/tools")
@require_admin
def admin_add_tool():
    d = request.get_json(silent=True) or {}
    db = SessionLocal()
    t = Tool(
        name=d["name"], price_per_day=float(d["price_per_day"]),
        rating=float(d.get("rating", 0)), available=bool(d.get("available", True)),
        duration_hours=int(d.get("duration_hours", RENTAL_HOURS)),
        reset_mode=d.get("reset_mode", "manual"), image=d.get("image", ""),
    )
    db.add(t)
    db.commit()
    username = str(d.get("username", "") or "").strip()
    if username:
        set_app_setting(db, f"tool_username:{t.id}", username)
    init_password = str(d.get("password", "") or "").strip()
    if username and init_password:
        db.add(ToolAccount(
            tool_id=t.id,
            tool_name=t.name,
            username=username,
            password_enc=fernet.encrypt(init_password.encode()).decode(),
            status="READY",
        ))
        db.commit()
    return jsonify({"ok": True, "id": t.id, "username": username})


@app.patch("/api/admin/tools/<int:tool_id>")
@require_admin
def admin_edit_tool(tool_id: int):
    d = request.get_json(silent=True) or {}
    db = SessionLocal()
    try:
        t = db.query(Tool).filter(Tool.id == tool_id).first()
        if not t:
            return jsonify({"error": "Tool not found"}), 404
        if "name" in d and str(d["name"]).strip():
            t.name = str(d["name"]).strip()
        if "price_per_day" in d and d["price_per_day"] not in (None, ""):
            t.price_per_day = float(d["price_per_day"])
        if "duration_hours" in d and d["duration_hours"] not in (None, ""):
            t.duration_hours = max(1, int(d["duration_hours"]))
        if "reset_mode" in d and d["reset_mode"] in ("manual", "auto"):
            t.reset_mode = d["reset_mode"]
        if "available" in d:
            t.available = bool(d["available"])
        if "image" in d and d["image"] is not None:
            t.image = str(d["image"]).strip()
        # Keep tool_name synced on existing accounts
        for acc in db.query(ToolAccount).filter(ToolAccount.tool_id == t.id).all():
            acc.tool_name = t.name
        if "username" in d:
            new_u = str(d["username"] or "").strip()
            set_app_setting(db, f"tool_username:{t.id}", new_u)
            if new_u:
                for acc in db.query(ToolAccount).filter(ToolAccount.tool_id == t.id).all():
                    acc.username = new_u
        db.commit()
        return jsonify({
            "ok": True,
            "id": t.id,
            "name": t.name,
            "username": get_app_setting(db, f"tool_username:{t.id}", ""),
        })
    finally:
        db.close()


@app.delete("/api/admin/tools/<int:tool_id>")
@require_admin
def admin_delete_tool(tool_id: int):
    db = SessionLocal()
    try:
        t = db.query(Tool).filter(Tool.id == tool_id).first()
        if not t:
            return jsonify({"error": "Tool not found"}), 404
        db.query(ToolAccount).filter(ToolAccount.tool_id == t.id).delete()
        row = db.query(AppSetting).filter(AppSetting.key == f"tool_username:{t.id}").first()
        if row:
            db.delete(row)
        db.delete(t)
        db.commit()
        return jsonify({"ok": True, "deleted_id": tool_id})
    finally:
        db.close()


@app.post("/api/admin/rent-accounts")
@require_admin
def admin_add_rent_account():
    d = request.get_json(silent=True) or {}
    db = SessionLocal()
    tool = db.query(Tool).filter(Tool.id == d["tool_id"]).first()
    if not tool:
        return jsonify({"error": "Tool not found"}), 404
    acc = ToolAccount(
        tool_id=tool.id, tool_name=tool.name,
        username=(str(d.get("username") or "").strip() or get_app_setting(db, f"tool_username:{tool.id}", "").strip() or tool.name), password_enc=enc_text(d["password"]),
        status="READY",
    )
    db.add(acc)
    db.commit()
    return jsonify({"ok": True, "id": acc.id, "status": "READY"})


@app.get("/api/admin/rent-accounts")
@require_admin
def admin_list_rent_accounts():
    db = SessionLocal()
    sweep_expired_rentals(db)
    rows = db.query(ToolAccount).order_by(ToolAccount.id.desc()).all()
    return jsonify([
        {
            "id": a.id,
            "tool_id": a.tool_id,
            "tool_name": a.tool_name,
            "username": a.username,
            "status": a.status,
            "has_password": bool(a.password_enc),
            "rented_to_user_id": a.rented_to_user_id,
            "sent_at": iso_utc(a.sent_at) or None,
            "reset_at": iso_utc(a.reset_at) or None,
        }
        for a in rows
    ])


@app.get("/api/admin/orders")
@require_admin
def admin_list_orders():
    db = SessionLocal()
    rows = db.query(Order).order_by(Order.id.desc()).all()
    user_ids = list({o.user_id for o in rows if o.user_id})
    users_map = {u.id: u for u in db.query(User).filter(User.id.in_(user_ids)).all()} if user_ids else {}
    out = []
    for o in rows:
        u = users_map.get(o.user_id)
        addr_raw = getattr(o, "address_json", "{}") or "{}"
        pin = extract_order_pincode(addr_raw)
        is_local = is_local_araria_order(db, addr_raw, o.id)
        rec = get_delivery_otp_record(db, o.id) if is_local else {}
        try:
            ad = json.loads(addr_raw) if addr_raw else {}
        except Exception:
            ad = {}
        out.append({
            "id": o.id,
            "order_code": getattr(o, "order_code", "") or str(o.id),
            "user_id": o.user_id,
            "customer_name": (ad.get("name") or (u.name if u else "") or "").strip(),
            "customer_phone": (ad.get("phone") or (u.phone if u else "") or "").strip(),
            "customer_email": (u.email if u else "").strip(),
            "amount": getattr(o, "total", 0) or getattr(o, "amount", 0),
            "status": o.status,
            "shiprocket_awb": getattr(o, "shiprocket_awb", "") or "",
            "created_at": o.created_at.isoformat() if getattr(o, "created_at", None) else None,
            "items_json": getattr(o, "items_json", "[]") or "[]",
            "address_json": addr_raw,
            "pincode": pin,
            "is_local_araria": is_local,
            "delivery_otp_verified": bool(rec.get("verified")),
            "delivery_otp_locked": bool(rec.get("locked")),
            "delivery_otp_attempts": int(rec.get("attempts") or 0),
            "payment_id": getattr(o, "razorpay_payment_id", "") or "",
            "refund_status": (get_order_refund_record(db, o.id).get("status") or ""),
            "refund_id": (get_order_refund_record(db, o.id).get("refund_id") or ""),
            "refund_amount": get_order_refund_record(db, o.id).get("amount") or 0,
            "refund_at": (get_order_refund_record(db, o.id).get("refund_at") or ""),
        })
    return jsonify(out)


@app.post("/api/admin/rent-accounts/<int:acc_id>/reset")
@require_admin
def admin_manual_reset_account(acc_id: int):
    d = request.get_json(silent=True) or {}
    new_pw = d.get("new_password", "")
    if not new_pw:
        return jsonify({"error": "new_password required"}), 400
    db = SessionLocal()
    acc = db.query(ToolAccount).filter(ToolAccount.id == acc_id).first()
    if not acc:
        return jsonify({"error": "Tool account not found"}), 404
    acc.password_enc = enc_text(new_pw)
    acc.status = "READY"
    acc.rented_to_user_id = None
    acc.sent_at = None
    acc.reset_at = None
    db.commit()
    return jsonify({"ok": True, "status": "READY"})


@app.patch("/api/admin/orders/<int:order_id>/status")
@require_admin
def admin_update_order_status(order_id: int):
    d = request.get_json(silent=True) or {}
    db = SessionLocal()
    o = db.query(Order).filter(Order.id == order_id).first()
    if not o:
        return jsonify({"error": "Order not found"}), 404
    if d.get("status"):
        o.status = d["status"]
        if str(d["status"]).strip().lower() == "delivered":
            clear_order_delivery_otp_secret(db, o.id)
    if d.get("shiprocket_awb") is not None:
        o.shiprocket_awb = str(d.get("shiprocket_awb") or "").strip()
    db.commit()
    return jsonify({"ok": True, "status": o.status})


@app.post("/api/admin/orders/<int:order_id>/refund")
@require_admin
def admin_refund_order(order_id: int):
    db = SessionLocal()
    try:
        o = db.query(Order).filter(Order.id == order_id).first()
        if not o:
            return jsonify({"error": "ऑर्डर नहीं मिला।"}), 404
        if str(o.status or "").strip().lower() != "cancelled":
            return jsonify({"error": "सिर्फ़ कैंसिल हुए ऑर्डर का ही रिफंड भेजा जा सकता है।"}), 409
        rec = get_order_refund_record(db, o.id)
        if rec.get("status") == "initiated" and rec.get("refund_id"):
            return jsonify({"error": f"इस ऑर्डर का रिफंड पहले ही भेजा जा चुका है ({rec.get('refund_id')})।"}), 409
        if not rzp_client:
            return jsonify({"error": "Railway पर RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET सेट नहीं हैं।"}), 500
        pay_id = (getattr(o, "razorpay_payment_id", "") or "").strip()
        if not pay_id:
            return jsonify({"error": "इस ऑर्डर में Razorpay Payment ID नहीं मिला।"}), 400
        amt_rs = float(getattr(o, "total", 0) or getattr(o, "amount", 0) or 0)
        amt_paise = int(round(amt_rs * 100))
        if amt_paise <= 0:
            return jsonify({"error": "रिफंड राशि 0 से ज़्यादा होनी चाहिए।"}), 400
        try:
            rzp_res = rzp_client.payment.refund(pay_id, {
                "amount": amt_paise,
                "notes": {"order_code": str(getattr(o, "order_code", "") or o.id)}
            })
        except Exception as e:
            return jsonify({"error": f"Razorpay Refund फेल हुआ: {str(e)}"}), 502
        refund_id = str((rzp_res or {}).get("id") or "")
        refund_at = datetime.utcnow().isoformat() + "Z"
        new_rec = {
            "status": "initiated",
            "refund_id": refund_id,
            "rzp_status": str((rzp_res or {}).get("status") or "processed"),
            "amount": amt_rs,
            "refund_at": refund_at,
        }
        save_order_refund_record(db, o.id, new_rec)
        db.commit()
        return jsonify({
            "ok": True,
            "refund_status": "initiated",
            "refund_id": refund_id,
            "refund_amount": amt_rs,
            "refund_at": refund_at,
        })
    finally:
        db.close()


@app.delete("/api/admin/orders/<int:order_id>")
@require_admin
def admin_delete_order(order_id: int):
    db = SessionLocal()
    try:
        o = db.query(Order).filter(Order.id == order_id).first()
        if not o:
            return jsonify({"error": "Order not found"}), 404
        code = getattr(o, "order_code", "") or str(o.id)
        db.delete(o)
        for k in (f"order_delivery_otp:{order_id}", f"order_force_courier:{order_id}", f"order_refund:{order_id}"):
            row = db.query(AppSetting).filter(AppSetting.key == k).first()
            if row:
                db.delete(row)
        db.commit()
        return jsonify({"ok": True, "deleted_order_id": order_id, "order_code": code})
    finally:
        db.close()


@app.post("/api/admin/orders/<int:order_id>/switch-to-courier")
@require_admin
def admin_switch_order_to_courier(order_id: int):
    db = SessionLocal()
    o = db.query(Order).filter(Order.id == order_id).first()
    if not o:
        return jsonify({"error": "Order not found"}), 404
    set_app_setting(db, f"order_force_courier:{o.id}", "1")
    clear_order_delivery_otp_secret(db, o.id)
    db.commit()
    return jsonify({"ok": True, "is_local_araria": False})


@app.post("/api/admin/orders/<int:order_id>/verify-delivery-otp")
@require_admin
def admin_verify_delivery_otp(order_id: int):
    d = request.get_json(silent=True) or {}
    entered = "".join(ch for ch in str(d.get("otp") or "") if ch.isdigit())
    if len(entered) != 6:
        return jsonify({"error": "6 अंकों का सही OTP डालें"}), 400
    db = SessionLocal()
    o = db.query(Order).filter(Order.id == order_id).first()
    if not o:
        return jsonify({"error": "Order not found"}), 404
    if str(o.status or "").strip().lower() == "delivered":
        return jsonify({"ok": True, "status": "Delivered", "already_delivered": True})
    rec = get_delivery_otp_record(db, o.id)
    if rec.get("verified"):
        o.status = "Delivered"
        db.commit()
        return jsonify({"ok": True, "status": "Delivered"})
    if not rec.get("hash"):
        return jsonify({"error": "इस ऑर्डर का OTP अभी जनरेट नहीं हुआ है — ग्राहक को Orders टैब खोलने दें"}), 400
    attempts = int(rec.get("attempts") or 0)
    if rec.get("locked") or attempts >= 3:
        rec["locked"] = True
        save_delivery_otp_record(db, o.id, rec)
        db.commit()
        return jsonify({"error": "3 गलत कोशिशों के बाद यह OTP फेल/लॉक हो गया है"}), 429
    if not hmac.compare_digest(hash_otp(entered), str(rec["hash"])):
        attempts += 1
        rec["attempts"] = attempts
        if attempts >= 3:
            rec["locked"] = True
            rec["code_enc"] = ""
        save_delivery_otp_record(db, o.id, rec)
        db.commit()
        if rec["locked"]:
            return jsonify({"error": "3 गलत कोशिशों के बाद यह OTP फेल/लॉक हो गया है", "locked": True}), 429
        return jsonify({"error": f"गलत OTP! ({3 - attempts} कोशिशें बाकी हैं)", "remaining": 3 - attempts}), 400
    rec["verified"] = True
    rec["verified_at"] = datetime.utcnow().isoformat() + "Z"
    rec["code_enc"] = ""
    save_delivery_otp_record(db, o.id, rec)
    o.status = "Delivered"
    db.commit()
    return jsonify({"ok": True, "status": "Delivered", "verified": True})


@app.get("/api/admin/card-pro")
@require_admin
def admin_list_card_pro():
    q = (request.args.get("q") or "").strip().lower()
    st = (request.args.get("status") or "").strip()
    db = SessionLocal()
    rows = db.query(CardProKYC, User).join(User, CardProKYC.user_id == User.id).all()
    out = []
    for kyc, u in rows:
        if st and kyc.status.lower() != st.lower():
            continue
        cc = get_card_code(db, u.id)
        sub_addr = get_app_setting(db, f"kyc_submitted_addr:{u.id}", "").strip()
        if q and not (q in u.name.lower() or q in u.phone or q in u.email.lower() or (cc and q in cc)):
            continue
        out.append({
            "user_id": u.id, "name": u.name, "phone": u.phone, "email": u.email,
            "id_type": kyc.id_type, "id2_type": kyc.id2_type,
            "status": kyc.status, "block_reason": kyc.block_reason,
            "verified_address": kyc.verified_address,
            "submitted_address": sub_addr,
            "card_code": cc,
            "fee_paid": bool(get_card_pro_payment(db, u.id).get("paid")),
            "paid_amount": int(get_card_pro_payment(db, u.id).get("amount") or 0),
            "payment_id": get_card_pro_payment(db, u.id).get("payment_id") or "",
        })
    return jsonify(out)


def delete_kyc_files(kyc) -> bool:
    """Permanently delete encrypted ID document images from disk after review."""
    removed = False
    for attr in ("id_file_path", "id2_file_path"):
        fp = getattr(kyc, attr, "") or ""
        if fp:
            try:
                if os.path.exists(fp):
                    os.remove(fp)
                    removed = True
            except Exception as exc:
                log.warning("Could not delete KYC file %s: %s", fp, exc)
            setattr(kyc, attr, "")
    return removed


@app.post("/api/admin/card-pro/<int:user_id>/action")
@require_admin
def admin_card_pro_action(user_id: int):
    d = request.get_json(silent=True) or {}
    action = (d.get("action") or "").lower()
    db = SessionLocal()
    u = db.query(User).filter(User.id == user_id).first()
    kyc = db.query(CardProKYC).filter(CardProKYC.user_id == user_id).first()
    if not u or not kyc:
        return jsonify({"error": "Card Pro record not found"}), 404

    if action == "approve":
        kyc.status = "Verified"
        kyc.block_reason = ""
        kyc.verified_name = d.get("name") or u.name
        kyc.verified_phone = d.get("phone") or u.phone
        kyc.verified_email = u.email
        sub_addr = get_app_setting(db, f"kyc_submitted_addr:{u.id}", "").strip()
        kyc.verified_address = d.get("address") or kyc.verified_address or sub_addr
        get_or_create_card_code(db, u.id)
        delete_kyc_files(kyc)
    elif action == "block":
        kyc.status = "Blocked"
        kyc.block_reason = d.get("block_reason") or "Blocked by admin"
    elif action == "activate":
        kyc.status = "Verified"
        kyc.block_reason = ""
        get_or_create_card_code(db, u.id)
    elif action == "reject":
        kyc.status = "Rejected"
        kyc.block_reason = d.get("reason") or "Documents unclear"
        delete_kyc_files(kyc)
    else:
        return jsonify({"error": "Invalid action"}), 400
    db.commit()
    return jsonify({
        "ok": True,
        "status": kyc.status,
        "block_reason": kyc.block_reason,
        "card_code": get_card_code(db, u.id),
        "docs_deleted": (not kyc.id_file_path and not kyc.id2_file_path),
    })


@app.get("/api/admin/card-pro/<int:user_id>/doc/<slot>")
@require_admin
def admin_view_kyc_doc(user_id: int, slot: str):
    db = SessionLocal()
    kyc = db.query(CardProKYC).filter(CardProKYC.user_id == user_id).first()
    if not kyc:
        return jsonify({"error": "Not found"}), 404
    fp = kyc.id_file_path if slot == "id1" else kyc.id2_file_path if slot == "id2" else ""
    if not fp or not os.path.exists(fp):
        return jsonify({"error": "File not found"}), 404
    import io
    raw = decrypt_bytes(open(fp, "rb").read())
    return send_file(io.BytesIO(raw), mimetype="application/octet-stream", download_name=f"user_{user_id}_{slot}")




@app.get("/api/admin/card-lookup/<code>")
@require_admin
def admin_card_lookup(code: str):
    clean = (code or "").strip()
    if len(clean) != 6 or not clean.isdigit():
        return jsonify({"error": "Enter a valid 6-digit Card Code"}), 400
    db = SessionLocal()
    try:
        sweep_expired_rentals(db)
        uid_str = get_app_setting(db, f"card_code_map:{clean}", "").strip()
        if not uid_str or not uid_str.isdigit():
            return jsonify({"error": "No card found for this 6-digit code"}), 404
        uid = int(uid_str)
        u = db.query(User).filter(User.id == uid).first()
        kyc = db.query(CardProKYC).filter(CardProKYC.user_id == uid).first()
        if not u:
            return jsonify({"error": "User record not found"}), 404
        sub_addr = get_app_setting(db, f"kyc_submitted_addr:{u.id}", "").strip()
        orders_q = db.query(Order).filter(Order.user_id == uid).order_by(Order.created_at.desc()).all()
        rentals_q = db.query(ToolAccount).filter(ToolAccount.rented_to_user_id == uid).order_by(ToolAccount.id.desc()).all()
        return jsonify({
            "card_code": clean,
            "user_id": u.id,
            "name": (kyc.verified_name if kyc and kyc.verified_name else u.name),
            "phone": (kyc.verified_phone if kyc and kyc.verified_phone else u.phone),
            "email": (kyc.verified_email if kyc and kyc.verified_email else u.email),
            "address": (kyc.verified_address if kyc and kyc.verified_address else sub_addr),
            "submitted_address": sub_addr,
            "status": kyc.status if kyc else "Not Verified",
            "block_reason": kyc.block_reason if kyc else "",
            "id_type": kyc.id_type if kyc else "",
            "id2_type": kyc.id2_type if kyc else "",
            "total_orders": len(orders_q),
            "total_rentals": len(rentals_q),
            "active_rentals": sum(1 for r in rentals_q if r.status == "RENTED"),
            "total_unlocked": len(get_remote_unlock_history(db, u.id)),
            "unlock_history": get_remote_unlock_history(db, u.id),
            "orders": [
                {
                    "id": o.id,
                    "total": o.total_amount,
                    "status": o.status,
                    "created_at": iso_utc(o.created_at),
                } for o in orders_q[:20]
            ],
            "rentals": [
                {
                    "id": r.id,
                    "tool_name": r.tool_name,
                    "username": r.username,
                    "status": r.status,
                    "sent_at": iso_utc(r.sent_at),
                    "reset_at": iso_utc(r.reset_at),
                } for r in rentals_q[:20]
            ],
        })
    finally:
        db.close()




@app.get("/api/admin/card-pro/fee")
@require_admin
def admin_get_card_pro_fee():
    db = SessionLocal()
    return jsonify({"card_fee": get_card_pro_fee(db)})


@app.post("/api/admin/card-pro/fee")
@require_admin
def admin_set_card_pro_fee():
    d = request.get_json(silent=True) or {}
    try:
        fee = int(float(d.get("card_fee", 50)))
    except Exception:
        return jsonify({"error": "Invalid amount"}), 400
    if fee < 0 or fee > 100000:
        return jsonify({"error": "Fee must be between 0 and 100000"}), 400
    db = SessionLocal()
    set_app_setting(db, "card_pro_fee", str(fee))
    db.commit()
    return jsonify({"ok": True, "card_fee": fee})


# -------------------- REMOTE UNLOCK REQUESTS (AppSetting JSON, zero DB migrations) --------------------
REMOTE_UNLOCK_PREFIX = "remote_unlock_req:"
REMOTE_UNLOCK_HISTORY_PREFIX = "remote_unlock_history:"
REMOTE_UNLOCK_RESULTS_24H_PREFIX = "remote_unlock_results_24h:"
REMOTE_UNLOCK_TTL_SECONDS = 24 * 60 * 60
REMOTE_UNLOCK_BRANDS = {
    "Mi", "SAMSUNG", "HUAWEI", "OPPO", "vivo", "VSMART",
    "MEIZU", "TECNO", "ASUS", "motorola", "LG", "NOKIA",
    "lenovo", "android", "Apple", "Infinix", "TCL", "Realme",
    "OnePlus", "iQOO", "Redmi", "POCO", "Google Pixel", "Nothing",
    "CMF", "itel", "Lava", "HONOR", "HMD", "Micromax",
    "Jio (JioPhone)", "Sony", "ZTE / Nubia", "Other", "MI", "VIVO",
    "Motorola", "Lenovo", "Android"
}
REMOTE_UNLOCK_CPUS = {
    "",
    "Qualcomm — QDLoader 9008",
    "Snapdragon — QDLoader 9008",
    "MediaTek (MTK) — MTK USB / PreLoader VCOM Port",
    "Spreadtrum (SPD) — SPRD U2S Diag Port",
    "Unisoc — SPRD U2S Diag Port",
    "Samsung Exynos — Exynos USB / Download Mode",
    "Google Tensor — Fastboot / Pixel USB",
    "HiSilicon Kirin — Huawei USB COM 1.0",
    "Qualcomm Snapdragon", "MediaTek (MTK)", "Spreadtrum / Unisoc (SPD)"
}


def get_remote_unlock_history(db, user_id: int):
    raw = get_app_setting(db, f"{REMOTE_UNLOCK_HISTORY_PREFIX}{user_id}", "")
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def append_remote_unlock_history(db, user_id: int, entry: dict):
    hist = get_remote_unlock_history(db, user_id)
    hist.insert(0, entry)  # newest first, saved forever
    set_app_setting(db, f"{REMOTE_UNLOCK_HISTORY_PREFIX}{user_id}", json.dumps(hist, ensure_ascii=False))


def get_remote_unlock_results_24h(db, user_id: int):
    raw = get_app_setting(db, f"{REMOTE_UNLOCK_RESULTS_24H_PREFIX}{user_id}", "")
    if not raw:
        return []
    try:
        items = json.loads(raw)
        if not isinstance(items, list):
            return []
    except Exception:
        return []
    now_ts = datetime.now(timezone.utc).timestamp()
    alive = []
    for item in items:
        try:
            ts_str = str(item.get("updated_at") or "").replace("Z", "+00:00")
            item_ts = datetime.fromisoformat(ts_str).timestamp()
            if (now_ts - item_ts) < REMOTE_UNLOCK_TTL_SECONDS:
                alive.append(item)
        except Exception:
            continue
    if len(alive) != len(items):
        set_app_setting(db, f"{REMOTE_UNLOCK_RESULTS_24H_PREFIX}{user_id}", json.dumps(alive, ensure_ascii=False))
    return alive


def append_remote_unlock_result_24h(db, user_id: int, entry: dict):
    alive = get_remote_unlock_results_24h(db, user_id)
    alive.insert(0, entry)
    # Keep newest 20 active cards within 24h window
    alive = alive[:20]
    set_app_setting(db, f"{REMOTE_UNLOCK_RESULTS_24H_PREFIX}{user_id}", json.dumps(alive, ensure_ascii=False))


def get_remote_unlock_request(db, user_id: int):
    raw = get_app_setting(db, f"{REMOTE_UNLOCK_PREFIX}{user_id}", "")
    if not raw:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


@app.get("/api/card-pro/remote-request")
@require_auth
def get_my_remote_request():
    db = SessionLocal()
    try:
        u = request.current_user
        req = get_remote_unlock_request(db, u.id)
        # Only return as active locked request while awaiting admin action
        active_req = req if (req and req.get("status") in ("Pending", "Approved")) else None
        results_24h = get_remote_unlock_results_24h(db, u.id)
        db.commit()
        return jsonify({"request": active_req, "recent_results": results_24h})
    finally:
        db.close()


@app.post("/api/card-pro/remote-request")
@require_auth
def submit_my_remote_request():
    d = request.get_json(silent=True) or {}
    brand = str(d.get("brand", "")).strip()
    model_number = str(d.get("model_number", "")).strip()[:120]
    cpu = str(d.get("cpu", "")).strip()
    details = str(d.get("details", "")).strip()[:1000]

    if not brand or brand not in REMOTE_UNLOCK_BRANDS:
        return jsonify({"error": "Please select a valid phone brand"}), 400
    if not model_number:
        return jsonify({"error": "Please enter the mobile model number"}), 400
    if cpu not in REMOTE_UNLOCK_CPUS:
        return jsonify({"error": "Invalid CPU / Chipset option"}), 400
    if not details:
        return jsonify({"error": "Please enter Android work details"}), 400

    db = SessionLocal()
    try:
        u = request.current_user
        kyc = db.query(CardProKYC).filter_by(user_id=u.id).first()
        if not kyc or kyc.status != "Verified":
            return jsonify({"error": "Only Verified / Active Card Pro holders can send Remote Unlock requests"}), 403

        existing = get_remote_unlock_request(db, u.id)
        if existing and existing.get("status") in ("Pending", "Approved"):
            return jsonify({"error": "Your previous request is still pending admin review"}), 409

        now_iso = iso_utc(datetime.now(timezone.utc))
        payload = {
            "user_id": u.id,
            "brand": brand,
            "model_number": model_number,
            "cpu": cpu,
            "details": details,
            "status": "Pending",
            "edited": False,
            "history_logged_at": "",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        set_app_setting(db, f"{REMOTE_UNLOCK_PREFIX}{u.id}", json.dumps(payload, ensure_ascii=False))
        db.commit()
        return jsonify({"ok": True, "request": payload, "recent_results": get_remote_unlock_results_24h(db, u.id)})
    finally:
        db.close()


@app.get("/api/admin/remote-requests")
@require_admin
def admin_list_remote_requests():
    db = SessionLocal()
    try:
        rows = db.query(AppSetting).filter(AppSetting.key.like(f"{REMOTE_UNLOCK_PREFIX}%")).all()
        out = []
        for row in rows:
            try:
                uid = int(row.key.split(":", 1)[1])
                data = json.loads(row.value or "{}")
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            u = db.query(User).filter_by(id=uid).first()
            kyc = db.query(CardProKYC).filter_by(user_id=uid).first()
            out.append({
                "user_id": uid,
                "name": (kyc.verified_name if kyc and kyc.verified_name else (u.name if u else "")),
                "phone": (kyc.verified_phone if kyc and kyc.verified_phone else (u.phone if u else "")),
                "email": (kyc.verified_email if kyc and kyc.verified_email else (u.email if u else "")),
                "card_code": get_card_code(db, uid),
                "card_status": kyc.status if kyc else "None",
                "brand": data.get("brand", ""),
                "model_number": data.get("model_number", ""),
                "cpu": data.get("cpu", ""),
                "details": data.get("details", ""),
                "status": data.get("status", "Pending"),
                "edited": bool(data.get("edited", False)),
                "created_at": data.get("created_at", ""),
                "updated_at": data.get("updated_at", ""),
            })
        out.sort(key=lambda x: x.get("updated_at") or "", reverse=True)
        return jsonify(out)
    finally:
        db.close()


@app.post("/api/admin/remote-requests/<int:user_id>/status")
@require_admin
def admin_update_remote_request_status(user_id: int):
    d = request.get_json(silent=True) or {}
    new_status = str(d.get("status", "")).strip()
    if new_status not in ("Pending", "Approved", "Done", "Not Available"):
        return jsonify({"error": "Invalid status"}), 400
    db = SessionLocal()
    try:
        existing = get_remote_unlock_request(db, user_id)
        if not existing:
            return jsonify({"error": "Remote request not found"}), 404
        now_iso = iso_utc(datetime.now(timezone.utc))
        already_done = (existing.get("status") == "Done" and existing.get("history_logged_at"))
        already_no = (existing.get("status") == "Not Available" and existing.get("result_logged_at"))
        existing["status"] = new_status
        existing["updated_at"] = now_iso
        if new_status == "Done" and not already_done:
            entry_id = uuid.uuid4().hex[:10]
            hist_entry = {
                "id": entry_id,
                "brand": existing.get("brand", ""),
                "model_number": existing.get("model_number", ""),
                "cpu": existing.get("cpu", ""),
                "details": existing.get("details", ""),
                "completed_at": now_iso,
            }
            append_remote_unlock_history(db, user_id, hist_entry)
            append_remote_unlock_result_24h(db, user_id, {
                "id": entry_id,
                "brand": existing.get("brand", ""),
                "model_number": existing.get("model_number", ""),
                "cpu": existing.get("cpu", ""),
                "details": existing.get("details", ""),
                "status": "Done",
                "updated_at": now_iso,
            })
            existing["history_logged_at"] = now_iso
            existing["result_logged_at"] = now_iso
        elif new_status == "Not Available" and not already_no:
            # Show red "Not Available" box in customer app for 24h; DO NOT save to permanent unlock history
            append_remote_unlock_result_24h(db, user_id, {
                "id": uuid.uuid4().hex[:10],
                "brand": existing.get("brand", ""),
                "model_number": existing.get("model_number", ""),
                "cpu": existing.get("cpu", ""),
                "details": existing.get("details", ""),
                "status": "Not Available",
                "updated_at": now_iso,
            })
            existing["result_logged_at"] = now_iso
        elif new_status in ("Pending", "Approved"):
            existing.pop("history_logged_at", None)
            existing.pop("result_logged_at", None)
        set_app_setting(db, f"{REMOTE_UNLOCK_PREFIX}{user_id}", json.dumps(existing, ensure_ascii=False))
        db.commit()
        return jsonify({"ok": True, "request": existing})
    finally:
        db.close()


@app.delete("/api/admin/remote-history/<int:user_id>/<entry_id>")
@require_admin
def admin_delete_remote_history_entry(user_id: int, entry_id: str):
    db = SessionLocal()
    try:
        hist = get_remote_unlock_history(db, user_id)
        new_hist = [h for h in hist if str(h.get("id", "")) != str(entry_id)]
        if len(new_hist) == len(hist):
            return jsonify({"error": "History entry not found"}), 404
        set_app_setting(db, f"{REMOTE_UNLOCK_HISTORY_PREFIX}{user_id}", json.dumps(new_hist, ensure_ascii=False))
        db.commit()
        return jsonify({"ok": True, "total_unlocked": len(new_hist)})
    finally:
        db.close()



# ---------------------------------------------------------------------------
# USB / CPU Drivers (Managed by Admin Panel, fetched live by AXO STORE)
# ---------------------------------------------------------------------------
DRIVERS_SETTING_KEY = "cpu_drivers_list"


def load_cpu_drivers(db) -> list:
    raw = get_app_setting(db, DRIVERS_SETTING_KEY, "[]")
    try:
        data = json.loads(raw) if raw else []
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_cpu_drivers(db, items: list) -> None:
    set_app_setting(db, DRIVERS_SETTING_KEY, json.dumps(items, ensure_ascii=False))


@app.get("/api/drivers")
def list_public_drivers():
    db = SessionLocal()
    try:
        return jsonify(load_cpu_drivers(db))
    finally:
        db.close()


@app.get("/api/admin/drivers")
@require_admin
def admin_list_drivers():
    db = SessionLocal()
    try:
        return jsonify(load_cpu_drivers(db))
    finally:
        db.close()


@app.post("/api/admin/drivers")
@require_admin
def admin_add_driver():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()[:120]
    cpu_type = (data.get("cpu_type") or "Other").strip()[:60]
    url = (data.get("url") or "").strip()[:500]
    note = (data.get("note") or "").strip()[:200]
    if not name:
        return jsonify({"error": "Driver name is required"}), 400
    if not url.startswith("https://"):
        return jsonify({"error": "Download URL must start with https://"}), 400

    db = SessionLocal()
    try:
        items = load_cpu_drivers(db)
        entry = {
            "id": uuid.uuid4().hex[:10],
            "name": name,
            "cpu_type": cpu_type,
            "url": url,
            "note": note,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        items.insert(0, entry)
        save_cpu_drivers(db, items)
        db.commit()
        return jsonify({"ok": True, "driver": entry, "drivers": items}), 201
    finally:
        db.close()


@app.delete("/api/admin/drivers/<driver_id>")
@require_admin
def admin_delete_driver(driver_id: str):
    db = SessionLocal()
    try:
        items = load_cpu_drivers(db)
        new_items = [x for x in items if str(x.get("id", "")) != str(driver_id)]
        if len(new_items) == len(items):
            return jsonify({"error": "Driver not found"}), 404
        save_cpu_drivers(db, new_items)
        db.commit()
        return jsonify({"ok": True, "drivers": new_items})
    finally:
        db.close()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))