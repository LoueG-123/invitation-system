import base64
import os
import re
import secrets
from datetime import datetime, timedelta
from functools import wraps

import requests
from authlib.integrations.flask_client import OAuth
from flask import (Flask, Response, abort, flash, redirect, render_template,
                   request, send_from_directory, url_for)
from flask_login import (LoginManager, UserMixin, current_user, login_required,
                         login_user, logout_user)
from flask_sqlalchemy import SQLAlchemy
from markupsafe import escape
from PIL import Image, ImageOps, UnidentifiedImageError
from sqlalchemy import inspect, text
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# Set a strong, fixed SECRET_KEY in your environment so restarts don't invalidate logins
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-me-in-production")

# Persistent storage paths (set PERSISTENT_DIR on your host if using a mounted volume)
PERSISTENT_DIR = os.environ.get("PERSISTENT_DIR", app.instance_path).strip()
os.makedirs(PERSISTENT_DIR, exist_ok=True)
DB_PATH = os.path.join(PERSISTENT_DIR, "invitations.db")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + DB_PATH.replace("\\", "/")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # uploads up to 5 MB

# Keep users logged in across browser closes and restarts
app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=30)
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Enable Secure cookies when served over HTTPS (set HTTPS_ENABLED=1 in production)
USE_HTTPS = os.environ.get("HTTPS_ENABLED", "").strip().lower() in ("1", "true", "yes")
if USE_HTTPS:
    app.config["PREFERRED_URL_SCHEME"] = "https"
    app.config["SESSION_COOKIE_SECURE"] = True
    app.config["REMEMBER_COOKIE_SECURE"] = True
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

UPLOAD_DIR = os.path.join(PERSISTENT_DIR, "uploads")  # not a public folder
os.makedirs(UPLOAD_DIR, exist_ok=True)
Image.MAX_IMAGE_PIXELS = 25_000_000  # refuse absurdly large images

RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
MAIL_FROM = os.environ.get("MAIL_FROM", "").strip()

TEXTBEE_API_KEY = os.environ.get("TEXTBEE_API_KEY", "").strip()
TEXTBEE_DEVICE_ID = (
    os.environ.get("TEXTBEE_DEVICE_ID", "").strip() or "6b08686796bbd64a709efc25"
)
TEXTBEE_SIM_SLOT = os.environ.get("TEXTBEE_SIM_SLOT", "").strip()  # "0" = SIM 1, "1" = SIM 2
TEXTBEE_BASE_URL = "https://api.textbee.dev/api/v1"
TEXTBEE_BILLING_URL = os.environ.get("TEXTBEE_BILLING_URL", "https://textbee.dev/pricing").strip()


def _env_positive_int(name, default):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 0 else default
    except ValueError:
        return default


TEXTBEE_MONTHLY_LIMIT = _env_positive_int("TEXTBEE_MONTHLY_LIMIT", 300)
TEXTBEE_DAILY_LIMIT = _env_positive_int("TEXTBEE_DAILY_LIMIT", 50)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"


@app.context_processor
def inject_pending_approvals():
    if current_user.is_authenticated and getattr(current_user, "role", None) == "admin":
        count = User.query.filter_by(role="editor", approved=False).count()
    else:
        count = 0
    return {"pending_approvals_count": count}


# Google sign-in (for editors)
oauth = OAuth(app)
google = oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID"),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)


# ---------- Models ----------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(255))  # empty for Google editors
    role = db.Column(db.String(10), nullable=False)  # "admin" or "editor"
    email = db.Column(db.String(150), unique=True)  # filled from Google
    name = db.Column(db.String(100))
    approved = db.Column(db.Boolean, nullable=False, default=False)
    # profile information (filled in by the editor)
    full_name = db.Column(db.String(150))
    phone = db.Column(db.String(30))
    position = db.Column(db.String(100))  # position or occupation
    birthdate = db.Column(db.Date)
    picture_url = db.Column(db.String(500))  # photo from the Google account
    photo_filename = db.Column(db.String(100))  # photo the user uploaded (wins over Google)
    card_uid = db.Column(db.String(32), unique=True, nullable=True)  # RFID card UID

    @property
    def display_name(self):
        return self.full_name or self.name or self.username

    @property
    def is_active(self):
        # Flask-Login refuses to log in users that are not active
        return self.approved


class Invitation(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    event_date = db.Column(db.DateTime, nullable=False)
    venue = db.Column(db.String(150), nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("user.id"))
    attachment_filename = db.Column(db.String(120))
    attachment_original_name = db.Column(db.String(255))
    recipients = db.relationship("Recipient", backref="invitation",
                                 cascade="all, delete-orphan")


class Recipient(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    invitation_id = db.Column(db.Integer, db.ForeignKey("invitation.id"), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), nullable=True)
    phone = db.Column(db.String(30))
    token = db.Column(db.String(64), unique=True, nullable=False)
    status = db.Column(db.String(10), default="pending")
    sent_at = db.Column(db.DateTime)
    sms_sent_at = db.Column(db.DateTime)
    viewed_at = db.Column(db.DateTime)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ---------- Helpers ----------
def roles_required(*roles):
    """Server-side role check. Hiding buttons in HTML is not enough."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role not in roles:
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator


def parse_form_date(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M")


def normalize_card_uid(raw_uid):
    cleaned = re.sub(r"[^0-9A-Za-z]", "", (raw_uid or "").strip()).upper()
    return cleaned[:32]


def normalize_ph_phone(raw_phone):
    """Normalize PH mobile numbers (09XXXXXXXXX / 639XXXXXXXXX) to +639XXXXXXXXX."""
    cleaned = re.sub(r"[\s\-().]", "", (raw_phone or "").strip())
    if not cleaned:
        return ""
    if cleaned.startswith("09") and len(cleaned) == 11:
        return "+63" + cleaned[1:]
    if cleaned.startswith("63") and len(cleaned) == 12:
        return "+" + cleaned
    return cleaned


def is_valid_phone(normalized_phone):
    return bool(re.fullmatch(r"\+[0-9]{10,15}", normalized_phone or ""))


def save_uploaded_photo(file_storage):
    """Checks that the upload is really an image, makes it a 400x400 JPEG with a
    random name and returns that name. Raises ValueError with a message for the user."""
    try:
        img = Image.open(file_storage.stream)
        if img.format not in ("JPEG", "PNG"):
            raise ValueError("Please upload a JPG or PNG image.")
        img = ImageOps.exif_transpose(img).convert("RGB")
        img = ImageOps.fit(img, (400, 400))
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        raise ValueError("That file is not a valid image.")
    name = secrets.token_hex(16) + ".jpg"
    img.save(os.path.join(UPLOAD_DIR, name), "JPEG", quality=85)
    return name


def delete_photo_file(name):
    if name:
        try:
            os.remove(os.path.join(UPLOAD_DIR, name))
        except OSError:
            pass


def detect_attachment_kind(file_storage):
    """Returns ('pdf', 'application', 'pdf'), ('jpg', 'image', 'jpeg'),
    or ('png', 'image', 'png'); otherwise raises ValueError."""
    stream = file_storage.stream
    pos = stream.tell()
    stream.seek(0)
    header = stream.read(8)
    stream.seek(pos)

    if header.startswith(b"%PDF-"):
        return ("pdf", "application", "pdf")

    try:
        with Image.open(stream) as img:
            fmt = img.format
            img.verify()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        raise ValueError("Unsupported file. Please upload a PDF, PNG, or JPG.")
    finally:
        stream.seek(pos)

    if fmt == "JPEG":
        return ("jpg", "image", "jpeg")
    if fmt == "PNG":
        return ("png", "image", "png")
    raise ValueError("Unsupported file. Please upload a PDF, PNG, or JPG.")


def save_invitation_attachment(file_storage):
    """Saves an optional PDF, PNG, or JPG to UPLOAD_DIR with a random filename.
    Returns (stored_filename, original_name)."""
    ext, _, _ = detect_attachment_kind(file_storage)
    raw_name = os.path.basename((file_storage.filename or "").strip()) or f"attachment.{ext}"
    stored_name = f"{secrets.token_hex(16)}.{ext}"
    dest_path = os.path.join(UPLOAD_DIR, stored_name)

    file_storage.stream.seek(0)
    with open(dest_path, "wb") as out:
        out.write(file_storage.stream.read())

    return stored_name, raw_name


def can_access(inv):
    """Admin sees everything. An editor only sees invitations sent to their own email."""
    if current_user.role == "admin":
        return True
    if not current_user.email:
        return False
    return any((r.email or "").lower() == current_user.email.lower() for r in inv.recipients)


def get_sms_quota_status():
    """Returns SMS usage counts and a warning flag using configured monthly/daily limits."""
    now = datetime.now()
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    sent_this_month = Recipient.query.filter(
        Recipient.sms_sent_at.isnot(None),
        Recipient.sms_sent_at >= month_start,
    ).count()
    sent_today = Recipient.query.filter(
        Recipient.sms_sent_at.isnot(None),
        Recipient.sms_sent_at >= day_start,
    ).count()

    month_remaining = max(0, TEXTBEE_MONTHLY_LIMIT - sent_this_month)
    day_remaining = max(0, TEXTBEE_DAILY_LIMIT - sent_today)
    is_low = (month_remaining <= 50) or (day_remaining <= 10)

    return {
        "sent_this_month": sent_this_month,
        "sent_today": sent_today,
        "month_limit": TEXTBEE_MONTHLY_LIMIT,
        "day_limit": TEXTBEE_DAILY_LIMIT,
        "month_remaining": month_remaining,
        "day_remaining": day_remaining,
        "is_low": is_low,
        "billing_url": TEXTBEE_BILLING_URL,
    }


def looks_like_sms_quota_error(err_text):
    lowered = (err_text or "").lower()
    return any(word in lowered for word in ("limit", "quota", "credit", "exceed", "plan", "429"))


def send_invitation_email(inv, r):
    if not r.email:
        raise ValueError("No email address saved for this guest.")

    link = url_for("public_invitation", token=r.token, _external=True)
    body = (
        f"Hello {r.name},\n\n{inv.message}\n\n"
        f"Event: {inv.title}\n"
        f"When: {inv.event_date:%B %d, %Y %I:%M %p}\n"
        f"Where: {inv.venue}\n"
        f"View invitation: {link}\n"
    )
    if inv.attachment_original_name:
        body += f"Attachment: {inv.attachment_original_name}\n"

    if not RESEND_API_KEY or not MAIL_FROM:
        print(f"[RESEND SKIPPED] Set RESEND_API_KEY and MAIL_FROM in Railway Variables. Target: {r.email}")
        print(f"\n--- EMAIL to {r.email} ---\n{body}")
        if inv.attachment_filename:
            print(f"[Attachment: {inv.attachment_original_name} -> {inv.attachment_filename}]")
        return

    payload = {
        "from": MAIL_FROM,
        "to": [r.email],
        "subject": f"You're invited: {inv.title}",
        "text": body,
    }

    if inv.attachment_filename:
        attach_path = os.path.join(UPLOAD_DIR, inv.attachment_filename)
        if os.path.isfile(attach_path):
            with open(attach_path, "rb") as f:
                encoded = base64.b64encode(f.read()).decode("ascii")
            payload["attachments"] = [{
                "filename": inv.attachment_original_name or inv.attachment_filename,
                "content": encoded,
            }]

    resp = requests.post(
        "https://api.resend.com/emails",
        headers={
            "Authorization": f"Bearer {RESEND_API_KEY}",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=20,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"Resend HTTP {resp.status_code}: {resp.text}")


def send_invitation_sms(inv, r):
    phone = normalize_ph_phone(r.phone)
    if not phone:
        raise ValueError("No phone number saved for this guest.")
    if not is_valid_phone(phone):
        raise ValueError(f"Invalid phone number: {r.phone}")

    link = url_for("public_invitation", token=r.token, _external=True)
    body = (
        f"Hi {r.name}, you're invited to {inv.title} "
        f"on {inv.event_date:%b %d, %Y at %I:%M %p} at {inv.venue}. "
        f"{inv.message} Details: {link}"
    )

    if not TEXTBEE_API_KEY:  # dev mode: print instead of sending
        print(f"\n--- SMS to {phone} ---\n{body}")
        return

    payload = {
        "deviceId": TEXTBEE_DEVICE_ID,
        "recipients": [phone],
        "message": body,
    }
    if TEXTBEE_SIM_SLOT in ("0", "1"):
        payload["simSlotIndex"] = int(TEXTBEE_SIM_SLOT)

    resp = requests.post(
        f"{TEXTBEE_BASE_URL}/gateway/send-sms",
        headers={
            "x-api-key": TEXTBEE_API_KEY,
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=20,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"TextBee HTTP {resp.status_code}: {resp.text}")


# ---------- Auth ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = User.query.filter_by(username=request.form["username"].strip()).first()
        if (user and user.password_hash
                and check_password_hash(user.password_hash, request.form["password"])):
            if login_user(user, remember=True):
                return redirect(url_for("dashboard"))
            flash("This account is not approved yet.")
        else:
            flash("Wrong username or password.")
    return render_template("login.html")


@app.route("/login/rfid", methods=["POST"])
def login_rfid():
    payload = request.get_json(silent=True) or {}
    raw_uid = payload.get("card_uid") or request.form.get("card_uid", "")
    card_uid = normalize_card_uid(raw_uid)

    if not card_uid:
        if request.is_json:
            return {"ok": False, "error": "No RFID card UID scanned."}, 400
        flash("Please scan a valid RFID card.")
        return redirect(url_for("login"))

    user = User.query.filter_by(card_uid=card_uid).first()
    if not user:
        if request.is_json:
            return {"ok": False, "error": "Unrecognized RFID card."}, 401
        flash("RFID card is not registered to any account.")
        return redirect(url_for("login"))

    if not login_user(user, remember=True):
        if request.is_json:
            return {"ok": False, "error": "Account is not approved yet."}, 403
        flash("This account is not approved yet.")
        return redirect(url_for("login"))

    if request.is_json:
        return {"ok": True, "redirect_url": url_for("dashboard")}
    return redirect(url_for("dashboard"))


@app.route("/users/<int:user_id>/rfid", methods=["POST"])
@roles_required("admin")
def user_set_rfid(user_id):
    user = db.get_or_404(User, user_id)
    card_uid = normalize_card_uid(request.form.get("card_uid", ""))

    if not card_uid:
        user.card_uid = None
        db.session.commit()
        flash(f"Removed RFID card from {user.display_name}.")
        return redirect(request.referrer or url_for("editors"))

    existing = User.query.filter(User.card_uid == card_uid, User.id != user.id).first()
    if existing:
        flash(f"Card {card_uid} is already assigned to {existing.display_name}.")
        return redirect(request.referrer or url_for("editors"))

    user.card_uid = card_uid
    db.session.commit()
    flash(f"Assigned RFID card {card_uid} to {user.display_name}.")
    return redirect(request.referrer or url_for("editors"))


@app.route("/login/google")
def login_google():
    return google.authorize_redirect(url_for("google_callback", _external=True))


@app.route("/auth/google/callback")
def google_callback():
    try:
        token = google.authorize_access_token()
    except Exception:
        flash("Google sign-in failed. Please try again.")
        return redirect(url_for("login"))

    info = token.get("userinfo") or {}
    email = (info.get("email") or "").strip().lower()
    if not email or not info.get("email_verified"):
        flash("Google did not give a verified email address.")
        return redirect(url_for("login"))

    user = User.query.filter_by(email=email).first()
    if user is None:
        # First time: record the email for the admin. Not approved yet.
        user = User(username=email, email=email, role="editor",
                    name=info.get("name") or email, approved=False)
        db.session.add(user)
    elif info.get("name"):
        user.name = info["name"]
    picture = info.get("picture") or ""
    if picture.startswith("https://"):
        user.picture_url = picture
    db.session.commit()

    if not login_user(user, remember=True):  # blocked until the admin approves
        return render_template("pending.html", email=email)
    return redirect(url_for("dashboard"))


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ---------- Profile (each user edits their own information) ----------
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        if phone and not re.fullmatch(r"[0-9+\-\s()]{7,20}", phone):
            flash("Phone number can only contain digits, +, -, spaces and brackets.")
            return render_template("profile.html")
        birthdate = None
        raw = request.form.get("birthdate", "").strip()
        if raw:
            try:
                birthdate = datetime.strptime(raw, "%Y-%m-%d").date()
            except ValueError:
                flash("That birthdate is not valid.")
                return render_template("profile.html")
            if birthdate > datetime.now().date():
                flash("Birthdate can't be in the future.")
                return render_template("profile.html")

        new_photo = None
        photo = request.files.get("photo")
        if photo and photo.filename:
            try:
                new_photo = save_uploaded_photo(photo)
            except ValueError as e:
                flash(str(e))
                return render_template("profile.html")

        current_user.full_name = request.form.get("full_name", "").strip()
        current_user.phone = phone
        current_user.position = request.form.get("position", "").strip()
        current_user.birthdate = birthdate
        if new_photo or request.form.get("remove_photo"):
            delete_photo_file(current_user.photo_filename)
            current_user.photo_filename = new_photo  # None when removing
        db.session.commit()
        flash("Profile saved.")
        return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/avatar/<int:user_id>")
@login_required
def avatar(user_id):
    """Uploaded photo, else the Google photo, else a letter in a circle."""
    if current_user.role != "admin" and current_user.id != user_id:
        abort(404)
    user = db.get_or_404(User, user_id)
    if user.photo_filename:
        return send_from_directory(UPLOAD_DIR, user.photo_filename,
                                   mimetype="image/jpeg", max_age=86400)
    if user.picture_url:
        return redirect(user.picture_url)
    initial = escape((user.display_name or "?")[0].upper())
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
           '<rect width="100" height="100" fill="#4b5563"/>'
           '<text x="50" y="50" dy=".35em" text-anchor="middle" '
           'font-family="sans-serif" font-size="48" fill="#fff">'
           f'{initial}</text></svg>')
    return Response(svg, mimetype="image/svg+xml")


@app.errorhandler(413)
def file_too_large(e):
    flash("That file is too big. The maximum is 5 MB.")
    return redirect(request.referrer or url_for("dashboard"))


# ---------- Editors (admin approves Google sign-ins) ----------
@app.route("/editors")
@roles_required("admin")
def editors():
    users = (User.query.filter_by(role="editor")
             .order_by(User.approved, User.email).all())  # waiting ones first
    return render_template("editors.html", users=users)


@app.route("/editors/<int:user_id>/<action>", methods=["POST"])
@roles_required("admin")
def editor_action(user_id, action):
    user = db.get_or_404(User, user_id)
    if user.role != "editor":
        abort(403)
    if action == "approve":
        user.approved = True
    elif action == "block":
        user.approved = False
    elif action == "remove":
        db.session.delete(user)
    else:
        abort(404)
    db.session.commit()
    return redirect(url_for("editors"))


# ---------- Analytics (admin overview) ----------
@app.route("/analytics")
@roles_required("admin")
def analytics():
    now = datetime.now()
    invitations = Invitation.query.order_by(Invitation.event_date.desc()).all()
    recipients = Recipient.query.all()

    total_events = len(invitations)
    upcoming_events = sum(1 for inv in invitations if inv.event_date >= now)
    past_events = total_events - upcoming_events

    total_guests = len(recipients)
    email_only_count = sum(1 for r in recipients if r.email and not r.phone)
    sms_only_count = sum(1 for r in recipients if r.phone and not r.email)
    both_channels_count = sum(1 for r in recipients if r.email and r.phone)

    email_eligible = sum(1 for r in recipients if r.email)
    emails_sent = sum(1 for r in recipients if r.email and r.sent_at)
    email_rate = round((emails_sent / email_eligible) * 100) if email_eligible else 0

    sms_eligible = sum(1 for r in recipients if r.phone)
    sms_sent = sum(1 for r in recipients if r.phone and r.sms_sent_at)
    sms_rate = round((sms_sent / sms_eligible) * 100) if sms_eligible else 0

    link_views = sum(1 for r in recipients if r.viewed_at)
    view_rate = round((link_views / total_guests) * 100) if total_guests else 0

    approved_editors = User.query.filter_by(role="editor", approved=True).count()
    pending_editors = User.query.filter_by(role="editor", approved=False).count()

    event_stats = []
    for inv in invitations:
        recs = inv.recipients
        g_total = len(recs)
        e_elig = sum(1 for r in recs if r.email)
        e_sent = sum(1 for r in recs if r.email and r.sent_at)
        s_elig = sum(1 for r in recs if r.phone)
        s_sent = sum(1 for r in recs if r.phone and r.sms_sent_at)
        views = sum(1 for r in recs if r.viewed_at)
        reached = sum(1 for r in recs if r.sent_at or r.sms_sent_at)
        reach_pct = round((reached / g_total) * 100) if g_total else 0

        event_stats.append({
            "inv": inv,
            "is_upcoming": inv.event_date >= now,
            "total": g_total,
            "email_eligible": e_elig,
            "emails_sent": e_sent,
            "sms_eligible": s_elig,
            "sms_sent": s_sent,
            "views": views,
            "reach_pct": reach_pct,
        })

    return render_template(
        "analytics.html",
        total_events=total_events,
        upcoming_events=upcoming_events,
        past_events=past_events,
        total_guests=total_guests,
        email_only_count=email_only_count,
        sms_only_count=sms_only_count,
        both_channels_count=both_channels_count,
        email_eligible=email_eligible,
        emails_sent=emails_sent,
        email_rate=email_rate,
        sms_eligible=sms_eligible,
        sms_sent=sms_sent,
        sms_rate=sms_rate,
        link_views=link_views,
        view_rate=view_rate,
        approved_editors=approved_editors,
        pending_editors=pending_editors,
        event_stats=event_stats,
    )


# ---------- Invitations ----------
@app.route("/")
@login_required
def dashboard():
    query = Invitation.query.order_by(Invitation.event_date)
    if current_user.role != "admin":
        if not current_user.email:
            return render_template("dashboard.html", invitations=[])
        query = query.filter(Invitation.recipients.any(Recipient.email == current_user.email))
    invitations = query.all()
    return render_template("dashboard.html", invitations=invitations)


@app.route("/invitations/new", methods=["GET", "POST"])
@roles_required("admin")
def invitation_new():
    if request.method == "POST":
        attachment_file = request.files.get("attachment")
        stored_name = None
        original_name = None

        if attachment_file and attachment_file.filename:
            try:
                stored_name, original_name = save_invitation_attachment(attachment_file)
            except ValueError as e:
                flash(str(e))
                return render_template("form.html", inv=None)

        inv = Invitation(
            title=request.form["title"].strip(),
            message=request.form["message"].strip(),
            event_date=parse_form_date(request.form["event_date"]),
            venue=request.form["venue"].strip(),
            created_by=current_user.id,
            attachment_filename=stored_name,
            attachment_original_name=original_name,
        )
        db.session.add(inv)
        db.session.commit()
        return redirect(url_for("invitation_view", inv_id=inv.id))
    return render_template("form.html", inv=None)


@app.route("/invitations/<int:inv_id>")
@login_required
def invitation_view(inv_id):
    inv = db.get_or_404(Invitation, inv_id)

    if not can_access(inv):
        abort(404)

    existing = {(r.email or "").lower() for r in inv.recipients if r.email}

    editors = [
        u for u in User.query.filter_by(role="editor", approved=True).all()
        if u.email and u.email.lower() not in existing
    ]

    return render_template(
        "invitation.html",
        inv=inv,
        editors=editors,
        sms_quota=get_sms_quota_status(),
    )


@app.route("/invitations/<int:inv_id>/attachment")
def invitation_attachment(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    if not inv.attachment_filename:
        abort(404)

    token = request.args.get("token", "").strip()
    guest_ok = bool(token and Recipient.query.filter_by(invitation_id=inv.id, token=token).first())
    staff_ok = current_user.is_authenticated and can_access(inv)

    if not guest_ok and not staff_ok:
        abort(403)

    ext = inv.attachment_filename.rsplit(".", 1)[-1].lower()
    mimetype = {
        "pdf": "application/pdf",
        "png": "image/png",
        "jpg": "image/jpeg",
    }.get(ext, "application/octet-stream")

    return send_from_directory(
        UPLOAD_DIR,
        inv.attachment_filename,
        mimetype=mimetype,
        download_name=inv.attachment_original_name or f"attachment.{ext}",
    )


@app.route("/invitations/<int:inv_id>/remove-mine", methods=["POST"])
@roles_required("editor")
def invitation_remove_mine(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    if not can_access(inv):
        abort(404)
    rec = Recipient.query.filter_by(invitation_id=inv.id, email=current_user.email).first()
    if rec:
        db.session.delete(rec)
        db.session.commit()
        flash("Removed invitation from your list.")
    return redirect(url_for("dashboard"))


# ---------- Public invitation for guests ----------
@app.route("/invite/<token>")
def public_invitation(token):
    recipient = Recipient.query.filter_by(token=token).first_or_404()
    if recipient.viewed_at is None:
        recipient.viewed_at = datetime.now()
        db.session.commit()

    inv = recipient.invitation

    return render_template(
        "public_invitation.html",
        inv=inv,
        recipient=recipient
    )


@app.route("/invitations/<int:inv_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "editor")
def invitation_edit(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    if not can_access(inv):
        abort(404)
    if request.method == "POST":
        attachment_file = request.files.get("attachment")
        new_stored = None
        new_original = None

        if attachment_file and attachment_file.filename:
            try:
                new_stored, new_original = save_invitation_attachment(attachment_file)
            except ValueError as e:
                flash(str(e))
                return render_template("form.html", inv=inv)

        inv.title = request.form["title"].strip()
        inv.message = request.form["message"].strip()
        inv.event_date = parse_form_date(request.form["event_date"])
        inv.venue = request.form["venue"].strip()

        if new_stored:
            delete_photo_file(inv.attachment_filename)
            inv.attachment_filename = new_stored
            inv.attachment_original_name = new_original
        elif request.form.get("remove_attachment"):
            delete_photo_file(inv.attachment_filename)
            inv.attachment_filename = None
            inv.attachment_original_name = None

        db.session.commit()
        flash("Invitation updated.")
        return redirect(url_for("invitation_view", inv_id=inv.id))
    return render_template("form.html", inv=inv)


@app.route("/invitations/<int:inv_id>/delete", methods=["POST"])
@roles_required("admin")
def invitation_delete(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    delete_photo_file(inv.attachment_filename)
    db.session.delete(inv)
    db.session.commit()
    return redirect(url_for("dashboard"))


@app.route("/invitations/<int:inv_id>/recipients", methods=["POST"])
@roles_required("admin")
def recipient_add(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    name = request.form["name"].strip()
    email = request.form.get("email", "").strip().lower()
    phone = normalize_ph_phone(request.form.get("phone", ""))

    has_email = bool(email)
    has_phone = bool(phone)

    if not name:
        flash("Guest name is required.")
    elif not has_email and not has_phone:
        flash("Enter at least an email address or a mobile number.")
    elif has_email and ("@" not in email or "." not in email.split("@")[-1]):
        flash("That email address doesn't look valid.")
    elif has_phone and not is_valid_phone(phone):
        flash("Enter a valid mobile number (e.g., 09171234567 or +639171234567).")
    elif has_email and any((r.email or "").lower() == email for r in inv.recipients):
        flash("That email is already on the list.")
    elif has_phone and any(normalize_ph_phone(r.phone) == phone for r in inv.recipients if r.phone):
        flash("That mobile number is already on the list.")
    else:
        db.session.add(Recipient(
            invitation_id=inv.id,
            name=name,
            email=email or None,
            phone=phone or None,
            token=secrets.token_urlsafe(32),
        ))
        db.session.commit()
        flash("Recipient added.")
    return redirect(url_for("invitation_view", inv_id=inv.id))


@app.route("/invitations/<int:inv_id>/recipients/editors", methods=["POST"])
@roles_required("admin")
def recipients_from_editors(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    existing = {(r.email or "").lower() for r in inv.recipients if r.email}
    ids = [int(i) for i in request.form.getlist("editor_ids") if i.isdigit()]
    added = 0
    for u in User.query.filter(User.id.in_(ids), User.role == "editor",
                               User.approved.is_(True)).all():
        if u.email and u.email.lower() not in existing:
            db.session.add(Recipient(invitation_id=inv.id, name=u.display_name,
                                     email=u.email, token=secrets.token_urlsafe(32)))
            added += 1
    db.session.commit()
    flash(f"Added {added} recipient(s) from editors.")
    return redirect(url_for("invitation_view", inv_id=inv.id))


@app.route("/invitations/<int:inv_id>/send", methods=["POST"])
@roles_required("admin")
def invitation_send(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    sent = 0
    for r in inv.recipients:
        if r.email and r.sent_at is None:
            try:
                send_invitation_email(inv, r)
                r.sent_at = datetime.now()
                sent += 1
            except Exception as e:
                print(f"[EMAIL ERROR] {r.email}: {e}")
                flash(f"Failed for {r.email}: {e}")
    db.session.commit()
    flash(f"Sent {sent} invitation(s).")
    return redirect(url_for("invitation_view", inv_id=inv.id))


@app.route("/invitations/<int:inv_id>/send-sms", methods=["POST"])
@roles_required("admin")
def invitation_send_sms(inv_id):
    inv = db.get_or_404(Invitation, inv_id)
    sent = 0
    quota_hit = False
    for r in inv.recipients:
        if r.sms_sent_at is None and r.phone:
            try:
                send_invitation_sms(inv, r)
                r.sms_sent_at = datetime.now()
                sent += 1
            except Exception as e:
                err_msg = str(e)
                if looks_like_sms_quota_error(err_msg):
                    quota_hit = True
                flash(f"SMS failed for {r.name} ({r.phone}): {err_msg}")
    db.session.commit()
    if quota_hit:
        flash(f"SMS limit/credit may be low—visit {TEXTBEE_BILLING_URL} to buy credits or upgrade.")
    flash(f"Sent {sent} SMS invitation(s).")
    return redirect(url_for("invitation_view", inv_id=inv.id))


# ---------- CLI: create the admin account ----------
@app.cli.command("create-user")
def create_user():
    import click
    username = click.prompt("Username")
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    role = click.prompt("Role", type=click.Choice(["admin", "editor"]))
    db.session.add(User(username=username, role=role, approved=True,
                        password_hash=generate_password_hash(password)))
    db.session.commit()
    print(f"Created {role}: {username}")


def ensure_columns(table_name, columns_map):
    """Adds missing columns to an existing SQLite table without losing data."""
    existing = {c["name"] for c in inspect(db.engine).get_columns(table_name)}
    for column, sql_type in columns_map.items():
        if column not in existing:
            db.session.execute(text(f'ALTER TABLE "{table_name}" ADD COLUMN {column} {sql_type}'))
    db.session.commit()


def ensure_recipient_email_nullable():
    """Rebuilds the recipient table if email still has a NOT NULL constraint in SQLite."""
    cols = inspect(db.engine).get_columns("recipient")
    email_col = next((c for c in cols if c["name"] == "email"), None)
    if not email_col or email_col.get("nullable", True):
        return

    db.session.execute(text("PRAGMA foreign_keys=OFF"))
    db.session.execute(text("""
        CREATE TABLE recipient_new (
            id INTEGER NOT NULL PRIMARY KEY,
            invitation_id INTEGER NOT NULL REFERENCES invitation (id),
            name VARCHAR(100) NOT NULL,
            email VARCHAR(150),
            phone VARCHAR(30),
            token VARCHAR(64) NOT NULL UNIQUE,
            status VARCHAR(10),
            sent_at DATETIME,
            sms_sent_at DATETIME,
            viewed_at DATETIME
        )
    """))
    db.session.execute(text("""
        INSERT INTO recipient_new (
            id, invitation_id, name, email, phone, token, status, sent_at, sms_sent_at, viewed_at
        )
        SELECT
            id, invitation_id, name,
            NULLIF(TRIM(email), ''),
            phone, token, status, sent_at, sms_sent_at, NULL
        FROM recipient
    """))
    db.session.execute(text("DROP TABLE recipient"))
    db.session.execute(text("ALTER TABLE recipient_new RENAME TO recipient"))
    db.session.execute(text("PRAGMA foreign_keys=ON"))
    db.session.commit()


def ensure_user_columns():
    """Adds the new profile, recipient, invitation, and RFID columns without losing data."""
    ensure_columns("user", {
        "full_name": "VARCHAR(150)",
        "phone": "VARCHAR(30)",
        "position": "VARCHAR(100)",
        "birthdate": "DATE",
        "picture_url": "VARCHAR(500)",
        "photo_filename": "VARCHAR(100)",
        "card_uid": "VARCHAR(32)",
    })
    ensure_columns("recipient", {
        "phone": "VARCHAR(30)",
        "sms_sent_at": "DATETIME",
        "viewed_at": "DATETIME",
    })
    ensure_columns("invitation", {
        "attachment_filename": "VARCHAR(120)",
        "attachment_original_name": "VARCHAR(255)",
    })
    ensure_recipient_email_nullable()


with app.app_context():
    db.create_all()
    ensure_user_columns()

if __name__ == "__main__":
    app.run(debug=True)
