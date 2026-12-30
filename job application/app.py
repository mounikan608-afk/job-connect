
import os
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, render_template_string, request, redirect,
    url_for, flash, session, abort
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# Twilio is required for real SMS OTP:
# pip install twilio
try:
    from twilio.rest import Client
except ImportError:
    Client = None

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "change-this-secret-key-before-deployment"
)

database_url = os.environ.get("DATABASE_URL", "sqlite:///jobconnect.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

db = SQLAlchemy(app)


# ---------------- DATABASE MODELS ----------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    company = db.Column(db.String(150))
    phone = db.Column(db.String(30))
    phone_verified = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Job(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    company = db.Column(db.String(150), nullable=False)
    location = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(100))
    job_type = db.Column(db.String(50))
    salary = db.Column(db.String(100))
    description = db.Column(db.Text, nullable=False)
    requirements = db.Column(db.Text)
    logo = db.Column(db.String(255))
    employer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    employer = db.relationship("User", backref="posted_jobs")


class Application(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey("job.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    resume = db.Column(db.String(255))
    cover_letter = db.Column(db.Text)
    status = db.Column(db.String(30), default="Pending")
    applied_at = db.Column(db.DateTime, default=datetime.utcnow)
    job = db.relationship("Job", backref="applications")
    applicant = db.relationship("User", backref="applications")
    __table_args__ = (
        db.UniqueConstraint("job_id", "user_id", name="unique_application"),
    )


class SavedJob(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey("job.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    job = db.relationship("Job", backref="saved_by")
    __table_args__ = (
        db.UniqueConstraint("job_id", "user_id", name="unique_saved_job"),
    )


# ---------------- OTP CONFIGURATION ----------------

def twilio_client():
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()

    if not sid or not token:
        return None

    if Client is None:
        raise RuntimeError("Twilio package missing. Run: pip install twilio")

    return Client(sid, token)


def send_phone_otp(phone):
    """Send a real SMS OTP using Twilio Verify."""
    service_sid = os.environ.get("TWILIO_VERIFY_SERVICE_SID", "").strip()
    client = twilio_client()

    if not client or not service_sid:
        raise RuntimeError(
            "SMS OTP is not configured. Set TWILIO_ACCOUNT_SID, "
            "TWILIO_AUTH_TOKEN and TWILIO_VERIFY_SERVICE_SID."
        )

    verification = client.verify.v2.services(service_sid).verifications.create(
        to=phone, channel="sms"
    )

    return verification.status


def check_phone_otp(phone, code):
    service_sid = os.environ.get("TWILIO_VERIFY_SERVICE_SID", "").strip()
    client = twilio_client()

    if not client or not service_sid:
        raise RuntimeError(
            "SMS OTP is not configured. Set the three Twilio environment variables."
        )

    result = client.verify.v2.services(service_sid).verification_checks.create(
        to=phone, code=code
    )

    return result.status == "approved"


# ---------------- HELPERS ----------------

def allowed_file(filename, extensions=None):
    extensions = extensions or {"pdf"}
    return "." in filename and filename.rsplit(".", 1)[1].lower() in extensions


def save_upload(file, extensions=None):
    if not file or not file.filename:
        return None

    if not allowed_file(file.filename, extensions):
        raise ValueError("Invalid file type.")

    original_name = secure_filename(file.filename)
    filename = f"{uuid.uuid4().hex}_{original_name}"

    file.save(os.path.join(UPLOAD_FOLDER, filename))

    return filename


def current_user():
    user_id = session.get("user_id")
    return db.session.get(User, user_id) if user_id else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


def role_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()

            if not user:
                flash("Please login first.", "warning")
                return redirect(url_for("login"))

            if user.role != role:
                abort(403)

            return view(*args, **kwargs)

        return wrapped

    return decorator


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()

        if not user or user.role != "admin":
            abort(403)

        return view(*args, **kwargs)

    return wrapped


@app.context_processor
def inject_user():
    return {"logged_user": current_user()}


# ---------------- HOME ----------------

@app.route("/")
def home():
    latest_jobs = Job.query.order_by(Job.created_at.desc()).limit(6).all()

    return render_template(
        "home.html",
        jobs=latest_jobs,
        total_jobs=Job.query.count(),
        total_companies=db.session.query(Job.company).distinct().count(),
        total_seekers=User.query.filter_by(role="seeker").count()
    )


# ---------------- REGISTRATION + OTP ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "").strip().lower()
        company = request.form.get("company", "").strip()
        phone = request.form.get("phone", "").strip()

        if not all([name, email, password, phone]):
            flash(
                "Name, email, password and phone number are required.",
                "danger"
            )
            return redirect(url_for("register"))

        if role not in ("seeker", "employer"):
            flash("Please select a valid account type.", "danger")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect(url_for("register"))

        if User.query.filter_by(email=email).first():
            flash("Email already registered. Please login.", "warning")
            return redirect(url_for("login"))

        if role == "employer" and not company:
            flash("Company name is required for employers.", "danger")
            return redirect(url_for("register"))

        # Twilio expects international format, e.g. +919876543210.
        if not phone.startswith("+") or not phone[1:].isdigit():
            flash(
                "Enter phone number with country code, e.g. +919876543210.",
                "danger"
            )
            return redirect(url_for("register"))

        session["pending_registration"] = {
            "name": name,
            "email": email,
            "password_hash": generate_password_hash(password),
            "role": role,
            "company": company if role == "employer" else None,
            "phone": phone
        }

        try:
            send_phone_otp(phone)

        except Exception as error:
            session.pop("pending_registration", None)
            app.logger.exception("OTP sending failed")

            flash(
                f"Could not send OTP. Check Twilio configuration. {error}",
                "danger"
            )

            return redirect(url_for("register"))

        flash(
            "OTP sent to your phone. Enter it to complete registration.",
            "success"
        )

        return redirect(url_for("verify_otp"))

    return render_template("register.html")


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    pending = session.get("pending_registration")

    if not pending:
        flash("Please start registration first.", "warning")
        return redirect(url_for("register"))

    if request.method == "POST":
        code = request.form.get("otp", "").strip()

        if not code or not code.isdigit() or len(code) != 6:
            flash("Enter the 6-digit OTP.", "danger")
            return redirect(url_for("verify_otp"))

        try:
            approved = check_phone_otp(pending["phone"], code)

        except Exception as error:
            app.logger.exception("OTP verification failed")
            flash(f"OTP verification failed. {error}", "danger")
            return redirect(url_for("verify_otp"))

        if not approved:
            flash("Incorrect or expired OTP. Please try again.", "danger")
            return redirect(url_for("verify_otp"))

        if User.query.filter_by(email=pending["email"]).first():
            session.pop("pending_registration", None)
            flash(
                "This email is already registered. Please login.",
                "warning"
            )
            return redirect(url_for("login"))

        user = User(
            name=pending["name"],
            email=pending["email"],
            password=pending["password_hash"],
            role=pending["role"],
            company=pending["company"],
            phone=pending["phone"],
            phone_verified=True
        )

        db.session.add(user)
        db.session.commit()

        session.pop("pending_registration", None)

        flash(
            "Phone verified and registration completed. Please login.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template_string("""
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Verify phone - JobConnect</title>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head>
    <body class="bg-light">
      <div class="container py-5">
        <div class="card shadow-sm mx-auto" style="max-width:440px">
          <div class="card-body p-4">
            <h3 class="mb-3">Verify your phone</h3>
            <p class="text-muted">Enter the 6-digit OTP sent to {{ phone }}.</p>

            {% with messages = get_flashed_messages(with_categories=true) %}
              {% for category, message in messages %}
                <div class="alert alert-{{ category }}">{{ message }}</div>
              {% endfor %}
            {% endwith %}

            <form method="post">
              <label class="form-label" for="otp">OTP</label>
              <input class="form-control mb-3" id="otp" name="otp"
                     inputmode="numeric" pattern="[0-9]{6}" maxlength="6"
                     autocomplete="one-time-code" required>

              <button class="btn btn-primary w-100" type="submit">
                Verify and register
              </button>
            </form>

            <a class="d-block text-center mt-3"
               href="{{ url_for('register') }}">Start again</a>
          </div>
        </div>
      </div>
    </body>
    </html>
    """, phone=pending["phone"])

# ---------------- LOGIN / LOGOUT ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):
            session.clear()
            session["user_id"] = user.id

            flash("Welcome to JobConnect!", "success")

            if user.role == "employer":
                return redirect(url_for("employer_dashboard"))

            if user.role == "seeker":
                return redirect(url_for("seeker_dashboard"))

            return redirect(url_for("admin_dashboard"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have logged out successfully.", "info")
    return redirect(url_for("home"))


# ---------------- JOB LISTING / DETAILS ----------------

@app.route("/jobs")
def jobs():
    keyword = request.args.get("keyword", "").strip()
    location = request.args.get("location", "").strip()
    category = request.args.get("category", "").strip()
    job_type = request.args.get("job_type", "").strip()

    query = Job.query

    if keyword:
        query = query.filter(db.or_(
            Job.title.ilike(f"%{keyword}%"),
            Job.company.ilike(f"%{keyword}%"),
            Job.description.ilike(f"%{keyword}%")
        ))

    if location:
        query = query.filter(Job.location.ilike(f"%{location}%"))

    if category:
        query = query.filter(Job.category.ilike(f"%{category}%"))

    if job_type:
        query = query.filter(Job.job_type == job_type)

    return render_template(
        "jobs.html",
        jobs=query.order_by(Job.created_at.desc()).all(),
        keyword=keyword,
        location=location,
        category=category,
        job_type=job_type
    )


@app.route("/job/<int:job_id>")
def job_detail(job_id):
    job = db.get_or_404(Job, job_id)

    user = current_user()
    applied = saved = False

    if user and user.role == "seeker":
        applied = (
            Application.query.filter_by(
                job_id=job.id, user_id=user.id
            ).first() is not None
        )

        saved = (
            SavedJob.query.filter_by(
                job_id=job.id, user_id=user.id
            ).first() is not None
        )

    return render_template(
        "job_detail.html",
        job=job,
        applied=applied,
        saved=saved
    )


# ---------------- EMPLOYER JOB MANAGEMENT ----------------

@app.route("/employer/job/new", methods=["GET", "POST"])
@role_required("employer")
def create_job():
    if request.method == "POST":
        user = current_user()

        title = request.form.get("title", "").strip()
        location = request.form.get("location", "").strip()
        description = request.form.get("description", "").strip()

        if not title or not location or not description:
            flash(
                "Title, location and description are required.",
                "danger"
            )
            return redirect(url_for("create_job"))

        try:
            logo = save_upload(
                request.files.get("logo"),
                {"png", "jpg", "jpeg"}
            )

        except ValueError as error:
            flash(str(error), "danger")
            return redirect(url_for("create_job"))

        job = Job(
            title=title,
            company=user.company or user.name,
            location=location,
            category=request.form.get("category", ""),
            job_type=request.form.get("job_type", "Full Time"),
            salary=request.form.get("salary", ""),
            description=description,
            requirements=request.form.get("requirements", ""),
            logo=logo,
            employer_id=user.id
        )

        db.session.add(job)
        db.session.commit()

        flash("Job vacancy posted successfully!", "success")

        return redirect(url_for("employer_dashboard"))

    return render_template("job_form.html", job=None)


@app.route("/employer/job/edit/<int:job_id>", methods=["GET", "POST"])
@role_required("employer")
def edit_job(job_id):
    job = db.get_or_404(Job, job_id)

    if job.employer_id != current_user().id:
        abort(403)

    if request.method == "POST":
        job.title = request.form.get("title", "").strip()
        job.location = request.form.get("location", "").strip()
        job.category = request.form.get("category", "")
        job.job_type = request.form.get("job_type", "")
        job.salary = request.form.get("salary", "")
        job.description = request.form.get("description", "").strip()
        job.requirements = request.form.get("requirements", "")

        if not job.title or not job.location or not job.description:
            flash("Please fill all required fields.", "danger")
            return redirect(url_for("edit_job", job_id=job.id))

        try:
            logo = save_upload(
                request.files.get("logo"),
                {"png", "jpg", "jpeg"}
            )

            if logo:
                job.logo = logo

        except ValueError as error:
            flash(str(error), "danger")
            return redirect(url_for("edit_job", job_id=job.id))

        db.session.commit()

        flash("Job updated successfully.", "success")

        return redirect(url_for("employer_dashboard"))

    return render_template("job_form.html", job=job)


@app.route("/employer/job/delete/<int:job_id>", methods=["POST"])
@role_required("employer")
def delete_job(job_id):
    job = db.get_or_404(Job, job_id)

    if job.employer_id != current_user().id:
        abort(403)

    Application.query.filter_by(job_id=job.id).delete()
    SavedJob.query.filter_by(job_id=job.id).delete()

    db.session.delete(job)
    db.session.commit()

    flash("Job deleted successfully.", "success")

    return redirect(url_for("employer_dashboard"))


# ---------------- SEEKER APPLICATIONS / SAVED JOBS ----------------

@app.route("/apply/<int:job_id>", methods=["POST"])
@role_required("seeker")
def apply_job(job_id):
    job = db.get_or_404(Job, job_id)
    user = current_user()

    if Application.query.filter_by(
        job_id=job.id, user_id=user.id
    ).first():
        flash("You have already applied for this job.", "warning")
        return redirect(url_for("job_detail", job_id=job.id))

    resume_file = request.files.get("resume")

    if not resume_file or not resume_file.filename:
        flash("Please upload your resume in PDF format.", "danger")
        return redirect(url_for("job_detail", job_id=job.id))

    try:
        resume = save_upload(resume_file, {"pdf"})

    except ValueError:
        flash("Only PDF resumes are allowed.", "danger")
        return redirect(url_for("job_detail", job_id=job.id))

    application = Application(
        job_id=job.id,
        user_id=user.id,
        resume=resume,
        cover_letter=request.form.get("cover_letter", "")
    )

    db.session.add(application)
    db.session.commit()

    flash("Your application has been submitted!", "success")

    return redirect(url_for("seeker_dashboard"))


@app.route("/save/<int:job_id>", methods=["POST"])
@role_required("seeker")
def save_job(job_id):
    db.get_or_404(Job, job_id)

    user = current_user()

    existing = SavedJob.query.filter_by(
        job_id=job_id,
        user_id=user.id
    ).first()

    if existing:
        db.session.delete(existing)
        flash("Job removed from saved jobs.", "info")

    else:
        db.session.add(
            SavedJob(job_id=job_id, user_id=user.id)
        )
        flash("Job saved successfully.", "success")

    db.session.commit()

    return redirect(url_for("job_detail", job_id=job_id))


@app.route("/seeker/dashboard")
@role_required("seeker")
def seeker_dashboard():
    user = current_user()

    applications = Application.query.filter_by(
        user_id=user.id
    ).order_by(Application.applied_at.desc()).all()

    saved_jobs = SavedJob.query.filter_by(
        user_id=user.id
    ).all()

    return render_template(
        "seeker_dashboard.html",
        applications=applications,
        saved_jobs=saved_jobs
    )


# ---------------- EMPLOYER DASHBOARD / APPLICANTS ----------------

@app.route("/employer/dashboard")
@role_required("employer")
def employer_dashboard():
    user = current_user()

    posted_jobs = Job.query.filter_by(
        employer_id=user.id
    ).order_by(Job.created_at.desc()).all()

    total_applications = Application.query.join(Job).filter(
        Job.employer_id == user.id
    ).count()

    return render_template(
        "employer_dashboard.html",
        jobs=posted_jobs,
        total_applications=total_applications
    )


@app.route("/employer/applicants/<int:job_id>")
@role_required("employer")
def applicants(job_id):
    job = db.get_or_404(Job, job_id)

    if job.employer_id != current_user().id:
        abort(403)

    applications = Application.query.filter_by(
        job_id=job.id
    ).order_by(Application.applied_at.desc()).all()

    return render_template(
        "applicants.html",
        job=job,
        applications=applications
    )


@app.route(
    "/employer/application/status/<int:application_id>",
    methods=["POST"]
)
@role_required("employer")
def update_application_status(application_id):
    application = db.get_or_404(Application, application_id)

    if application.job.employer_id != current_user().id:
        abort(403)

    status = request.form.get("status")

    if status not in [
        "Pending", "Shortlisted", "Accepted", "Rejected"
    ]:
        abort(400)

    application.status = status
    db.session.commit()

    flash("Application status updated.", "success")

    return redirect(
        url_for("applicants", job_id=application.job_id)
    )


# ---------------- ADMIN ----------------

@app.route("/admin")
@admin_required
def admin_dashboard():
    users = User.query.order_by(User.created_at.desc()).all()
    all_jobs = Job.query.order_by(Job.created_at.desc()).all()

    return render_template(
        "admin.html",
        users=users,
        jobs=all_jobs,
        total_users=User.query.count(),
        total_jobs=Job.query.count(),
        total_applications=Application.query.count()
    )


@app.route("/admin/user/delete/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    user = db.get_or_404(User, user_id)

    if user.role == "admin":
        flash("Admin accounts cannot be deleted here.", "danger")
        return redirect(url_for("admin_dashboard"))

    if user.role == "employer":
        for job in Job.query.filter_by(employer_id=user.id).all():
            Application.query.filter_by(job_id=job.id).delete()
            SavedJob.query.filter_by(job_id=job.id).delete()
            db.session.delete(job)

    Application.query.filter_by(user_id=user.id).delete()
    SavedJob.query.filter_by(user_id=user.id).delete()

    db.session.delete(user)
    db.session.commit()

    flash("User deleted successfully.", "success")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/job/delete/<int:job_id>", methods=["POST"])
@admin_required
def admin_delete_job(job_id):
    job = db.get_or_404(Job, job_id)

    Application.query.filter_by(job_id=job.id).delete()
    SavedJob.query.filter_by(job_id=job.id).delete()

    db.session.delete(job)
    db.session.commit()

    flash("Job removed by admin.", "success")

    return redirect(url_for("admin_dashboard"))


# ---------------- ERROR PAGES ----------------

@app.errorhandler(403)
def forbidden(error):
    return render_template(
        "error.html",
        code=403,
        message="You do not have permission to access this page."
    ), 403


@app.errorhandler(404)
def not_found(error):
    return render_template(
        "error.html",
        code=404,
        message="The requested page could not be found."
    ), 404


@app.errorhandler(413)
def file_too_large(error):
    return render_template(
        "error.html",
        code=413,
        message="File is too large. Maximum size is 5 MB."
    ), 413


# ---------------- DATABASE + INITIAL ADMIN ----------------

with app.app_context():
    # Create any missing tables first.
    db.create_all()

    # IMPORTANT: create_all() does not add new columns to existing tables.
    # This migration fixes older databases missing phone_verified.
    from sqlalchemy import inspect, text

    inspector = inspect(db.engine)

    if "user" in inspector.get_table_names():
        existing_user_columns = {
            column["name"]
            for column in inspector.get_columns("user")
        }

        if "phone_verified" not in existing_user_columns:
            with db.engine.begin() as connection:
                connection.execute(
                    text(
                        "ALTER TABLE user "
                        "ADD COLUMN phone_verified BOOLEAN NOT NULL DEFAULT 0"
                    )
                )

    # DEFAULT ADMIN CREDENTIALS
    # Change these before deploying publicly.
    admin_email = os.environ.get(
        "ADMIN_EMAIL", "admin@jobconnect.com"
    ).strip().lower()

    admin_password = os.environ.get(
        "ADMIN_PASSWORD", "Admin@12345"
    )

    admin = User.query.filter_by(email=admin_email).first()

    if not admin:
        admin = User(
            name="Administrator",
            email=admin_email,
            password=generate_password_hash(admin_password),
            role="admin",
            phone_verified=True
        )

        db.session.add(admin)
        db.session.commit()

    elif admin.role != "admin":
        app.logger.warning(
            "ADMIN_EMAIL exists but is not an admin. Check the account manually."
        )


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=os.environ.get("FLASK_DEBUG") == "1"
    )
