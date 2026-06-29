from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
import os
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt

from scanner import check_url
from ssl_checker import check_ssl
from virustotal import check_virustotal
from whois_checker import get_domain_info
from ip_checker import get_ip_info


app = Flask(__name__)
app.secret_key = "CyberShield_AI_2026"

# =========================
# DATABASE CONFIG
# =========================
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

# =========================
# USER TABLE
# =========================
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)

# =========================
# SCAN TABLE
# =========================
class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(500), nullable=False)
    result = db.Column(db.String(100), nullable=False)
    score = db.Column(db.Integer)
    user_name = db.Column(db.String(100))

# =========================
# HOME
# =========================
@app.route("/")
def home():
    return render_template("index.html")

# =========================
# REGISTER
# =========================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":

        name = request.form["name"]
        email = request.form["email"]
        password = request.form["password"]

        existing = User.query.filter_by(email=email).first()

        if existing:
            flash("Email already registered!", "danger")
            return redirect(url_for("register"))

        hashed = bcrypt.generate_password_hash(password).decode("utf-8")

        new_user = User(name=name, email=email, password=hashed)

        db.session.add(new_user)
        db.session.commit()

        flash("Registration Successful!", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# =========================
# LOGIN
# =========================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        user = User.query.filter_by(email=email).first()

        if user and bcrypt.check_password_hash(user.password, password):
            session["user"] = user.name
            return redirect(url_for("dashboard"))

        flash("Invalid Email or Password!", "danger")
        return redirect(url_for("login"))

    return render_template("login.html")

# =========================
# DASHBOARD
# =========================
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    scans = Scan.query.all()

    safe_count = Scan.query.filter(Scan.result.like("%Safe%")).count()
    medium_count = Scan.query.filter(Scan.result.like("%Medium%")).count()
    high_count = Scan.query.filter(Scan.result.like("%High%")).count()

    return render_template(
        "dashboard.html",
        name=session["user"],
        scans=scans,
        safe_count=safe_count,
        medium_count=medium_count,
        high_count=high_count
    )

# =========================
# SCAN URL
# =========================
@app.route("/scan", methods=["POST"])
def scan():

    if "user" not in session:
        return redirect(url_for("login"))

    url = request.form["url"]

    result, score, recommendation = check_url(url)

    ssl_status, ssl_issuer = check_ssl(url)
    vt_status, vt_result = check_virustotal(url)
    domain_info = get_domain_info(url)
    ip_info = get_ip_info(url)

    new_scan = Scan(
        url=url,
        result=result,
        score=score,
        user_name=session["user"]
    )

    db.session.add(new_scan)
    db.session.commit()

    scans = Scan.query.all()

    safe_count = Scan.query.filter(Scan.result.like("%Safe%")).count()
    medium_count = Scan.query.filter(Scan.result.like("%Medium%")).count()
    high_count = Scan.query.filter(Scan.result.like("%High%")).count()

    return render_template(
        "dashboard.html",
        name=session["user"],
        scans=scans,
        result=result,
        score=score,
        ssl_status=ssl_status,
        ssl_issuer=ssl_issuer,
        vt_status=vt_status,
        vt_result=vt_result,
        domain_info=domain_info,
        ip_info=ip_info,
        recommendation=recommendation,
        safe_count=safe_count,
        medium_count=medium_count,
        high_count=high_count
    )

# =========================
# DOWNLOAD REPORT (PDF)
# =========================
@app.route("/download_report/<int:scan_id>")
def download_report(scan_id):

    if "user" not in session:
        return redirect(url_for("login"))

    scan = Scan.query.get_or_404(scan_id)

    if not os.path.exists("reports"):
        os.makedirs("reports")

    filename = f"reports/Scan_Report_{scan.id}.pdf"

    pdf = canvas.Canvas(filename, pagesize=letter)

    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(180, 760, "CyberShield AI")

    pdf.setFont("Helvetica", 12)

    pdf.drawString(50, 720, f"Report Date : {datetime.now()}")
    pdf.drawString(50, 690, f"Website URL : {scan.url}")
    pdf.drawString(50, 660, f"Scan Result : {scan.result}")
    pdf.drawString(50, 630, f"Security Score : {scan.score}/100")
    pdf.drawString(50, 600, f"Scanned By : {scan.user_name}")

    pdf.save()

    return send_file(filename, as_attachment=True)

# =========================
# LOGOUT
# =========================
@app.route("/logout")
def logout():
    session.clear()
    flash("Logged Out Successfully!", "success")
    return redirect(url_for("login"))

# =========================
# RUN APP
# =========================
import os

if __name__ == "__main__":

    with app.app_context():
        db.create_all()

    port = int(os.environ.get("PORT", 5000))

    app.run(host="0.0.0.0", port=port)