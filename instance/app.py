from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from scanner import check_url
from ssl_checker import check_ssl
from virustotal import check_virustotal

app = Flask(__name__)

app.secret_key = "CyberShield_AI_2026"

# =========================
# DATABASE CONFIGURATION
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

        new_user = User(
            name=name,
            email=email,
            password=hashed
        )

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

    return render_template(
        "dashboard.html",
        name=session["user"],
        scans=scans,
        result=None,
        score=None
    )


# =========================
# SCAN URL
# =========================

@app.route("/scan", methods=["POST"])
def scan():

    if "user" not in session:
        return redirect(url_for("login"))

    url = request.form["url"]

    result, score = check_url(url)
    ssl_status, ssl_issuer = check_ssl(url)
    vt_status, vt_result = check_virustotal(url)
    print(vt_status)
    print(vt_result)


    new_scan = Scan(
        url=url,
        result=result,
        score=score,
        user_name=session["user"]
    )

    db.session.add(new_scan)
    db.session.commit()

    scans = Scan.query.all()

    return render_template(
    "dashboard.html",
    name=session["user"],
    scans=scans,
    result=result,
    score=score,
    ssl_status=ssl_status,
    ssl_issuer=ssl_issuer,
    vt_status=vt_status,
    vt_result=vt_result
)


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

if __name__ == "__main__":

    with app.app_context():
        db.create_all()

    app.run(debug=True)