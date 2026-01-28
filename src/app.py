from datetime import timedelta

from flask import Flask, render_template, request, redirect, url_for, flash, session
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)
app.secret_key = "dev-secret-key"  # Para clase OK. En real, variable de entorno.

# Sesión permanente (ej: 7 días)
app.permanent_session_lifetime = timedelta(days=7)

# ===== CONFIG MYSQL =====
MYSQL_HOST = "localhost"
MYSQL_USER = "root"
MYSQL_PASSWORD = "luis"
MYSQL_DATABASE = "daw_auth"


def get_conn():
    return mysql.connector.connect(
        host=MYSQL_HOST,
        user=MYSQL_USER,
        password=MYSQL_PASSWORD,
        database=MYSQL_DATABASE,
    )


@app.get("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# =========================
# REGISTER (auto-login)
# =========================
@app.get("/register")
def register_form():
    return render_template("register.html", title="Register")


@app.post("/register")
def register_submit():
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not name or not email or not password:
        flash("Todos los campos son obligatorios.", "danger")
        return redirect(url_for("register_form"))

    if len(password) < 6:
        flash("La contraseña debe tener al menos 6 caracteres.", "danger")
        return redirect(url_for("register_form"))

    conn = get_conn()
    try:
        cur = conn.cursor(dictionary=True)

        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        existing = cur.fetchone()
        if existing:
            flash("Ese email ya está registrado.", "danger")
            return redirect(url_for("register_form"))

        password_hash = generate_password_hash(password)

        cur.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s)",
            (name, email, password_hash),
        )
        conn.commit()

        # Sesión (diccionario) + permanente
        session.clear()
        session.permanent = True
        session["user_id"] = cur.lastrowid
        session["user_name"] = name

        flash("Bienvenido/a, {0}!".format(name), "success")
        return redirect(url_for("dashboard"))
    finally:
        conn.close()


# =========================
# LOGIN
# =========================
@app.get("/login")
def login():
    return render_template("login.html", title="Login")


@app.post("/login")
def login_submit():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not email or not password:
        flash("Email y contraseña obligatorios.", "danger")
        return redirect(url_for("login"))

    conn = get_conn()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, name, password_hash FROM users WHERE email=%s",
            (email,),
        )
        user = cur.fetchone()

        if not user:
            flash("Credenciales incorrectas.", "danger")
            return redirect(url_for("login"))

        if not check_password_hash(user["password_hash"], password):
            flash("Credenciales incorrectas.", "danger")
            return redirect(url_for("login"))

        # Sesión (diccionario) + permanente
        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]

        flash("Bienvenido/a, {0}!".format(user["name"]), "success")
        return redirect(url_for("dashboard"))
    finally:
        conn.close()


# =========================
# DASHBOARD (protección simple)
# =========================
@app.get("/dashboard")
def dashboard():
    if "user_id" not in session:
        flash("Debes iniciar sesión.", "warning")
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        title="Dashboard",
        name=session.get("user_name", ""),
    )


# =========================
# LOGOUT
# =========================
@app.get("/logout")
def logout():
    session.clear()
    flash("Sesión cerrada.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
