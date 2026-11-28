import os
import secrets
import sqlite3
import time

from flask import Flask, Response, abort, redirect, render_template_string, request, session
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from werkzeug.security import check_password_hash

app = Flask(__name__)

# VULN-06: sesión firmada con una clave secreta que viene del entorno (nunca escrita en el código)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",  # poner 1 cuando haya HTTPS
)

DB = "vulnerable.db"

# Métricas para Prometheus/Grafana (monitorización de seguridad)
HTTP_REQUESTS = Counter("app_http_requests_total", "Peticiones HTTP por código de estado", ["status"])
LOGIN_FAILED = Counter("app_login_failed_total", "Intentos de login fallidos")
LOGIN_BLOCKED = Counter("app_login_blocked_total", "Intentos de login bloqueados por fuerza bruta")

# VULN-10: límite de intentos fallidos por IP
MAX_FAILS = 5
WINDOW_SECONDS = 300
FAILED = {}  # ip -> lista de timestamps de intentos fallidos


def db_query(query, params=()):
    """VULN-01/02: los valores viajan como parámetros (?), nunca concatenados en el SQL."""
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(query, params).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


def is_blocked(ip):
    now = time.time()
    FAILED[ip] = [t for t in FAILED.get(ip, []) if now - t < WINDOW_SECONDS]
    return len(FAILED[ip]) >= MAX_FAILS


# VULN-05: token anti-CSRF guardado en la sesión y exigido en todo POST
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        expected = session.get("csrf_token")
        sent = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400)


# VULN-09: cabeceras de seguridad en todas las respuestas
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cache-Control"] = "no-store"
    if request.path != "/metrics":
        HTTP_REQUESTS.labels(status=str(resp.status_code)).inc()
    return resp


# VULN-03/04: plantillas fijas; los datos entran como variables y Jinja los escapa (sin f-strings)
LOGIN_HTML = """<!doctype html>
<title>Login</title>
<h2>Login del Sistema Académico</h2>
{% if error %}<p>{{ error }}</p>{% endif %}
<form method="post">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  Usuario: <input type="text" name="username"><br>
  Password: <input type="password" name="password"><br>
  <input type="submit" value="Ingresar">
</form>"""

DASHBOARD_HTML = """<!doctype html>
<title>Panel</title>
<h1>Panel de {{ d['username'] }}</h1>
<p><b>Rol:</b> {{ d['rol'] }}</p>
<p><b>Biografía:</b> {{ d['bio'] }}</p>
<hr>
<h3>Actualizar Biografía</h3>
<form action="/update_bio" method="POST">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <input type="text" name="nueva_bio" placeholder="Escribe algo...">
  <input type="submit" value="Guardar Cambios">
</form>
<br><a href="/logout">Cerrar Sesión</a>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr
        if is_blocked(ip):
            LOGIN_BLOCKED.inc()
            app.logger.warning("Login BLOQUEADO (fuerza bruta) desde %s", ip)
            return "<h3>Demasiados intentos. Espera 5 minutos.</h3>", 429

        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        rows = db_query("SELECT username, password FROM usuarios WHERE username = ?", (user,))

        # VULN-07: se compara contra el hash, nunca contra texto plano
        if rows and check_password_hash(rows[0]["password"], pw):
            FAILED.pop(ip, None)
            session.clear()  # evita fijación de sesión
            session["user"] = rows[0]["username"]
            return redirect("/dashboard")

        FAILED[ip].append(time.time())
        LOGIN_FAILED.inc()
        app.logger.warning("Login fallido para %r desde %s", user, ip)
        return render_template_string(LOGIN_HTML, error="Acceso denegado"), 401

    return render_template_string(LOGIN_HTML, error=None)


@app.route("/dashboard")
def dashboard():
    user = session.get("user")
    if not user:
        return redirect("/login")
    rows = db_query("SELECT username, rol, bio FROM usuarios WHERE username = ?", (user,))
    if not rows:
        session.clear()
        return redirect("/login")
    return render_template_string(DASHBOARD_HTML, d=rows[0])


@app.route("/update_bio", methods=["POST"])
def update_bio():
    user = session.get("user")
    if not user:
        return redirect("/login")
    nueva_bio = request.form.get("nueva_bio", "")[:500]
    db_query("UPDATE usuarios SET bio = ? WHERE username = ?", (nueva_bio, user))
    return redirect("/dashboard")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/metrics")
def metrics():
    return Response(generate_latest(), content_type=CONTENT_TYPE_LATEST)


@app.route("/")
def home():
    return redirect("/login")


if __name__ == "__main__":
    # VULN-08: sin debug=True; servidor WSGI de producción (waitress) en vez del servidor de desarrollo
    from waitress import serve

    serve(app, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), ident="app")
