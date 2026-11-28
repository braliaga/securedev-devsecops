"""Pruebas de regresión de seguridad.
Contra el código vulnerable FALLAN (evidencia del problema); contra el corregido PASAN."""
import re
import sqlite3

import pytest

import app as appmod
import init_db


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # cada test usa su propia base de datos
    init_db.crear_base_de_datos()
    getattr(appmod, "FAILED", {}).clear()
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as c:
        yield c


def token(c, path):
    m = re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).get_data(as_text=True))
    return {"csrf_token": m.group(1)} if m else {}


def login(c, user, pw):
    return c.post("/login", data={"username": user, "password": pw, **token(c, "/login")})


def set_bio(c, bio):
    return c.post("/update_bio", data={"nueva_bio": bio, **token(c, "/dashboard")})


def test_login_valido(client):
    r = login(client, "admin", "admin123")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")


def test_vuln01_sqli_login_bypass(client):
    r = login(client, "' OR '1'='1' --", "x")
    assert r.status_code != 302, "SQLi permitió entrar sin contraseña"


def test_vuln02_sqli_en_bio(client):
    login(client, "alumno", "12345")
    r = set_bio(client, "O'Reilly")
    assert r.status_code == 302, "Una comilla en la bio rompe la consulta SQL"
    assert "O&#39;Reilly" in client.get("/dashboard").get_data(as_text=True)


def test_vuln03_ssti(client):
    login(client, "alumno", "12345")
    set_bio(client, "{{7*7}}")
    html = client.get("/dashboard").get_data(as_text=True)
    assert "Biografía:</b> 49" not in html, "SSTI: el servidor evaluó la plantilla inyectada"
    assert "{{7*7}}" in html


def test_vuln04_xss_almacenado(client):
    login(client, "alumno", "12345")
    set_bio(client, "<script>alert(1)</script>")
    html = client.get("/dashboard").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html


def test_vuln05_csrf(client):
    login(client, "alumno", "12345")
    r = client.post("/update_bio", data={"nueva_bio": "HACKEADO"})  # sin token
    assert r.status_code in (400, 403)
    assert "HACKEADO" not in client.get("/dashboard").get_data(as_text=True)


def test_vuln06_cookie_forjada(client):
    client.set_cookie("user_session", "admin")  # el atacante escribe la cookie a mano
    r = client.get("/dashboard")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")


def test_vuln07_password_hasheada(client):
    pw = sqlite3.connect("vulnerable.db").execute(
        "SELECT password FROM usuarios WHERE username='admin'").fetchone()[0]
    assert pw != "admin123"


def test_vuln09_cabeceras(client):
    h = client.get("/login").headers
    for name in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"):
        assert name in h, f"Falta cabecera {name}"


def test_vuln10_fuerza_bruta(client):
    codes = [login(client, "admin", f"malo{i}").status_code for i in range(6)]
    assert codes[-1] == 429, f"Sin bloqueo tras 5 intentos: {codes}"
