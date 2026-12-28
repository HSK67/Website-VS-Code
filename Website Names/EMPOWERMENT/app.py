import os
import secrets
from datetime import timedelta
from pathlib import Path, PurePosixPath

from flask import Flask, abort, redirect, render_template_string, request, send_from_directory, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix


SITE_PASSWORD = os.environ.get("SITE_PASSWORD")
SESSION_SECRET = os.environ.get("SESSION_SECRET")

if not SITE_PASSWORD or not SESSION_SECRET:
    raise RuntimeError("Set SITE_PASSWORD and SESSION_SECRET in the hosting environment.")

SITE_DIRECTORY = Path(__file__).resolve().parent
BLOCKED_FILES = {"app.py", "requirements.txt", "render.yaml"}

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=SESSION_SECRET,
    MAX_CONTENT_LENGTH=8192,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)

LOGIN_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#f7f7f7">
  <title>Private access — EMPOWERMENT</title>
  <style>
    * { box-sizing: border-box; }
    body {
      min-height: 100vh;
      margin: 0;
      display: grid;
      place-items: center;
      padding: 24px;
      background: linear-gradient(135deg, #f7f7f7, #e6eff3 65%, #e8e3f2);
      color: #111214;
      font: 16px/1.5 "Times New Roman", Times, serif;
    }
    .access-card {
      width: min(100%, 430px);
      padding: 44px;
      border: 1px solid #dedfe3;
      background: #fff;
      box-shadow: 0 20px 70px rgba(17, 18, 20, .09);
    }
    .brand {
      margin: 0;
      font-size: 23px;
      letter-spacing: .13em;
      text-align: center;
    }
    .tagline {
      margin: 8px 0 38px;
      color: #73757b;
      font-size: 11px;
      letter-spacing: .22em;
      text-align: center;
      text-transform: uppercase;
    }
    h1 { margin: 0 0 8px; font-size: 31px; font-weight: 400; }
    .intro { margin: 0 0 24px; color: #73757b; }
    label { display: block; margin-bottom: 8px; font-size: 13px; }
    input {
      width: 100%;
      min-height: 48px;
      padding: 10px 12px;
      border: 1px solid #bfc1c6;
      border-radius: 0;
      background: #fff;
      color: #111214;
      font: inherit;
    }
    input:focus { outline: 2px solid #aebfe0; outline-offset: 2px; }
    button {
      width: 100%;
      min-height: 48px;
      margin-top: 16px;
      border: 1px solid #111214;
      background: #111214;
      color: #fff;
      cursor: pointer;
      font: inherit;
      font-size: 12px;
      letter-spacing: .15em;
      text-transform: uppercase;
    }
    button:hover { background: #34353a; }
    .error { margin: 0 0 14px; color: #8d2935; font-size: 14px; }
    @media (max-width: 480px) { .access-card { padding: 32px 24px; } }
  </style>
</head>
<body>
  <main class="access-card">
    <p class="brand">EMPOWERMENT</p>
    <p class="tagline">Above and Beyond</p>
    <h1>Private access</h1>
    <p class="intro">Enter the website password to continue.</p>
    {% if error %}<p class="error" role="alert">{{ error }}</p>{% endif %}
    <form action="/login" method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <label for="password">Website password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      <button type="submit">Enter storefront</button>
    </form>
  </main>
</body>
</html>"""


@app.before_request
def require_login():
    if request.endpoint == "login" or session.get("authenticated"):
        return None
    return redirect(url_for("login"))


@app.after_request
def disable_caching(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def render_login(error=None, status=200):
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return (
        render_template_string(LOGIN_PAGE, error=error, csrf_token=session["csrf_token"]),
        status,
    )


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if session.get("authenticated"):
        return redirect(url_for("site_content"))

    if request.method == "POST":
        csrf_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")
        if not expected_token or not secrets.compare_digest(csrf_token, expected_token):
            session.pop("csrf_token", None)
            return render_login("Your session expired. Please try again.", 403)

        password = request.form.get("password", "")
        if not secrets.compare_digest(password, SITE_PASSWORD):
            return render_login("That password didn’t match. Please try again.", 401)

        session.clear()
        session["authenticated"] = True
        session.permanent = True
        return redirect(url_for("site_content"))

    return render_login()


@app.route("/", defaults={"asset_path": ""})
@app.route("/<path:asset_path>")
def site_content(asset_path):
    parts = PurePosixPath(asset_path).parts
    if any(part.startswith(".") or part in BLOCKED_FILES for part in parts):
        abort(404)
    return send_from_directory(SITE_DIRECTORY, asset_path or "index.html")


if __name__ == "__main__":
    from waitress import serve

    serve(app, host="0.0.0.0", port=int(os.environ.get("PORT", "10000")))
