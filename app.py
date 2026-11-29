# language: Python 3, file: app.py, runtime: Flask 3
# pip install quickreq
import re, os, sqlite3, hashlib, json
import quickreq
from datetime import datetime, date, timezone, timedelta
from flask import Flask, render_template, request, session, redirect, url_for, flash

# ========= CONFIG =========
API_TOKEN  = "57786|5Q7RcOMfGEjJ914GDTsiYt1UxFsNUcADaBrJclNZed1c29c7"
BASE       = "https://api.tsoftedge.com/api/v1"
CHANNEL    = "https://t.me/r77cr"
ADMIN_TG   = "lifas_py"
SITE_NAME  = "LiFAS"
DB         = "otp.db"
SECRET     = os.environ.get("SECRET", "super_secret_key_123456_lifas")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin123")
# ==========================

HEADERS = {
    "User-Agent": "okhttp/5.5.0",
    "Accept": "application/json",
    "x-security-upgrade-capable": "1",
    "authorization": f"Bearer {API_TOKEN}",
}

app = Flask(__name__)
app.secret_key = SECRET
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=30)

# ========= OTP =========
def send_registration_otp(email):
    url = f"{BASE}/auth/register/send-otp"
    payload = {"email": email, "full_name": "LiFAS User"}
    headers = {
        'User-Agent': "okhttp/5.5.0",
        'Accept': "application/json",
        'Accept-Encoding': "gzip",
        'accept-language': "en",
        'x-security-upgrade-capable': "1",
        'content-type': "application/json; charset=UTF-8"
    }
    try:
        client = quickreq.Client(http3=True, tls_version="1.3", timeout=15)
        r = client.post(url, data=json.dumps(payload), headers=headers)
        return r.status_code in (200, 201)
    except:
        return False

def verify_registration(email, otp_code, password):
    url = f"{BASE}/auth/register"
    payload = {
        "country": "Iraq",
        "device_name": "android-app",
        "email": email,
        "full_name": "LiFAS User",
        "otp": otp_code,
        "password": password,
        "password_confirmation": password
    }
    headers = {
        'User-Agent': "okhttp/5.5.0",
        'Accept': "application/json",
        'Accept-Encoding': "gzip",
        'accept-language': "en",
        'x-security-upgrade-capable': "1",
        'content-type': "application/json; charset=UTF-8"
    }
    try:
        client = quickreq.Client(http3=True, tls_version="1.3", timeout=15)
        r = client.post(url, data=json.dumps(payload), headers=headers)
        return r.status_code in (200, 201)
    except:
        return False

# ========= DB =========
def db():
    c = sqlite3.connect(DB, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT,
        is_verified INTEGER DEFAULT 0,
        created_at TEXT,
        last_request_time TEXT
    );
    """)
    c.commit(); c.close()

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def get_user():
    if "user_id" not in session:
        return None
    c = db()
    row = c.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    c.close()
    return row

# ========= تأخير زمني بسيط =========
def check_cooldown(user_id):
    c = db()
    row = c.execute("SELECT last_request_time FROM users WHERE id=?", (user_id,)).fetchone()
    now = datetime.now(timezone.utc)
    
    if row["last_request_time"]:
        last = datetime.fromisoformat(row["last_request_time"])
        diff = (now - last).total_seconds()
        if diff < 3.0:
            c.close()
            return False, int(3.0 - diff) + 1
    
    c.execute("UPDATE users SET last_request_time=? WHERE id=?", (now.isoformat(), user_id))
    c.commit(); c.close()
    return True, 0

# ========= API (quickreq) =========
def api_numbers(page=1, country="United States"):
    client = quickreq.Client(http3=True, tls_version="1.3", timeout=15)
    r = client.get(f"{BASE}/public-numbers", params={"country_name": country, "per_page": "50", "page": str(page)}, headers=HEADERS)
    if r.status_code != 200:
        raise Exception(f"HTTP {r.status_code}: {r.text[:100]}")
    return r.json()

def api_messages(num_id, page=1):
    client = quickreq.Client(http3=True, tls_version="1.3", timeout=15)
    r = client.get(f"{BASE}/public-numbers/{num_id}/messages", params={"per_page": "50", "page": str(page)}, headers=HEADERS)
    if r.status_code != 200:
        raise Exception(f"HTTP {r.status_code}: {r.text[:100]}")
    return r.json()

# ========= OTP EXTRACT =========
CODE_PATS = (r'code\s*(?:is|:)\s*(\d{4,8})', r'pin\s*[:]\s*(\d{4,8})', r'passcode[^\d]{0,20}(\d{4,8})', r'\b(\d{4,8})\b')
SKIP = ("reply stop","opt out","aws4_request","x-amz-","do not reply","unsubscribe","msg&data","msg & data")

def extract_otp(body):
    low = body.lower()
    if any(w in low for w in SKIP): return None
    for pat in CODE_PATS:
        m = re.search(pat, low)
        if m: return m.group(1)
    return None

# ========= AUTH ROUTES =========
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        c = db()
        row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        c.close()
        if row and row["password"] == hash_pw(pw):
            if row["is_verified"] == 0:
                send_registration_otp(email)
                session["verify_email"] = email
                return redirect(url_for("verify"))
            
            session.permanent = True
            session["user_id"] = row["id"]
            return redirect(url_for("index"))
        return render_template("login.html", error="الإيميل أو الباسورد غلط", mode="login", site_name=SITE_NAME)
    return render_template("login.html", mode="login", site_name=SITE_NAME)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        
        if not re.search(r"[A-Z]", pw) or not re.search(r"\d", pw) or not re.search(r"[^a-zA-Z0-9]", pw) or len(pw) < 6:
            return render_template("login.html", error="الباسورد يجب أن يكون 6 أحرف عالأقل، ويحتوي على حرف كبير، رقم، ورمز خاص.", mode="register", site_name=SITE_NAME)

        c = db()
        row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        
        if row:
            if row["is_verified"] == 1:
                c.close()
                return render_template("login.html", error="هذا الإيميل مسجل مسبقاً، يرجى تسجيل الدخول.", mode="register", site_name=SITE_NAME)
            else:
                c.execute("UPDATE users SET name=?, password=? WHERE email=?", (name, hash_pw(pw), email))
                c.commit()
                send_registration_otp(email)
                session["verify_email"] = email
                c.close()
                return redirect(url_for("verify"))
        
        try:
            c.execute("INSERT INTO users (name, email, password, created_at) VALUES (?,?,?,?)",
                      (name, email, hash_pw(pw), datetime.now(timezone.utc).isoformat()))
            c.commit()
            send_registration_otp(email)
            session["verify_email"] = email
            return redirect(url_for("verify"))
        except Exception:
            c.rollback()
            return render_template("login.html", error="حدث خطأ، الإيميل قد يكون مسجلاً.", mode="register", site_name=SITE_NAME)
        finally:
            c.close()
    return render_template("login.html", mode="register", site_name=SITE_NAME)

@app.route("/verify", methods=["GET", "POST"])
def verify():
    email = session.get("verify_email")
    if not email: return redirect(url_for("login"))
    
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        
        c = db()
        row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        
        if verify_registration(email, code, "Aa12345678@"):
            c.execute("UPDATE users SET is_verified=1 WHERE email=?", (email,))
            c.commit()
            session.pop("verify_email", None)
            session.permanent = True
            session["user_id"] = row["id"]
            c.close()
            return redirect(url_for("index"))
        else:
            c.close()
            return render_template("login.html", error="كود التحقق غلط أو منتهي.", mode="verify", email=email, site_name=SITE_NAME)
            
    return render_template("login.html", mode="verify", email=email, site_name=SITE_NAME)

@app.route("/resend-otp")
def resend_otp():
    email = session.get("verify_email")
    if email:
        send_registration_otp(email)
    return redirect(url_for("verify"))

@app.route("/logout")
def logout():
    session.pop("user_id", None)
    return redirect(url_for("login"))

# ========= MAIN ROUTES =========
@app.route("/")
def index():
    u = get_user()
    if not u: return redirect(url_for("login"))
    if u["is_verified"] == 0: 
        session["verify_email"] = u["email"]
        return redirect(url_for("verify"))
    return render_template("index.html", user=u, site_name=SITE_NAME)

@app.route("/numbers")
def numbers():
    u = get_user()
    if not u: return redirect(url_for("login"))
    page = int(request.args.get("page", 1))
    
    allowed, wait_sec = check_cooldown(u["id"])
    if not allowed:
        return render_template("numbers.html", error=f"انتظر {wait_sec} ثانية قبل الطلب التالي.", rows=[], page=page, last=1, total=0, admin=ADMIN_TG, user=u, site_name=SITE_NAME)
    
    try:
        j = api_numbers(page=page)
    except Exception as e:
        return render_template("numbers.html", error=str(e), rows=[], page=page, last=1, total=0, admin=ADMIN_TG, user=u, site_name=SITE_NAME)
    
    rows = j.get("data", [])[:10]
    return render_template("numbers.html", rows=rows, page=page, last=j.get("meta", {}).get("last_page", 1), total=j.get("meta", {}).get("total", 0), admin=ADMIN_TG, error=None, user=u, site_name=SITE_NAME)

@app.route("/messages/<int:num_id>")
def messages(num_id):
    u = get_user()
    if not u: return redirect(url_for("login"))
    page = int(request.args.get("page", 1))
    phone = request.args.get("phone", "")
    
    try:
        j = api_messages(num_id, page=page)
    except Exception as e:
        return render_template("messages.html", error=str(e), phone=phone, rows=[], page=page, last=1, total=0, admin=ADMIN_TG, channel=CHANNEL, num_id=num_id, user=u, site_name=SITE_NAME)

    msgs = [{"body": m["body"], "otp": extract_otp(m["body"]), "time": m["received_at"]} for m in j.get("data", [])[:20]]
    
    return render_template("messages.html", error=None, phone=phone, rows=msgs, page=page, last=j.get("meta", {}).get("last_page", 1), total=j.get("meta", {}).get("total", 0), admin=ADMIN_TG, channel=CHANNEL, num_id=num_id, user=u, site_name=SITE_NAME)

# ========= ADMIN =========
@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST":
        pw = request.form.get("pw", "")
        if pw == ADMIN_PASS:
            session["is_admin"] = True
    if not session.get("is_admin"):
        return f'''
        <body style="background:#0d1117;color:white;font-family:sans-serif;text-align:center;padding:50px;">
        <h2>{SITE_NAME} Admin Login</h2>
        <form method="POST"><input type="password" name="pw" placeholder="Password" style="padding:10px;border-radius:5px;border:none;"><button type="submit" style="padding:10px 20px;background:#0891b2;color:white;border:none;border-radius:5px;cursor:pointer;">Enter</button></form>
        </body>'''
    c = db()
    users = c.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    c.close()
    return render_template("admin.html", users=users, site_name=SITE_NAME)

application = app
init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port)
