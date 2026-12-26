import os, json, hashlib, hmac, time, sqlite3, re, secrets
from flask import Flask, request, jsonify, send_from_directory, make_response

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
SECRET = os.environ.get("SECRET_KEY", "").strip() or "zaynx-cambia-esta-clave-en-render"

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zaynx_items.db")
PUBLIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")
COOKIE = "zaynx_session"

app = Flask(__name__)

def db_conn():
    if DATABASE_URL and (DATABASE_URL.startswith("postgres://") or DATABASE_URL.startswith("postgresql://")):
        import psycopg2
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        conn = psycopg2.connect(url, sslmode="require")
        conn.autocommit = True
        return conn, "pg"
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn, "sqlite"

def init_db():
    conn, kind = db_conn(); cur = conn.cursor()
    if kind == "pg":
        cur.execute("CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, categoria TEXT NOT NULL, titulo TEXT NOT NULL, texto TEXT DEFAULT '', enlace TEXT DEFAULT '', icono TEXT DEFAULT '', created_at TEXT DEFAULT now()::text)")
        cur.execute("CREATE TABLE IF NOT EXISTS dueno (id INTEGER PRIMARY KEY CHECK (id=1), usuario TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, passhash TEXT NOT NULL, token_version INTEGER NOT NULL DEFAULT 1)")
    else:
        cur.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, categoria TEXT NOT NULL, titulo TEXT NOT NULL, texto TEXT DEFAULT '', enlace TEXT DEFAULT '', icono TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now')))")
        cur.execute("CREATE TABLE IF NOT EXISTS dueno (id INTEGER PRIMARY KEY CHECK (id=1), usuario TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, passhash TEXT NOT NULL, token_version INTEGER NOT NULL DEFAULT 1)")
    conn.commit(); conn.close()

def fetchone(sql, params=(), kind_hint=None):
    conn, kind = db_conn(); cur = conn.cursor()
    cur.execute(sql, params)
    row = cur.fetchone(); conn.close()
    if row is None: return None, kind
    cols = [d[0] for d in cur.description] if cur.description else []
    return dict(zip(cols, row)), kind

def rows_to_dicts(cur, kind):
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]

def hash_pass(password, salt=None):
    if salt is None: salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200000).hex()
    return h, salt

def get_owner():
    row, _ = fetchone("SELECT id, usuario, salt, passhash, token_version FROM dueno WHERE id=1")
    return row

def make_token(owner):
    exp = str(int(time.time()) + 365*24*3600)  # recordar siempre: 1 año
    payload = f"{owner['id']}.{owner['usuario']}.{owner['token_version']}.{exp}"
    sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return payload + "." + sig

def current_owner():
    tok = request.cookies.get(COOKIE, "")
    parts = tok.rsplit(".", 1)
    if len(parts) != 2: return None
    payload, sig = parts
    good = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good): return None
    bits = payload.split(".")
    if len(bits) != 4: return None
    oid, usuario, ver, exp = bits
    try:
        if int(exp) < int(time.time()): return None
    except: return None
    owner = get_owner()
    if not owner: return None
    if str(owner["id"]) != oid or owner["usuario"] != usuario or str(owner["token_version"]) != ver:
        return None
    return owner

def is_owner():
    return current_owner() is not None

def set_session(resp, owner, recordar=True):
    if recordar:
        resp.set_cookie(COOKIE, make_token(owner), max_age=365*24*3600, httponly=True, samesite="Lax", secure=True, path="/")
    else:
        resp.set_cookie(COOKIE, make_token(owner), httponly=True, samesite="Lax", secure=True, path="/")
    return resp

VALID = {"paginas_webs","proyectos","redes_sociales","medio_contacto"}

@app.route("/")
def home():
    return send_from_directory(PUBLIC, "index.html")

@app.route("/fondo-zaynx.jpg")
def fondo():
    return send_from_directory(PUBLIC, "fondo-zaynx.jpg")

@app.route("/api/items", methods=["GET"])
def get_items():
    conn, kind = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, categoria, titulo, texto, enlace, icono FROM items ORDER BY id ASC")
    items = rows_to_dicts(cur, kind); conn.close()
    owner = get_owner()
    return jsonify({"items": items, "dueno": is_owner(), "tiene_dueno": owner is not None, "usuario_dueno": owner["usuario"] if owner else None})

@app.route("/api/register-owner", methods=["POST"])
def register_owner():
    if get_owner() is not None:
        return jsonify({"error":"Ya existe una cuenta de dueño. Inicia sesión."}), 403
    data = request.get_json(silent=True) or {}
    usuario = str(data.get("usuario","")).strip()
    password = str(data.get("password",""))
    if not re.fullmatch(r"[A-Za-z0-9_]{3,32}", usuario):
        return jsonify({"error":"El usuario debe tener 3-32 letras, números o guión bajo."}), 400
    if len(password) < 6:
        return jsonify({"error":"La contraseña debe tener mínimo 6 caracteres."}), 400
    ph, salt = hash_pass(password)
    conn, kind = db_conn(); cur = conn.cursor()
    try:
        # doble seguro: solo si sigue sin existir dueño
        cur.execute("INSERT INTO dueno (id, usuario, salt, passhash, token_version) SELECT 1, %s, %s, %s, 1 WHERE NOT EXISTS (SELECT 1 FROM dueno WHERE id=1)" if kind=="pg" else
                    "INSERT INTO dueno (id, usuario, salt, passhash, token_version) SELECT 1, ?, ?, ?, 1 WHERE NOT EXISTS (SELECT 1 FROM dueno WHERE id=1)",
                    (usuario, salt, ph))
        conn.commit()
    except Exception as e:
        conn.close()
        return jsonify({"error":"No se pudo crear la cuenta: "+str(e)}), 500
    conn.close()
    owner = get_owner()
    if not owner:
        return jsonify({"error":"No se pudo crear la cuenta."}), 500
    resp = jsonify({"ok": True})
    return set_session(resp, owner, bool(data.get("recordar", True)))

@app.route("/api/login", methods=["POST"])
def login():
    owner = get_owner()
    if not owner:
        return jsonify({"error":"Aún no hay cuenta de dueño. Crea la tuya primero."}), 400
    data = request.get_json(silent=True) or {}
    usuario = str(data.get("usuario","")).strip()
    password = str(data.get("password",""))
    if usuario != owner["usuario"]:
        return jsonify({"error":"Usuario o contraseña incorrectos"}), 401
    ph, _ = hash_pass(password, owner["salt"])
    if not hmac.compare_digest(ph, owner["passhash"]):
        return jsonify({"error":"Usuario o contraseña incorrectos"}), 401
    resp = jsonify({"ok": True})
    return set_session(resp, owner, bool(data.get("recordar", True)))

@app.route("/api/logout", methods=["POST"])
def logout():
    resp = jsonify({"ok": True})
    resp.delete_cookie(COOKIE, path="/")
    return resp

@app.route("/api/items", methods=["POST"])
def add_item():
    if not is_owner():
        return jsonify({"error":"Solo el dueño puede añadir. Entra primero con tu cuenta."}), 403
    data = request.get_json(silent=True) or {}
    categoria = str(data.get("categoria","")).strip()
    titulo = str(data.get("titulo","")).strip()
    texto = str(data.get("texto","")).strip()[:300]
    enlace = str(data.get("enlace","")).strip()[:500]
    icono = str(data.get("icono","")).strip()[:10]
    if categoria not in VALID:
        return jsonify({"error":"Categoría no válida"}), 400
    if not titulo:
        return jsonify({"error":"Falta el título"}), 400
    if enlace and not enlace.startswith("https://"):
        return jsonify({"error":"El enlace debe empezar con https://"}), 400
    conn, kind = db_conn(); cur = conn.cursor()
    if kind == "pg":
        cur.execute("INSERT INTO items (categoria,titulo,texto,enlace,icono) VALUES (%s,%s,%s,%s,%s)", (categoria,titulo,texto,enlace,icono))
    else:
        cur.execute("INSERT INTO items (categoria,titulo,texto,enlace,icono) VALUES (?,?,?,?,?)", (categoria,titulo,texto,enlace,icono))
    conn.commit(); conn.close()
    return jsonify({"ok": True})

@app.route("/api/stats")
def stats():
    owner = get_owner()
    return jsonify({"ok": True, "tiene_dueno": owner is not None})

try:
    init_db()
except Exception as e:
    print("init_db error:", e)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    app.run(host="0.0.0.0", port=port)
