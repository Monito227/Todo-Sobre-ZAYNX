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
        cur.execute("CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK (id=1), titulo TEXT DEFAULT '', descripcion TEXT DEFAULT '', pie TEXT DEFAULT '')")
        cur.execute("CREATE TABLE IF NOT EXISTS categorias_extra (slug TEXT PRIMARY KEY, titulo TEXT NOT NULL, icono TEXT DEFAULT '', subtitulo TEXT DEFAULT '', orden INTEGER DEFAULT 99)")
        cur.execute("CREATE TABLE IF NOT EXISTS categorias_borradas (slug TEXT PRIMARY KEY)")
    else:
        cur.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, categoria TEXT NOT NULL, titulo TEXT NOT NULL, texto TEXT DEFAULT '', enlace TEXT DEFAULT '', icono TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now')))")
        cur.execute("CREATE TABLE IF NOT EXISTS dueno (id INTEGER PRIMARY KEY CHECK (id=1), usuario TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, passhash TEXT NOT NULL, token_version INTEGER NOT NULL DEFAULT 1)")
        cur.execute("CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK (id=1), titulo TEXT DEFAULT '', descripcion TEXT DEFAULT '', pie TEXT DEFAULT '')")
        cur.execute("CREATE TABLE IF NOT EXISTS categorias_extra (slug TEXT PRIMARY KEY, titulo TEXT NOT NULL, icono TEXT DEFAULT '', subtitulo TEXT DEFAULT '', orden INTEGER DEFAULT 99)")
        cur.execute("CREATE TABLE IF NOT EXISTS categorias_borradas (slug TEXT PRIMARY KEY)")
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
    return jsonify({"items": items, "config": get_config(), "categorias": get_categorias(), "dueno": is_owner(), "tiene_dueno": owner is not None, "usuario_dueno": owner["usuario"] if owner else None})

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
    if categoria not in VALID and categoria not in [c["slug"] for c in get_categorias()]:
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


BASE_CATS = [
    {"slug":"paginas_webs","titulo":"Páginas webs","icono":"🌐","subtitulo":""},
    {"slug":"proyectos","titulo":"Proyectos","icono":"🚀","subtitulo":""},
    {"slug":"redes_sociales","titulo":"Redes sociales","icono":"📱","subtitulo":""},
    {"slug":"medio_contacto","titulo":"Medio de contacto","icono":"💬","subtitulo":""},
]

def get_config():
    row, _ = fetchone("SELECT titulo, descripcion, pie FROM config WHERE id=1")
    if not row:
        return {"titulo":"✨ ZAYNX ✨","descripcion":"Soy alguien que le gusta hacer páginas webs por diversión y que le gustaría ser famoso. Me gusta Minecraft, a veces hago juegos en Roblox, y ZAYNX es mi empresa.","pie":"Creando mi propia empresa ✨ ZAYNX ✨"}
    return {k: (row.get(k) or "") for k in ("titulo","descripcion","pie")}

def get_categorias():
    conn, kind = db_conn(); cur = conn.cursor()
    cur.execute("SELECT slug, titulo, icono, subtitulo FROM categorias_extra ORDER BY orden ASC, slug ASC")
    extra = rows_to_dicts(cur, kind); conn.close()
    conn, kind = db_conn(); cur = conn.cursor()
    cur.execute("SELECT slug FROM categorias_borradas")
    borradas = set(r[0] for r in cur.fetchall()); conn.close()
    return [c for c in BASE_CATS if c["slug"] not in borradas] + extra

@app.route("/api/config", methods=["POST"])
def save_config():
    if not is_owner():
        return jsonify({"error":"Solo el dueño puede cambiar la página."}), 403
    data = request.get_json(silent=True) or {}
    titulo = str(data.get("titulo","")).strip()[:120]
    descripcion = str(data.get("descripcion","")).strip()[:600]
    pie = str(data.get("pie","")).strip()[:250]
    conn, kind = db_conn(); cur = conn.cursor()
    if kind == "pg":
        cur.execute("INSERT INTO config (id,titulo,descripcion,pie) VALUES (1,%s,%s,%s) ON CONFLICT (id) DO UPDATE SET titulo=EXCLUDED.titulo, descripcion=EXCLUDED.descripcion, pie=EXCLUDED.pie", (titulo,descripcion,pie))
    else:
        cur.execute("INSERT INTO config (id,titulo,descripcion,pie) VALUES (1,?,?,?) ON CONFLICT(id) DO UPDATE SET titulo=excluded.titulo, descripcion=excluded.descripcion, pie=excluded.pie", (titulo,descripcion,pie))
    conn.commit(); conn.close()
    return jsonify({"ok": True})

@app.route("/api/categorias", methods=["POST"])
def add_categoria():
    if not is_owner():
        return jsonify({"error":"Solo el dueño puede crear categorías."}), 403
    data = request.get_json(silent=True) or {}
    slug = str(data.get("slug","")).strip()
    titulo = str(data.get("titulo","")).strip()[:80]
    icono = str(data.get("icono","")).strip()[:10]
    subtitulo = str(data.get("subtitulo","")).strip()[:250]
    if not titulo or not slug:
        return jsonify({"error":"Falta el nombre de la categoría."}), 400
    if slug in [c["slug"] for c in get_categorias()]:
        return jsonify({"error":"Esa categoría ya existe."}), 400
    conn, kind = db_conn(); cur = conn.cursor()
    try:
        if kind == "pg":
            cur.execute("INSERT INTO categorias_extra (slug,titulo,icono,subtitulo) VALUES (%s,%s,%s,%s)", (slug,titulo,icono,subtitulo))
        else:
            cur.execute("INSERT INTO categorias_extra (slug,titulo,icono,subtitulo) VALUES (?,?,?,?)", (slug,titulo,icono,subtitulo))
        conn.commit()
    except Exception:
        conn.close()
        return jsonify({"error":"Esa categoría ya existe o hubo un error."}), 400
    conn.close()
    return jsonify({"ok": True, "slug": slug})

@app.route("/api/categorias/<slug>", methods=["DELETE"])
def del_categoria(slug):
    if not is_owner():
        return jsonify({"error":"Solo el dueño puede borrar categorías."}), 403
    conn, kind = db_conn(); cur = conn.cursor()
    cur.execute("DELETE FROM items WHERE categoria=%s" if kind=="pg" else "DELETE FROM items WHERE categoria=?", (slug,))
    if slug in [c["slug"] for c in BASE_CATS]:
        if kind == "pg":
            cur.execute("INSERT INTO categorias_borradas (slug) VALUES (%s) ON CONFLICT (slug) DO NOTHING", (slug,))
        else:
            cur.execute("INSERT OR IGNORE INTO categorias_borradas (slug) VALUES (?)", (slug,))
    else:
        cur.execute("DELETE FROM categorias_extra WHERE slug=%s" if kind=="pg" else "DELETE FROM categorias_extra WHERE slug=?", (slug,))
    conn.commit(); conn.close()
    return jsonify({"ok": True})

@app.route("/api/items/<int:item_id>", methods=["DELETE"])
def del_item(item_id):
    if not is_owner():
        return jsonify({"error":"Solo el dueño puede borrar."}), 403
    conn, kind = db_conn(); cur = conn.cursor()
    cur.execute("DELETE FROM items WHERE id=%s" if kind=="pg" else "DELETE FROM items WHERE id=?", (item_id,))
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
