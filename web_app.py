#!/usr/bin/env python3
"""JNL CRAFTS — Private Admin Web Control Panel for Railway."""
from __future__ import annotations
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from functools import wraps
from pathlib import Path

from flask import (
    Flask, jsonify, redirect, render_template_string,
    request, session, url_for
)

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "webapp"
sys.path.insert(0, str(WEB))
sys.path.insert(0, str(ROOT))

from envloader import load_env
load_env(ROOT / ".env", WEB / ".env")

os.environ.setdefault("JNL_LOGIN_CONCURRENCY", "5")
os.environ.setdefault("JNL_LOGIN_START_INTERVAL", "1.0")
os.environ.setdefault("JNL_LOGIN_MIN_INTERVAL", "0.5")
os.environ.setdefault("JNL_EMBEDDED_WORKER", "0")
os.environ.setdefault("JNL_TG_BOT", "0")
os.environ.setdefault("JNL_POOL_MONITOR", "0")
os.environ.setdefault("JNL_TG_BACKUP", "0")
os.environ.setdefault("JNL_ROTATION", "0")

import schema
from runner import RunnerManager

DATA_DIR = Path(os.environ.get("JNL_DATA_DIR", str(WEB / "instance"))).expanduser()
DB_PATH = DATA_DIR / "jnlnalso.db"

ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin").strip()
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "JNL-ADMIN-123").strip()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "").strip() or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB upload limit (10,000+ accounts)

manager = RunnerManager()


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=15000")
    # WAL keeps /api/status reads fast while the runner writes logs/status.
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


FAILED_ERROR_SQL = (
    "(status IN ('offline','banned')"
    " OR LOWER(COALESCE(last_error,'')) LIKE '%reject%'"
    " OR LOWER(COALESCE(last_error,'')) LIKE '%ban%'"
    " OR LOWER(COALESCE(last_error,'')) LIKE '%suspend%')"
)


def seed_accounts(db: sqlite3.Connection, user_id: int) -> int:
    """Replace saved accounts with the seed file once (accounts_seeded flag)."""
    acc_file = ROOT / "accounts_500.json"
    if not acc_file.exists():
        return 0
    data = json.loads(acc_file.read_text(encoding="utf-8-sig"))
    stamp = _now()
    unique = {}
    for item in data:
        u = str(item.get("uid") or "").strip()
        p = str(item.get("password") or "").strip()
        if u and p:
            unique[u] = (user_id, u, p, stamp, stamp)
    if not unique:
        return 0
    db.execute("DELETE FROM bot_accounts WHERE user_id=?", (user_id,))
    db.executemany(
        "INSERT OR IGNORE INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) VALUES(?,?,?,'idle',?,?)",
        list(unique.values()),
    )
    db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('accounts_seeded','1')")
    db.commit()
    return len(unique)


def init_db() -> int:
    with _db() as db:
        schema.ensure_schema(db, stamp=_now())
        row = db.execute("SELECT id FROM users WHERE username='__jnl_local__'").fetchone()
        if not row:
            row = db.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if not row:
            cur = db.execute(
                "INSERT INTO users(username,password_hash,role,status,created_at) VALUES('__jnl_local__','x','admin','approved',?)",
                (_now(),),
            )
            db.commit()
            user_id = cur.lastrowid
        else:
            user_id = row["id"]

        seeded = db.execute("SELECT value FROM settings WHERE key='accounts_seeded'").fetchone()
        if not seeded:
            try:
                seed_accounts(db, user_id)
            except Exception as exc:
                db.rollback()
                print(f"[seed] failed: {exc}", flush=True)
        return user_id


OWNER_ID = init_db()


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Unauthorized"}), 401
            return redirect(url_for("login_page"))
        return fn(*args, **kwargs)
    return wrapper


def parse_map_code(raw: str):
    code = (raw or "").strip().lstrip("#").strip()
    if code.upper().startswith("FREEFIRE"):
        code = code[len("FREEFIRE"):].split("/", 1)[0]
        if len(code) != 36:
            raise ValueError("Craftland ID must be 36 characters.")
        return code, "CRAFTLAND"
    if len(code) == 36:
        return code, "CRAFTLAND"
    if len(code) == 6:
        return code.upper(), "BR"
    raise ValueError("Use a 6-char BR code or 36-char Craftland ID (#FREEFIRE...).")


def parse_accounts_text(raw: str) -> list[tuple[str, str]]:
    accounts = []
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            for k in ("accounts", "data", "users", "ids", "list"):
                if isinstance(data.get(k), list):
                    data = data[k]
                    break
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    u = str(item.get("uid") or item.get("id") or "").strip()
                    p = str(item.get("password") or item.get("pass") or "").strip()
                    if u and p:
                        accounts.append((u, p))
                elif isinstance(item, str) and ":" in item:
                    u, p = item.split(":", 1)
                    if u.strip() and p.strip():
                        accounts.append((u.strip(), p.strip()))
    except json.JSONDecodeError:
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = re.split(r"[\s|:,]+", line, maxsplit=1)
            if len(parts) == 2 and all(parts):
                accounts.append((parts[0].strip(), parts[1].strip()))
    unique = {u: (u, p) for u, p in accounts}
    return list(unique.values())


LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Login — JNL CRAFTS</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#090d16;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
  .card{background:#111827;border:1px solid #1e293b;border-radius:16px;padding:28px;width:100%;max-width:380px;box-shadow:0 20px 40px rgba(0,0,0,.5)}
  h1{font-size:22px;color:#22d3ee;text-align:center;letter-spacing:2px;margin-bottom:6px}
  p.sub{font-size:12px;color:#94a3b8;text-align:center;margin-bottom:22px}
  label{display:block;font-size:12px;color:#94a3b8;margin-bottom:6px;margin-top:12px}
  input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font-size:15px;outline:none}
  input:focus{border-color:#22d3ee}
  button{width:100%;margin-top:20px;padding:12px;border:none;border-radius:10px;background:#06b6d4;color:#042f2e;font-weight:700;font-size:15px;cursor:pointer}
  button:hover{background:#22d3ee}
  .err{background:#450a0a;border:1px solid #dc2626;color:#fca5a5;padding:10px;border-radius:8px;font-size:13px;margin-bottom:12px;text-align:center}
</style>
</head>
<body>
<div class="card">
  <h1>JNL CRAFTS</h1>
  <p class="sub">PRIVATE ADMIN CONTROL PANEL</p>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  <form method="POST">
    <label>Admin Username</label>
    <input type="text" name="username" required autocomplete="username" placeholder="Enter username">
    <label>Admin Password</label>
    <input type="password" name="password" required autocomplete="current-password" placeholder="Enter password">
    <button type="submit">LOGIN</button>
  </form>
</div>
</body>
</html>"""

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>JNL CRAFTS — Admin Panel</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#090d16;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:14px;max-width:980px;margin:0 auto}
  .top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;padding:14px 16px;background:#111827;border:1px solid #1e293b;border-radius:14px}
  .brand{font-size:18px;font-weight:800;color:#22d3ee;letter-spacing:1.5px}
  .badge{font-size:12px;padding:4px 10px;border-radius:999px;font-weight:700}
  .b-run{background:#052e16;color:#4ade80;border:1px solid #16a34a}
  .b-idle{background:#1e293b;color:#94a3b8;border:1px solid #334155}
  .logout{color:#f87171;text-decoration:none;font-size:13px;font-weight:600;margin-left:12px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:12px;text-align:center}
  .stat .v{font-size:22px;font-weight:800;color:#38bdf8}
  .stat .k{font-size:11px;color:#94a3b8;margin-top:2px;text-transform:uppercase}
  .card{background:#111827;border:1px solid #1e293b;border-radius:14px;padding:16px;margin-bottom:16px}
  .card h2{font-size:15px;color:#22d3ee;margin-bottom:12px;display:flex;justify-content:space-between;align-items:center}
  .row{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
  label{display:block;font-size:12px;color:#94a3b8;margin-bottom:4px;margin-top:8px}
  input,textarea,select{width:100%;padding:10px 12px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font-size:14px;outline:none}
  input:focus,textarea:focus{border-color:#22d3ee}
  .btns{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
  button{padding:11px 18px;border:none;border-radius:10px;font-weight:700;font-size:14px;cursor:pointer}
  .btn-start{background:#10b981;color:#022c22;flex:1}
  .btn-stop{background:#ef4444;color:#fff;flex:1}
  .btn-blue{background:#06b6d4;color:#042f2e}
  .btn-danger{background:#7f1d1d;color:#fecaca}
  .toast{padding:10px 14px;border-radius:10px;margin-bottom:14px;font-size:13px;display:none}
  .t-ok{background:#052e16;border:1px solid #16a34a;color:#86efac}
  .t-err{background:#450a0a;border:1px solid #dc2626;color:#fca5a5}
  .logs{background:#020617;border:1px solid #1e293b;border-radius:10px;padding:12px;height:280px;overflow-y:auto;font-family:ui-monospace,monospace;font-size:12px;line-height:1.5}
  .l-ok{color:#4ade80}.l-warn{color:#facc15}.l-err{color:#f87171}.l-info{color:#cbd5e1}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{padding:8px 6px;border-bottom:1px solid #1e293b;text-align:left}
  th{color:#94a3b8}
  .btn-sm{padding:5px 10px;font-size:11px;border-radius:8px;background:#7f1d1d;color:#fecaca}
  .st-idle{color:#94a3b8}.st-online{color:#4ade80}.st-offline{color:#f87171}.st-banned{color:#f472b6}
  .acc-wrap{max-height:320px;overflow-y:auto;overflow-x:auto}
  .muted{color:#64748b}
</style>
</head>
<body>
<div class="top">
  <div class="brand">JNL CRAFTS</div>
  <div>
    <span id="runBadge" class="badge b-idle">IDLE</span>
    <a class="logout" href="/logout">Logout</a>
  </div>
</div>

<div id="toast" class="toast"></div>

<div class="grid">
  <div class="stat"><div class="v" id="sTotal">0</div><div class="k">Total Accounts</div></div>
  <div class="stat"><div class="v" id="sPlaying" style="color:#4ade80">0</div><div class="k">Playing</div></div>
  <div class="stat"><div class="v" id="sJoined" style="color:#a78bfa">0</div><div class="k">Joined</div></div>
  <div class="stat"><div class="v" id="sPoints" style="color:#facc15">0</div><div class="k">Points</div></div>
  <div class="stat"><div class="v" id="sLikes" style="color:#f472b6">0</div><div class="k">Likes</div></div>
</div>

<div class="card">
  <h2>1. Start / Stop Session</h2>
  <label>Map Code (Craftland #FREEFIRE... or 6-char BR)</label>
  <input id="mapCode" value="#FREEFIRE752D8E21DEF4E869668267F1990E0568Q079" placeholder="#FREEFIRE...">
  <div class="row">
    <div><label>Match Duration (sec)</label><input id="matchTime" type="number" value="150"></div>
    <div><label>Delay (sec)</label><input id="delay" type="number" value="3"></div>
    <div><label>Rounds</label><input id="rounds" type="number" value="999999"></div>
    <div><label>Parallel Accounts</label><input id="concurrency" type="number" value="15"></div>
  </div>
  <div class="btns">
    <button class="btn-start" onclick="startSession()">▶ START SESSION</button>
    <button class="btn-stop" onclick="stopSession()">■ STOP SESSION</button>
  </div>
</div>

<div class="card">
  <h2>2. Add / Replace Accounts (1,000 – 10,000+ supported)</h2>
  <label>Upload JSON or TXT file</label>
  <input id="accFile" type="file" accept=".json,.txt">
  <label>Or Paste Accounts (JSON or uid:password per line)</label>
  <textarea id="accText" rows="4" placeholder='[{"uid":"...","password":"..."}] or uid:password'></textarea>
  <div class="row" style="margin-top:8px">
    <div>
      <label>Import Mode</label>
      <select id="accMode">
        <option value="append">Add to Existing (Append)</option>
        <option value="replace">Replace All Accounts</option>
      </select>
    </div>
  </div>
  <div class="btns">
    <button class="btn-blue" onclick="uploadAccounts()">⬆ UPLOAD / ADD ACCOUNTS</button>
    <button class="btn-danger" onclick="clearAccounts()">🗑 CLEAR ALL ACCOUNTS</button>
  </div>
</div>

<div class="card">
  <h2>3. Manage Accounts <span style="font-size:11px;color:#94a3b8" id="accInfo"></span></h2>
  <div class="btns" style="margin-top:0">
    <button class="btn-danger" onclick="deleteFailedAccounts()">🗑 DELETE REJECTED / FAILED ACCOUNTS</button>
  </div>
  <div class="acc-wrap" style="margin-top:12px">
    <table>
      <thead><tr><th>ID</th><th>UID</th><th>Status</th><th>Last Error</th><th>Joined</th><th>Action</th></tr></thead>
      <tbody id="accBody"></tbody>
    </table>
  </div>
</div>

<div class="card">
  <h2>4. Live Logs <span style="font-size:11px;color:#94a3b8" id="runInfo">Auto-refresh 1s</span></h2>
  <div id="logsBox" class="logs">Waiting for logs...</div>
</div>

<div class="card">
  <h2>5. Recent Run History</h2>
  <div style="overflow-x:auto">
    <table>
      <thead><tr><th>ID</th><th>Map</th><th>Status</th><th>Joined</th><th>Points</th><th>Started</th></tr></thead>
      <tbody id="histBody"></tbody>
    </table>
  </div>
</div>

<script>
function showToast(msg, ok=true){
  const t=document.getElementById('toast');
  t.textContent=msg;
  t.className='toast '+(ok?'t-ok':'t-err');
  t.style.display='block';
  setTimeout(()=>{t.style.display='none'},5000);
}

async function startSession(){
  const body={
    map_code:document.getElementById('mapCode').value,
    match_time:Number(document.getElementById('matchTime').value||150),
    delay:Number(document.getElementById('delay').value||3),
    rounds:Number(document.getElementById('rounds').value||1),
    concurrency:Number(document.getElementById('concurrency').value||15)
  };
  const r=await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json();
  showToast(j.message||j.error, j.ok);
  refresh();
}

async function stopSession(){
  const r=await fetch('/api/stop',{method:'POST'});
  const j=await r.json();
  showToast(j.message||j.error, j.ok);
  refresh();
}

async function uploadAccounts(){
  const fd=new FormData();
  const f=document.getElementById('accFile').files[0];
  const txt=document.getElementById('accText').value.trim();
  fd.append('mode', document.getElementById('accMode').value);
  if(f) fd.append('file', f);
  else if(txt) fd.append('text', txt);
  else { showToast('Please select a file or paste accounts first.', false); return; }
  const r=await fetch('/api/accounts/import',{method:'POST',body:fd});
  const j=await r.json();
  showToast(j.message||j.error, j.ok);
  if(j.ok){ document.getElementById('accFile').value=''; document.getElementById('accText').value=''; }
  refresh();
}

async function clearAccounts(){
  if(!confirm('Delete ALL saved accounts?')) return;
  const r=await fetch('/api/accounts/clear',{method:'POST'});
  const j=await r.json();
  showToast(j.message||j.error, j.ok);
  refresh();
}

async function deleteAccount(id, uid){
  if(!confirm('Delete account '+uid+'?')) return;
  const r=await fetch('/api/accounts/delete/'+id,{method:'POST'});
  const j=await r.json();
  showToast(j.message||j.error, j.ok);
  refresh();
}

async function deleteFailedAccounts(){
  if(!confirm('Delete all offline / rejected / failed accounts?')) return;
  const r=await fetch('/api/accounts/delete-failed',{method:'POST'});
  const j=await r.json();
  showToast(j.message||j.error, j.ok);
  refresh();
}

function esc(s){
  return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

async function refresh(){
  try{
    const [sr, ar]=await Promise.all([fetch('/api/status'), fetch('/api/accounts')]);
    if(sr.status===401){ window.location='/login'; return; }
    const d=await sr.json();
    document.getElementById('sTotal').textContent=d.counts.total;
    document.getElementById('sPlaying').textContent=d.counts.playing;
    document.getElementById('sJoined').textContent=d.latest ? (d.latest.joined+'/'+d.latest.total_bots) : '0';
    document.getElementById('sPoints').textContent=d.latest ? d.latest.points : 0;
    document.getElementById('sLikes').textContent=d.likes||0;
    const b=document.getElementById('runBadge');
    b.textContent=d.running?'RUNNING':'IDLE';
    b.className='badge '+(d.running?'b-run':'b-idle');
    if(d.latest){
      document.getElementById('runInfo').textContent='Run #'+d.latest.id+' · '+d.latest.status.toUpperCase();
    }
    const lb=document.getElementById('logsBox');
    lb.innerHTML=d.logs.map(l=>{
      const cls=l.level==='ok'?'l-ok':(l.level==='warn'?'l-warn':(l.level==='error'?'l-err':'l-info'));
      return `<div class="${cls}">[${l.time}] [${l.level.toUpperCase()}] ${l.message.replace(/</g,'&lt;')}</div>`;
    }).join('') || '<div class="l-info">No logs yet.</div>';
    lb.scrollTop=lb.scrollHeight;

    document.getElementById('histBody').innerHTML=d.history.map(h=>
      `<tr><td>#${h.id}</td><td>${h.map_code.slice(0,12)}...</td><td>${h.status}</td><td>${h.joined}/${h.total_bots}</td><td>${h.points}</td><td>${h.started_at}</td></tr>`
    ).join('');

    if(ar.ok){
      const a=await ar.json();
      const list=a.accounts||[];
      document.getElementById('accInfo').textContent=list.length+' saved · '+a.failed+' failed/rejected';
      document.getElementById('accBody').innerHTML=list.map(x=>
        `<tr><td>#${x.id}</td><td>${esc(x.uid)}</td>`+
        `<td class="st-${esc(x.status)}">${esc(x.status)}</td>`+
        `<td class="muted">${esc((x.last_error||'').slice(0,120))}</td>`+
        `<td>${x.matches_joined||0}</td>`+
        `<td><button class="btn-sm" onclick="deleteAccount(${x.id}, '${esc(x.uid)}')">Delete</button></td></tr>`
      ).join('') || '<tr><td colspan="6" class="muted">No accounts saved.</td></tr>';
    }
  }catch(e){}
}
refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>"""


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if session.get("admin_logged_in"):
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = (request.form.get("password") or "").strip()
        if hmac.compare_digest(u, ADMIN_USER) and hmac.compare_digest(p, ADMIN_PASS):
            session["admin_logged_in"] = True
            return redirect(url_for("dashboard"))
        error = "Invalid Admin Username or Password"
    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/")
@login_required
def dashboard():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/status")
@login_required
def api_status():
    with _db() as db:
        c = db.execute(
            "SELECT COUNT(*) total, SUM(status='idle') idle, SUM(status='online') playing, SUM(status='offline') offline FROM bot_accounts WHERE user_id=?",
            (OWNER_ID,),
        ).fetchone()
        latest = db.execute(
            "SELECT id,map_code,code_type,status,joined,total_bots,points,started_at FROM match_runs WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (OWNER_ID,),
        ).fetchone()
        logs = db.execute(
            "SELECT level,message,created_at FROM bot_logs WHERE user_id=? ORDER BY id DESC LIMIT 60",
            (OWNER_ID,),
        ).fetchall()
        hist = db.execute(
            "SELECT id,map_code,status,joined,total_bots,points,started_at FROM match_runs WHERE user_id=? ORDER BY id DESC LIMIT 15",
            (OWNER_ID,),
        ).fetchall()
    return jsonify({
        "ok": True,
        "running": manager.is_running(OWNER_ID),
        "likes": manager.activity_counts(OWNER_ID).get("likes", 0),
        "counts": {
            "total": c["total"] or 0,
            "idle": c["idle"] or 0,
            "playing": c["playing"] or 0,
            "offline": c["offline"] or 0,
        },
        "latest": dict(latest) if latest else None,
        "logs": [
            {"level": (r["level"] or "info").lower(), "message": r["message"], "time": (r["created_at"] or "")[-8:]}
            for r in reversed(logs)
        ],
        "history": [dict(r) for r in hist],
    })


@app.route("/api/start", methods=["POST"])
@login_required
def api_start():
    if manager.is_running(OWNER_ID):
        return jsonify({"ok": False, "error": "Session is already running! Stop it first."}), 400
    data = request.get_json(silent=True) or {}
    try:
        map_id, kind = parse_map_code(data.get("map_code", ""))
        match_time = max(10.0, min(86400.0, float(data.get("match_time", 150))))
        delay = max(0.0, min(86400.0, float(data.get("delay", 3))))
        rounds = max(1, min(999999999, int(data.get("rounds", 1))))
        concurrency = max(1, min(5000, int(data.get("concurrency", 15))))
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Invalid settings: {exc}"}), 400

    with _db() as db:
        rows = db.execute("SELECT * FROM bot_accounts WHERE user_id=? ORDER BY id", (OWNER_ID,)).fetchall()
        if not rows:
            return jsonify({"ok": False, "error": "No accounts in database. Upload accounts first!"}), 400
        stamp = _now()
        db.execute("UPDATE bot_accounts SET status='idle',fail_streak=0,last_error=NULL WHERE user_id=?", (OWNER_ID,))
        cur = db.execute(
            "INSERT INTO match_runs(user_id,map_code,code_type,match_time,delay,rounds,concurrency,status,total_bots,started_at) VALUES(?,?,?,?,?,?,?,'starting',?,?)",
            (OWNER_ID, map_id, kind, match_time, delay, rounds, concurrency, len(rows), stamp),
        )
        run_id = cur.lastrowid
        db.commit()

    accounts = [dict(r) for r in rows]
    try:
        manager.start(
            run_id=run_id,
            user_id=OWNER_ID,
            accounts=accounts,
            map_code=map_id,
            match_time=match_time,
            delay=delay,
            rounds=rounds,
            concurrency=concurrency,
            like_api_url=os.environ.get("LIKE_API_URL", "https://clientbp.freefireind.in/SendWorkshopLike").strip(),
        )
        return jsonify({"ok": True, "message": f"Run #{run_id} started with {len(accounts)} accounts!"})
    except Exception as exc:
        with _db() as db:
            db.execute("UPDATE match_runs SET status='failed',stopped_at=?,error=? WHERE id=?", (_now(), str(exc), run_id))
            db.commit()
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/stop", methods=["POST"])
@login_required
def api_stop():
    if manager.is_running(OWNER_ID):
        # Do not block the HTTP response while tasks/writer wind down.
        manager.stop(OWNER_ID, wait=0.25)
        return jsonify({"ok": True, "message": "Session stopped."})
    return jsonify({"ok": True, "message": "No active session running."})


@app.route("/api/accounts/import", methods=["POST"])
@login_required
def api_accounts_import():
    mode = (request.form.get("mode") or "append").strip().lower()
    raw = ""
    if "file" in request.files and request.files["file"].filename:
        raw = request.files["file"].read().decode("utf-8-sig", errors="ignore")
    else:
        raw = request.form.get("text") or ""

    accounts = parse_accounts_text(raw)
    if not accounts:
        return jsonify({"ok": False, "error": "No valid UID/password pairs found."}), 400

    stamp = _now()
    with _db() as db:
        if mode == "replace":
            db.execute("DELETE FROM bot_accounts WHERE user_id=?", (OWNER_ID,))
        db.executemany(
            "INSERT OR REPLACE INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) VALUES(?,?,?,'idle',?,?)",
            [(OWNER_ID, u, p, stamp, stamp) for u, p in accounts],
        )
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('accounts_seeded','1')")
        db.commit()
        total = db.execute("SELECT COUNT(*) FROM bot_accounts WHERE user_id=?", (OWNER_ID,)).fetchone()[0]
    action = "Replaced with" if mode == "replace" else "Added"
    return jsonify({"ok": True, "message": f"{action} {len(accounts)} accounts. Total now: {total}"})


@app.route("/api/accounts/clear", methods=["POST"])
@login_required
def api_accounts_clear():
    if manager.is_running(OWNER_ID):
        return jsonify({"ok": False, "error": "Stop the running session before clearing accounts."}), 400
    with _db() as db:
        db.execute("DELETE FROM bot_accounts WHERE user_id=?", (OWNER_ID,))
        # Keep the seed flag set so old seed accounts never come back on restart.
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('accounts_seeded','1')")
        db.commit()
    return jsonify({"ok": True, "message": "All accounts deleted."})


@app.route("/api/accounts", methods=["GET"])
@login_required
def api_accounts_list():
    with _db() as db:
        rows = db.execute(
            "SELECT id,uid,status,last_error,matches_joined,updated_at FROM bot_accounts WHERE user_id=? ORDER BY id LIMIT 1000",
            (OWNER_ID,),
        ).fetchall()
        failed = db.execute(
            f"SELECT COUNT(*) FROM bot_accounts WHERE user_id=? AND {FAILED_ERROR_SQL}",
            (OWNER_ID,),
        ).fetchone()[0]
    return jsonify({
        "ok": True,
        "accounts": [dict(r) for r in rows],
        "failed": failed or 0,
    })


@app.route("/api/accounts/delete/<int:account_id>", methods=["POST"])
@login_required
def api_accounts_delete(account_id: int):
    if manager.is_running(OWNER_ID):
        return jsonify({"ok": False, "error": "Stop the running session before deleting accounts."}), 400
    with _db() as db:
        row = db.execute(
            "SELECT uid FROM bot_accounts WHERE id=? AND user_id=?",
            (account_id, OWNER_ID),
        ).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "Account not found."}), 404
        db.execute("DELETE FROM bot_accounts WHERE id=? AND user_id=?", (account_id, OWNER_ID))
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('accounts_seeded','1')")
        db.commit()
        total = db.execute("SELECT COUNT(*) FROM bot_accounts WHERE user_id=?", (OWNER_ID,)).fetchone()[0]
    return jsonify({"ok": True, "message": f"Account {row['uid']} deleted. Total now: {total}"})


@app.route("/api/accounts/delete-failed", methods=["POST"])
@login_required
def api_accounts_delete_failed():
    if manager.is_running(OWNER_ID):
        return jsonify({"ok": False, "error": "Stop the running session before deleting accounts."}), 400
    with _db() as db:
        cur = db.execute(
            f"DELETE FROM bot_accounts WHERE user_id=? AND {FAILED_ERROR_SQL}",
            (OWNER_ID,),
        )
        deleted = cur.rowcount or 0
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('accounts_seeded','1')")
        db.commit()
        total = db.execute("SELECT COUNT(*) FROM bot_accounts WHERE user_id=?", (OWNER_ID,)).fetchone()[0]
    if deleted == 0:
        return jsonify({"ok": True, "message": f"No rejected/failed accounts found. Total: {total}"})
    return jsonify({"ok": True, "message": f"Deleted {deleted} rejected/failed account(s). Total now: {total}"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port, debug=False)
