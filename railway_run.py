#!/usr/bin/env python3
"""Headless Railway runner for JNL CRAFTS (no interactive CLI / no key prompt)."""
import asyncio
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "webapp"
sys.path.insert(0, str(WEB))
sys.path.insert(0, str(ROOT))

from envloader import load_env
load_env(ROOT / ".env", WEB / ".env")

# Safe defaults to avoid Garena 429 / MajorLogin blocks on cloud IPs
os.environ.setdefault("JNL_LOGIN_CONCURRENCY", "5")
os.environ.setdefault("JNL_LOGIN_START_INTERVAL", "1.0")
os.environ.setdefault("JNL_LOGIN_MIN_INTERVAL", "0.5")
os.environ.setdefault("JNL_EMBEDDED_WORKER", "0")
os.environ.setdefault("JNL_TG_BOT", "0")
os.environ.setdefault("JNL_POOL_MONITOR", "0")
os.environ.setdefault("JNL_TG_BACKUP", "0")
os.environ.setdefault("JNL_ROTATION", "0")

import schema
from runner import Runner

DATA_DIR = Path(os.environ.get("JNL_DATA_DIR", str(WEB / "instance"))).expanduser()
DB_PATH = DATA_DIR / "jnlnalso.db"


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=30000")
    return c


def setup_db_and_accounts():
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
            acc_file = ROOT / "accounts_500.json"
            if acc_file.exists():
                data = json.loads(acc_file.read_text(encoding="utf-8-sig"))
                stamp = _now()
                unique = {}
                for item in data:
                    u = str(item.get("uid") or "").strip()
                    p = str(item.get("password") or "").strip()
                    if u and p:
                        unique[u] = (user_id, u, p, stamp, stamp)
                if unique:
                    db.execute("DELETE FROM bot_accounts WHERE user_id=?", (user_id,))
                    db.executemany(
                        "INSERT OR IGNORE INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) VALUES(?,?,?,'idle',?,?)",
                        list(unique.values()),
                    )
                    db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('accounts_seeded','1')")
                    db.commit()
        rows = db.execute("SELECT * FROM bot_accounts WHERE user_id=? ORDER BY id", (user_id,)).fetchall()
        return user_id, [dict(r) for r in rows]


def parse_map_code(raw: str):
    code = raw.strip().lstrip("#").strip()
    if code.upper().startswith("FREEFIRE"):
        code = code[len("FREEFIRE"):].split("/", 1)[0]
        return code, "CRAFTLAND"
    if len(code) == 36:
        return code, "CRAFTLAND"
    return code.upper(), "BR"


async def tail_logs(user_id: int, run_id: int, runner: Runner):
    last_id = 0
    with _db() as db:
        r = db.execute("SELECT MAX(id) AS m FROM bot_logs WHERE user_id=?", (user_id,)).fetchone()
        if r and r["m"]:
            last_id = int(r["m"])
    while not runner.stopped:
        await asyncio.sleep(3)
        try:
            with _db() as db:
                rows = db.execute(
                    "SELECT id, level, message, created_at FROM bot_logs WHERE user_id=? AND id>? ORDER BY id ASC LIMIT 50",
                    (user_id, last_id),
                ).fetchall()
                for row in rows:
                    last_id = row["id"]
                    print(f"[{row['created_at'][-8:]}] [{row['level'].upper()}] {row['message']}", flush=True)
        except Exception:
            pass


async def main_async():
    raw_map = os.environ.get("MAP_CODE", "#FREEFIRE752D8E21DEF4E869668267F1990E0568Q079").strip()
    map_id, kind = parse_map_code(raw_map)
    match_time = float(os.environ.get("MATCH_TIME", "150"))
    delay = float(os.environ.get("DELAY", "3"))
    rounds = int(os.environ.get("ROUNDS", "999999"))
    concurrency = int(os.environ.get("CONCURRENCY", "15"))
    like_url = os.environ.get("LIKE_API_URL", "https://clientbp.freefireind.in/SendWorkshopLike").strip()

    user_id, accounts = setup_db_and_accounts()
    if not accounts:
        print("ERROR: No accounts found in DB or accounts_500.json!", flush=True)
        sys.exit(1)

    with _db() as db:
        db.execute("UPDATE bot_accounts SET status='idle', fail_streak=0, last_error=NULL WHERE user_id=?", (user_id,))
        cur = db.execute(
            "INSERT INTO match_runs(user_id,map_code,code_type,match_time,delay,rounds,concurrency,status,total_bots,started_at) VALUES(?,?,?,?,?,?,?,'starting',?,?)",
            (user_id, map_id, kind, match_time, delay, rounds, concurrency, len(accounts), _now()),
        )
        run_id = cur.lastrowid
        db.commit()

    print(
        f"=== JNL CRAFTS RAILWAY RUNNER ===\n"
        f"Run #{run_id} | Map: {map_id} ({kind}) | Accounts: {len(accounts)} | "
        f"Concurrency: {concurrency} | MatchTime: {match_time}s | Rounds: {rounds}",
        flush=True,
    )

    runner = Runner(
        run_id=run_id,
        user_id=user_id,
        accounts=accounts,
        map_code=map_id,
        match_time=match_time,
        delay=delay,
        rounds=rounds,
        concurrency=concurrency,
        like_api_url=like_url,
    )
    tail_task = asyncio.create_task(tail_logs(user_id, run_id, runner))
    try:
        await runner.run()
    finally:
        runner.request_stop()
        tail_task.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        print("Stopped.", flush=True)
