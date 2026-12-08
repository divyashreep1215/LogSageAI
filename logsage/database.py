"""SQLite investigation history and SHA-256 keyed Groq response cache."""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent.parent / "logsage_history.db"
MAX_INPUT_CHARS = 3000

def normalize_log_content(log):
    if not isinstance(log, str):
        raise ValueError("Log content must be text.")
    normalized = "\n".join(line.rstrip() for line in log.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
    return normalized[:MAX_INPUT_CHARS]

def groq_cache_key(log, model):
    normalized = normalize_log_content(log)
    model_id = model.strip() if isinstance(model, str) else ""
    return hashlib.sha256((model_id + "\0" + normalized).encode("utf-8")).hexdigest()

def connect(db_path=DEFAULT_DB):
    con = sqlite3.connect(str(db_path))
    try:
        con.row_factory = sqlite3.Row
        con.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
            original_log TEXT NOT NULL, error_type TEXT NOT NULL, severity TEXT NOT NULL,
            analysis_json TEXT NOT NULL, source TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS groq_analysis_cache (
            cache_key TEXT PRIMARY KEY,
            model_id TEXT NOT NULL,
            analysis_json TEXT NOT NULL,
            usage_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        )""")
        con.commit()
        return con
    except Exception:
        con.close()
        raise

def save_investigation(original_log, analysis, source="rules", db_path=DEFAULT_DB):
    with closing(connect(db_path)) as con:
        with con:
            cur = con.execute("INSERT INTO investigations(original_log,error_type,severity,analysis_json,source) VALUES(?,?,?,?,?)",
                (original_log, analysis.get("error_type", analysis.get("category", "Unknown")),
                 analysis.get("severity", "Unknown"), json.dumps(analysis), source))
            return cur.lastrowid

def list_investigations(db_path=DEFAULT_DB):
    with closing(connect(db_path)) as con:
        rows = con.execute("SELECT * FROM investigations ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]

def delete_investigation(record_id, db_path=DEFAULT_DB):
    with closing(connect(db_path)) as con:
        with con:
            cur = con.execute("DELETE FROM investigations WHERE id=?", (record_id,))
            return cur.rowcount > 0

def get_groq_cache(log, model, db_path=DEFAULT_DB):
    key = groq_cache_key(log, model)
    with closing(connect(db_path)) as con:
        row = con.execute("SELECT analysis_json,usage_json FROM groq_analysis_cache WHERE cache_key=?", (key,)).fetchone()
    if row is None:
        return None
    try:
        analysis, usage = json.loads(row["analysis_json"]), json.loads(row["usage_json"])
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(analysis, dict) or not isinstance(usage, dict):
        return None
    return {"analysis": analysis, "usage": usage}

def save_groq_cache(log, model, analysis, usage, db_path=DEFAULT_DB):
    key = groq_cache_key(log, model)
    with closing(connect(db_path)) as con:
        with con:
            con.execute("""INSERT INTO groq_analysis_cache(cache_key,model_id,analysis_json,usage_json)
                VALUES(?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET
                analysis_json=excluded.analysis_json, usage_json=excluded.usage_json""",
                (key, model.strip(), json.dumps(analysis), json.dumps(usage)))

