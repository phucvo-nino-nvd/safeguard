from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from contextvars import ContextVar
from typing import TYPE_CHECKING, Optional


from common.config import ROOT, Config
from common.store.sqlite import SQLiteStore, utc_timestamp
from common import config as settings

if TYPE_CHECKING:
    from common.schema import AnalysisResult

MEDIA_DIR = ROOT / "store" / "data" / "sessions_media"
CURRENT_USER: ContextVar[Optional[str]] = ContextVar("current_user", default=None)
RESULT_VERSION = 11
SESSIONS_DDL = """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, title TEXT, created TEXT NOT NULL, updated TEXT NOT NULL,
                titled INTEGER NOT NULL DEFAULT 0, user_id TEXT);
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL, role TEXT NOT NULL,
                content TEXT, tool_calls TEXT, tool_name TEXT, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY, session_id TEXT NOT NULL, artifact_id TEXT,
                filename TEXT, kind TEXT, bytes_ref TEXT, created TEXT NOT NULL,
                text TEXT,       -- evidence text as the extractor reads it ([left]/[right] tagged)
                artifact TEXT);  -- full structured artifact (JSON): links+source, phones, OCR meta
            CREATE TABLE IF NOT EXISTS facts (  -- append-only: one row per extraction = one version
                id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                facts TEXT NOT NULL, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS explorations (
                session_id TEXT PRIMARY KEY, based_on TEXT NOT NULL, data TEXT NOT NULL, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS assessments (
                session_id TEXT PRIMARY KEY, stamp TEXT NOT NULL, data TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_msg_session ON messages(session_id);
            CREATE INDEX IF NOT EXISTS idx_att_session ON attachments(session_id);
            CREATE INDEX IF NOT EXISTS idx_att_session_art ON attachments(session_id, artifact_id);
            CREATE INDEX IF NOT EXISTS idx_att_bytes_ref ON attachments(bytes_ref);
            CREATE INDEX IF NOT EXISTS idx_facts_session ON facts(session_id);
            CREATE INDEX IF NOT EXISTS idx_sess_updated ON sessions(updated);
            """


class SessionStore(SQLiteStore):
    _init_lock = threading.Lock()
    _initialized: set[str] = set()

    def __init__(self, config: Config):
        super().__init__(ROOT / config.assistant.db_path)

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(SESSIONS_DDL)
        have = {r[1] for r in conn.execute("PRAGMA table_info(attachments)")}
        for col in ("text", "artifact", "result"):
            if col not in have:
                conn.execute(f"ALTER TABLE attachments ADD COLUMN {col} TEXT")
        if "result_v" not in have:
            conn.execute("ALTER TABLE attachments ADD COLUMN result_v INTEGER")
        for table, col in (("attachments", "sha256"), ("facts", "based_on"), ("facts", "model")):
            if col in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
                conn.execute(f"ALTER TABLE {table} DROP COLUMN {col}")
        scols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        if "titled" not in scols:
            conn.execute("ALTER TABLE sessions ADD COLUMN titled INTEGER NOT NULL DEFAULT 0")
        if "user_id" not in scols:
            conn.execute("ALTER TABLE sessions ADD COLUMN user_id TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sess_user ON sessions(user_id, updated)")
        conn.commit()

    def create_session(self, title: Optional[str] = None, *, titled: bool = False, sid: Optional[str] = None) -> dict:
        sid, now = sid or uuid.uuid4().hex[:16], utc_timestamp()
        title = title or "New session"
        conn = self.connect()
        user = CURRENT_USER.get()
        conn.execute(
            "INSERT INTO sessions(id,title,created,updated,titled,user_id) VALUES(?,?,?,?,?,?)",
            (sid, title, now, now, 1 if titled else 0, user),
        )
        conn.commit()
        total = conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id IS ?", (user,)).fetchone()[0]
        if total > 150:
            self.prune_old_sessions(150)
        return {"id": sid, "title": title, "created": now, "updated": now}

    def list_sessions(self) -> list[dict]:
        user = CURRENT_USER.get()
        rows = self.connect().execute(
            "SELECT id,title,created,updated FROM sessions WHERE ? IS NULL OR user_id=? ORDER BY updated DESC",
            (user, user)).fetchall()
        return [{"id": r[0], "title": r[1], "created": r[2], "updated": r[3]} for r in rows]

    def get_session(self, sid: str) -> Optional[dict]:
        user = CURRENT_USER.get()
        r = self.connect().execute(
            "SELECT id,title,created,updated FROM sessions WHERE id=? AND (? IS NULL OR user_id=?)",
            (sid, user, user)).fetchone()
        return {"id": r[0], "title": r[1], "created": r[2], "updated": r[3]} if r else None

    def delete_session(self, sid: str) -> bool:
        conn = self.connect()
        refs = [r for (r,) in conn.execute("SELECT bytes_ref FROM attachments WHERE session_id=? AND bytes_ref IS NOT NULL", (sid,))]
        conn.execute("DELETE FROM messages WHERE session_id=?", (sid,))
        conn.execute("DELETE FROM attachments WHERE session_id=?", (sid,))
        conn.execute("DELETE FROM facts WHERE session_id=?", (sid,))
        conn.execute("DELETE FROM explorations WHERE session_id=?", (sid,))
        conn.execute("DELETE FROM assessments WHERE session_id=?", (sid,))
        cur = conn.execute("DELETE FROM sessions WHERE id=?", (sid,))
        conn.commit()
        self._drop_unused(refs)
        return cur.rowcount > 0

    def delete_attachment(self, sid: str, aid: str) -> bool:
        conn = self.connect()
        row = conn.execute("SELECT bytes_ref FROM attachments WHERE session_id=? AND id=?", (sid, aid)).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM attachments WHERE session_id=? AND id=?", (sid, aid))
        self._touch(sid)
        conn.commit()
        self._drop_unused([row[0]] if row[0] else [])
        return True

    def prune_old_sessions(self, max_sessions: int = 150) -> int:
        keep = max(0, int(max_sessions))
        conn = self.connect()
        rows = conn.execute(
            "SELECT id FROM sessions WHERE user_id IS ? ORDER BY updated DESC LIMIT -1 OFFSET ?",
            (CURRENT_USER.get(), keep),
        ).fetchall()
        deleted = 0
        for (sid,) in rows:
            if self.delete_session(sid):
                deleted += 1
        return deleted

    def _drop_unused(self, refs: list[str]) -> None:
        conn = self.connect()
        media_root = MEDIA_DIR.resolve()
        db_dir = self.db_path.resolve().parent
        for ref in set(refs):
            if not ref:
                continue
            if not conn.execute("SELECT 1 FROM attachments WHERE bytes_ref=? LIMIT 1", (ref,)).fetchone():
                try:
                    p = Path(ref).resolve()
                except OSError:
                    continue
                if p.is_relative_to(media_root) or (p.parent == db_dir and p.suffix == ".img"):
                    p.unlink(missing_ok=True)

    def _touch(self, sid: str) -> None:
        self.connect().execute("UPDATE sessions SET updated=? WHERE id=?", (utc_timestamp(), sid))

    def rename_session(self, sid: str, title: str) -> bool:
        title = " ".join((title or "").split())[:80]
        if not title:
            return False
        conn = self.connect()
        cur = conn.execute("UPDATE sessions SET title=?, titled=1, updated=? WHERE id=?", (title, utc_timestamp(), sid))
        conn.commit()
        return cur.rowcount > 0

    def auto_title(self, sid: str, title: str) -> None:
        title = " ".join((title or "").split())[:80]
        if title:
            conn = self.connect()
            conn.execute("UPDATE sessions SET title=? WHERE id=? AND titled=0", (title, sid))
            conn.commit()

    def _maybe_autotitle(self, conn: sqlite3.Connection, sid: str, role: str, content: Optional[str]) -> None:
        if role != "user" or not content:
            return
        row = conn.execute("SELECT title FROM sessions WHERE id=?", (sid,)).fetchone()
        if row and (not row[0] or row[0] == "New session"):
            conn.execute("UPDATE sessions SET title=? WHERE id=?",
                         (" ".join(content.split())[:48] or "New session", sid))

    def add_message(self, sid: str, role: str, content: Optional[str] = None,
                    tool_calls: Optional[list] = None, tool_name: Optional[str] = None) -> int:
        conn = self.connect()
        inserted = conn.execute(
            "INSERT INTO messages(session_id,role,content,tool_calls,tool_name,created) VALUES(?,?,?,?,?,?)",
            (sid, role, content, json.dumps(tool_calls) if tool_calls else None, tool_name, utc_timestamp()))
        self._maybe_autotitle(conn, sid, role, content)
        self._touch(sid)
        conn.commit()
        return inserted.lastrowid

    def truncate_turn(self, sid: str, turn: int) -> None:
        conn = self.connect()
        row = conn.execute("SELECT id FROM messages WHERE session_id=? AND role='user' ORDER BY id LIMIT 1 OFFSET ?",
                           (sid, turn)).fetchone()
        if row:
            conn.execute("DELETE FROM messages WHERE session_id=? AND id>=?", (sid, row[0]))
            conn.commit()

    def get_messages(self, sid: str) -> list[dict]:
        rows = self.connect().execute(
            "SELECT role,content,tool_calls,tool_name,created,id FROM messages WHERE session_id=? ORDER BY id",
            (sid,)).fetchall()
        return [{"role": r[0], "content": r[1], "tool_calls": json.loads(r[2]) if r[2] else None,
                 "tool_name": r[3], "created": r[4], "id": r[5]} for r in rows]

    def add_attachment(self, sid: str, artifact_id: str, filename: str, kind: str, bytes_ref: Optional[str] = None,
                       text: Optional[str] = None, artifact_json: Optional[str] = None,
                       result_json: Optional[str] = None) -> dict:
        aid = uuid.uuid4().hex[:16]
        conn = self.connect()
        conn.execute(
            "INSERT INTO attachments(id,session_id,artifact_id,filename,kind,bytes_ref,created,text,artifact,result,result_v) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (aid, sid, artifact_id, filename, kind, bytes_ref, utc_timestamp(), text, artifact_json, result_json, RESULT_VERSION))
        self._touch(sid)
        conn.commit()
        return {"id": aid, "artifact_id": artifact_id, "filename": filename, "kind": kind}

    def get_attachments(self, sid: str) -> list[dict]:
        rows = self.connect().execute(
            "SELECT id,artifact_id,filename,kind,bytes_ref,created,text,artifact FROM attachments "
            "WHERE session_id=? ORDER BY rowid", (sid,)).fetchall()
        return [{"id": r[0], "artifact_id": r[1], "filename": r[2], "kind": r[3],
                 "bytes_ref": r[4], "created": r[5], "text": r[6],
                 "image": bool(r[4]), "boxes": json.loads(r[7]).get("ocr_boxes", []) if r[7] else []}
                for r in rows]

    def get_attachment_text(self, sid: str, attachment_id: str) -> Optional[str]:
        row = self.connect().execute("SELECT text FROM attachments WHERE session_id=? AND id=?",
                                     (sid, attachment_id)).fetchone()
        return row[0] if row else None

    def get_artifact_json(self, sid: str, artifact_id: str) -> Optional[str]:
        r = self.connect().execute(
            "SELECT artifact FROM attachments WHERE session_id=? AND artifact_id=? AND artifact IS NOT NULL "
            "ORDER BY rowid DESC LIMIT 1", (sid, artifact_id)).fetchone()
        return r[0] if r else None

    def get_result_json(self, sid: str, artifact_id: str) -> Optional[str]:
        r = self.connect().execute(
            "SELECT result FROM attachments WHERE session_id=? AND artifact_id=? AND result IS NOT NULL AND result_v=? "
            "ORDER BY rowid DESC LIMIT 1", (sid, artifact_id, RESULT_VERSION)).fetchone()
        return r[0] if r else None

    def set_evidence(self, sid: str, artifact_id: str, text: str, artifact_json: str) -> None:
        conn = self.connect()
        conn.execute("UPDATE attachments SET text=?, artifact=? WHERE session_id=? AND artifact_id=?",
                     (text, artifact_json, sid, artifact_id))
        conn.commit()

    def set_result_json(self, sid: str, artifact_id: str, result_json: str) -> None:
        conn = self.connect()
        conn.execute("UPDATE attachments SET result=?, result_v=? WHERE session_id=? AND artifact_id=?",
                     (result_json, RESULT_VERSION, sid, artifact_id))
        conn.commit()

    def add_facts(self, sid: str, facts_json: str) -> dict:
        conn = self.connect()
        now = utc_timestamp()
        conn.execute("INSERT INTO facts(session_id,facts,created) VALUES(?,?,?)", (sid, facts_json, now))
        self._touch(sid)
        conn.commit()
        n = conn.execute("SELECT COUNT(*) FROM facts WHERE session_id=?", (sid,)).fetchone()[0]
        return {"version": n, "created": now}

    def get_facts(self, sid: str) -> list[dict]:
        rows = self.connect().execute(
            "SELECT facts,created FROM facts WHERE session_id=? ORDER BY id", (sid,)).fetchall()
        return [{"version": i, "created": r[1], "facts": json.loads(r[0])} for i, r in enumerate(rows, 1)]

    def set_exploration(self, sid: str, based_on: str, nodes: list[dict]) -> None:
        conn = self.connect()
        conn.execute("INSERT OR REPLACE INTO explorations(session_id,based_on,data,created) VALUES(?,?,?,?)",
                     (sid, based_on, json.dumps(nodes, ensure_ascii=False), utc_timestamp()))
        conn.commit()

    def get_exploration(self, sid: str) -> Optional[dict]:
        r = self.connect().execute("SELECT based_on,data,created FROM explorations WHERE session_id=?", (sid,)).fetchone()
        return {"based_on": r[0], "nodes": json.loads(r[1]), "created": r[2]} if r else None

    def inputs_stamp(self, sid: str, salt: str) -> str:
        conn = self.connect()
        h = hashlib.sha256(f"{RESULT_VERSION}|{salt}".encode())
        for sql in ("SELECT id,text,artifact,result,result_v FROM attachments WHERE session_id=? ORDER BY rowid",
                    "SELECT COUNT(*),MAX(id) FROM facts WHERE session_id=?",
                    "SELECT based_on,data FROM explorations WHERE session_id=?"):
            for row in conn.execute(sql, (sid,)):
                h.update(repr(row).encode())
        return h.hexdigest()

    def get_assessment(self, sid: str) -> Optional[tuple[str, str]]:
        r = self.connect().execute("SELECT stamp,data FROM assessments WHERE session_id=?", (sid,)).fetchone()
        return (r[0], r[1]) if r else None

    def set_assessment(self, sid: str, stamp: str, data: str) -> None:
        conn = self.connect()
        conn.execute("INSERT OR REPLACE INTO assessments(session_id,stamp,data) VALUES(?,?,?)", (sid, stamp, data))
        conn.commit()


def get_result(artifact_id: str) -> "Optional[AnalysisResult]":
    from common.schema import AnalysisResult

    with open_session_store() as store:
        user = CURRENT_USER.get()
        r = store.connect().execute(
            "SELECT a.result FROM attachments a JOIN sessions s ON s.id=a.session_id "
            "WHERE a.artifact_id=? AND a.result IS NOT NULL AND a.result_v=? AND (? IS NULL OR s.user_id=?) "
            "ORDER BY a.rowid DESC LIMIT 1", (artifact_id, RESULT_VERSION, user, user)).fetchone()
    return AnalysisResult.model_validate_json(r[0]) if r else None


def cleanup_orphan_media(min_age_seconds: float = 60.0) -> int:
    if not MEDIA_DIR.is_dir():
        return 0
    with open_session_store() as store:
        rows = store.connect().execute(
            "SELECT DISTINCT bytes_ref FROM attachments WHERE bytes_ref IS NOT NULL",
        ).fetchall()
    referenced: set[str] = set()
    for (ref,) in rows:
        if not ref:
            continue
        try:
            referenced.add(str(Path(ref).resolve()))
        except OSError:
            continue
    now = time.time()
    removed = 0
    for entry in MEDIA_DIR.iterdir():
        try:
            if not entry.is_file():
                continue
            if str(entry.resolve()) in referenced:
                continue
            if now - entry.stat().st_mtime < min_age_seconds:
                continue
            entry.unlink(missing_ok=True)
            removed += 1
        except OSError:
            continue
    return removed


def open_session_store() -> SessionStore:
    store = SessionStore(settings.effective())
    store.connect()
    return store
