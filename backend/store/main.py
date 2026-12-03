"""Persistent chat sessions + memory for the assistant (local SQLite).

Mirrors :class:`~common.threat_feeds.ThreatIntelStore` (connect / _ensure_schema). Stores sessions, their message history, and file attachments (by ``artifact_id`` so
a screenshot analysed once can be re-referenced in later turns). ``build_memory`` reconstructs the
prior conversation for the model, prefixed with a note listing the artifacts it may analyze.
The DB (``data/scop3_sessions.sqlite``) is auto-gitignored.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from collections import OrderedDict
from contextvars import ContextVar
from typing import TYPE_CHECKING, Optional

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from common.config import ROOT, Config
from common.logging import get_logger
from common import settings_store
from store.schema import SESSIONS_DDL

if TYPE_CHECKING:
    from common.schema import AnalysisResult
    from common.schema import EmailArtifact

log = get_logger("llm.sessions")
MEDIA_DIR = ROOT / "data" / "sessions_media"
CACHE_CAP = 64
_IMAGE_MAGIC = ((b"\x89PNG", "image/png"), (b"\xff\xd8", "image/jpeg"), (b"GIF8", "image/gif"), (b"BM", "image/bmp"))
_DB_INIT_LOCK = threading.Lock()
_INITIALIZED_SESSION_DBS: set[str] = set()
_CACHE_LOCK = threading.Lock()
CURRENT_USER: ContextVar[Optional[str]] = ContextVar("current_user", default=None)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


RESULT_VERSION = 8

class SessionStore:
    def __init__(self, config: Config):
        self.db_path = ROOT / config.assistant.db_path
        self._conn: Optional[sqlite3.Connection] = None

    def connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            resolved_key = str(self.db_path.resolve())
            with _DB_INIT_LOCK:
                needs_init = (
                    resolved_key not in _INITIALIZED_SESSION_DBS
                    or not self.db_path.is_file()
                    or self.db_path.stat().st_size == 0
                )
                # check_same_thread=False: an SSE generator is stepped across threadpool workers, so
                # the connection outlives its creating thread.
                conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.execute("PRAGMA busy_timeout=5000")
                    if needs_init:
                        self._ensure_schema(conn)
                        _INITIALIZED_SESSION_DBS.add(resolved_key)
                except Exception:
                    conn.close()
                    raise
                self._conn = conn
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(SESSIONS_DDL)
        have = {r[1] for r in conn.execute("PRAGMA table_info(attachments)")}
        for col in ("text", "artifact", "result"):  # DBs created before these columns existed
            if col not in have:
                conn.execute(f"ALTER TABLE attachments ADD COLUMN {col} TEXT")
        if "result_v" not in have:
            conn.execute("ALTER TABLE attachments ADD COLUMN result_v INTEGER")
        scols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        if "titled" not in scols:
            conn.execute("ALTER TABLE sessions ADD COLUMN titled INTEGER NOT NULL DEFAULT 0")
        if "user_id" not in scols:
            conn.execute("ALTER TABLE sessions ADD COLUMN user_id TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sess_user ON sessions(user_id, updated)")
        conn.commit()

    # -- sessions ------------------------------------------------------------
    def create_session(self, title: Optional[str] = None, *, titled: bool = False, sid: Optional[str] = None) -> dict:
        sid, now = sid or uuid.uuid4().hex[:16], _now()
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
        self.connect().execute("UPDATE sessions SET updated=? WHERE id=?", (_now(), sid))

    def rename_session(self, sid: str, title: str) -> bool:
        title = " ".join((title or "").split())[:80]
        if not title:
            return False
        conn = self.connect()
        cur = conn.execute("UPDATE sessions SET title=?, titled=1, updated=? WHERE id=?", (title, _now(), sid))
        conn.commit()
        return cur.rowcount > 0

    def auto_title(self, sid: str, title: str) -> None:
        title = " ".join((title or "").split())[:80]
        if title:
            conn = self.connect()
            conn.execute("UPDATE sessions SET title=? WHERE id=? AND titled=0", (title, sid))
            conn.commit()

    def _maybe_autotitle(self, conn: sqlite3.Connection, sid: str, role: str, content: Optional[str]) -> None:
        """Name a still-default session after its first user message."""
        if role != "user" or not content:
            return
        row = conn.execute("SELECT title FROM sessions WHERE id=?", (sid,)).fetchone()
        if row and (not row[0] or row[0] == "New session"):
            conn.execute("UPDATE sessions SET title=? WHERE id=?",
                         (" ".join(content.split())[:48] or "New session", sid))

    # -- messages ------------------------------------------------------------
    def add_message(self, sid: str, role: str, content: Optional[str] = None,
                    tool_calls: Optional[list] = None, tool_name: Optional[str] = None) -> None:
        conn = self.connect()
        conn.execute(
            "INSERT INTO messages(session_id,role,content,tool_calls,tool_name,created) VALUES(?,?,?,?,?,?)",
            (sid, role, content, json.dumps(tool_calls) if tool_calls else None, tool_name, _now()))
        self._maybe_autotitle(conn, sid, role, content)
        self._touch(sid)
        conn.commit()

    def truncate_turn(self, sid: str, turn: int) -> None:
        conn = self.connect()
        row = conn.execute("SELECT id FROM messages WHERE session_id=? AND role='user' ORDER BY id LIMIT 1 OFFSET ?",
                           (sid, turn)).fetchone()
        if row:
            conn.execute("DELETE FROM messages WHERE session_id=? AND id>=?", (sid, row[0]))
            conn.commit()

    def get_messages(self, sid: str) -> list[dict]:
        rows = self.connect().execute(
            "SELECT role,content,tool_calls,tool_name,created FROM messages WHERE session_id=? ORDER BY id",
            (sid,)).fetchall()
        return [{"role": r[0], "content": r[1], "tool_calls": json.loads(r[2]) if r[2] else None,
                 "tool_name": r[3], "created": r[4]} for r in rows]

    # -- attachments ---------------------------------------------------------
    def add_attachment(self, sid: str, artifact_id: str, filename: str, kind: str,
                       sha256: Optional[str] = None, bytes_ref: Optional[str] = None,
                       text: Optional[str] = None, artifact_json: Optional[str] = None,
                       result_json: Optional[str] = None) -> dict:
        aid = uuid.uuid4().hex[:16]
        conn = self.connect()
        conn.execute(
            "INSERT INTO attachments(id,session_id,artifact_id,filename,kind,sha256,bytes_ref,created,text,artifact,result,result_v) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (aid, sid, artifact_id, filename, kind, sha256, bytes_ref, _now(), text, artifact_json, result_json, RESULT_VERSION))
        self._touch(sid)
        conn.commit()
        return {"id": aid, "artifact_id": artifact_id, "filename": filename, "kind": kind}

    def get_attachments(self, sid: str) -> list[dict]:
        rows = self.connect().execute(
            "SELECT id,artifact_id,filename,kind,sha256,bytes_ref,created,text,artifact FROM attachments "
            "WHERE session_id=? ORDER BY rowid", (sid,)).fetchall()  # upload order (id is a random hex)
        return [{"id": r[0], "artifact_id": r[1], "filename": r[2], "kind": r[3],
                 "sha256": r[4], "bytes_ref": r[5], "created": r[6], "text": r[7],
                 "image": bool(r[5]), "boxes": json.loads(r[8]).get("ocr_boxes", []) if r[8] else []}
                for r in rows]

    def get_artifact_json(self, sid: str, artifact_id: str) -> Optional[str]:
        """The stored structured artifact (JSON) of one piece of evidence, if any."""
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

    # -- extracted facts (versions) -----------------------------------------
    def add_facts(self, sid: str, based_on: list[str], facts_json: str, model: Optional[str]) -> dict:
        conn = self.connect()
        now = _now()
        conn.execute("INSERT INTO facts(session_id,based_on,facts,model,created) VALUES(?,?,?,?,?)",
                     (sid, json.dumps(based_on), facts_json, model, now))
        self._touch(sid)
        conn.commit()
        n = conn.execute("SELECT COUNT(*) FROM facts WHERE session_id=?", (sid,)).fetchone()[0]
        return {"version": n, "created": now}

    def get_facts(self, sid: str) -> list[dict]:
        """Every extraction of this session, oldest first; ``version`` is 1-based."""
        rows = self.connect().execute(
            "SELECT facts,created FROM facts WHERE session_id=? ORDER BY id", (sid,)).fetchall()
        return [{"version": i, "created": r[1], "facts": json.loads(r[0])} for i, r in enumerate(rows, 1)]

    def set_exploration(self, sid: str, based_on: str, nodes: list[dict]) -> None:
        conn = self.connect()
        conn.execute("INSERT OR REPLACE INTO explorations(session_id,based_on,data,created) VALUES(?,?,?,?)",
                     (sid, based_on, json.dumps(nodes, ensure_ascii=False), _now()))
        conn.commit()

    def get_exploration(self, sid: str) -> Optional[dict]:
        r = self.connect().execute("SELECT based_on,data,created FROM explorations WHERE session_id=?", (sid,)).fetchone()
        return {"based_on": r[0], "nodes": json.loads(r[1]), "created": r[2]} if r else None

    def inputs_stamp(self, sid: str, salt: str) -> str:
        conn = self.connect()
        h = hashlib.sha256(salt.encode())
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

    # -- memory --------------------------------------------------------------
    def build_memory(self, sid: str) -> list[dict]:
        """Reconstruct up to the last 16 turns as LLM messages, prefixed with an attachment note."""
        raw_msgs = [m for m in self.get_messages(sid)[-16:] if m["role"] in ("user", "assistant", "tool")]
        while raw_msgs and raw_msgs[0]["role"] == "tool":
            raw_msgs.pop(0)
        out: list[dict] = []
        pending_tools = 0
        for m in raw_msgs:
            role = m["role"]
            content = m.get("content") or ""
            if role == "user":
                pending_tools = 0
                out.append({"role": "user", "content": content})
            elif role == "assistant":
                msg: dict = {"role": "assistant", "content": content}
                if m.get("tool_calls"):
                    msg["tool_calls"] = m["tool_calls"]
                    pending_tools = len(m["tool_calls"])
                else:
                    pending_tools = 0
                out.append(msg)
            elif role == "tool":
                if pending_tools > 0:
                    pending_tools -= 1
                    out.append({"role": "tool", "content": content[:800]})
        attachments = self.get_attachments(sid)
        if attachments:
            note = "Attached evidence in <case>: " + ", ".join(
                f"{a['artifact_id']} ({a['kind']}: {a['filename']})" for a in attachments
            )
            out.insert(0, {"role": "system", "content": note})
        return out


# --------------------------------------------------------------------------- #
# Analysed-artifact cache (was api/app.py _cache). In-memory ring, NOT persisted:
# ponytail: lost on restart; persist AnalysisResult to SQLite when cases need multi-turn memory.
# --------------------------------------------------------------------------- #
_cache: "OrderedDict[str, tuple[EmailArtifact, AnalysisResult]]" = OrderedDict()


def remember(artifact: "EmailArtifact", result: "AnalysisResult") -> None:
    with _CACHE_LOCK:
        _cache[artifact.artifact_id] = (artifact, result)
        _cache.move_to_end(artifact.artifact_id)
        while len(_cache) > CACHE_CAP:
            _cache.popitem(last=False)


def get_artifact(artifact_id: str) -> "Optional[tuple[EmailArtifact, AnalysisResult]]":
    with _CACHE_LOCK:
        return _cache.get(artifact_id)


def cleanup_orphan_media(min_age_seconds: float = 60.0) -> int:
    """Remove unreferenced files in MEDIA_DIR older than ``min_age_seconds``."""
    if not MEDIA_DIR.is_dir():
        return 0
    store = open_session_store()
    try:
        rows = store.connect().execute(
            "SELECT DISTINCT bytes_ref FROM attachments WHERE bytes_ref IS NOT NULL",
        ).fetchall()
    finally:
        store.close()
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
    store = SessionStore(settings_store.effective())
    store.connect()
    return store


# --------------------------------------------------------------------------- #
# Endpoints: session CRUD
# --------------------------------------------------------------------------- #
router = APIRouter(tags=["store"])


@router.get("/assistant/sessions")
def assistant_sessions() -> JSONResponse:
    store = open_session_store()
    try:
        return JSONResponse({"sessions": store.list_sessions()})
    finally:
        store.close()


@router.post("/assistant/sessions")
def assistant_create_session(title: str = Form(None), id: str = Form(None, pattern=r"^[0-9a-f]{16}$")) -> JSONResponse:
    store = open_session_store()
    try:
        return JSONResponse(store.create_session(title, sid=id))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "session id taken")
    finally:
        store.close()


@router.delete("/assistant/session/{session_id}")
def assistant_delete_session(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        return JSONResponse({"deleted": session_id if store.delete_session(session_id) else None})
    finally:
        store.close()


@router.get("/assistant/session/{session_id}")
def assistant_get_session(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        s = store.get_session(session_id)
        if not s:
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse({"session": s, "messages": store.get_messages(session_id),
                             "attachments": store.get_attachments(session_id)})
    finally:
        store.close()


@router.delete("/assistant/session/{session_id}/evidence/{attachment_id}")
def delete_evidence(session_id: str, attachment_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        if not store.delete_attachment(session_id, attachment_id):
            raise HTTPException(status_code=404, detail="unknown evidence")
        return JSONResponse({"deleted": attachment_id})
    finally:
        store.close()


@router.get("/assistant/session/{session_id}/evidence/{attachment_id}/image")
def evidence_image(session_id: str, attachment_id: str) -> FileResponse:
    store = open_session_store()
    try:
        att = next((a for a in store.get_attachments(session_id) if a["id"] == attachment_id), None)
    finally:
        store.close()
    ref = Path(att["bytes_ref"]).resolve() if att and att["bytes_ref"] else None
    if not ref or not ref.is_relative_to(MEDIA_DIR.resolve()) or not ref.is_file():
        raise HTTPException(status_code=404, detail="no image for this evidence")
    head = ref.read_bytes()[:12]
    media = next((t for m, t in _IMAGE_MAGIC if head.startswith(m)), None)
    if media is None and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        media = "image/webp"
    if media is None:
        raise HTTPException(status_code=415, detail="stored evidence is not an image")
    return FileResponse(ref, media_type=media, headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=3600"})


@router.patch("/assistant/session/{session_id}")
async def assistant_rename_session(session_id: str, request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    title = (body or {}).get("title") if isinstance(body, dict) else None
    if not title or not str(title).strip():
        raise HTTPException(status_code=400, detail="title required")
    store = open_session_store()
    try:
        if not store.rename_session(session_id, str(title)):
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse({"id": session_id, "title": store.get_session(session_id)["title"]})
    finally:
        store.close()

