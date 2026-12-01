"""Store schema: SQLite tables (ported from scop3.llm.sessions). Single user: a session is a case."""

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
                filename TEXT, kind TEXT, sha256 TEXT, bytes_ref TEXT, created TEXT NOT NULL,
                text TEXT,       -- evidence text as the extractor reads it ([left]/[right] tagged)
                artifact TEXT);  -- full structured artifact (JSON): links+source, phones, OCR meta
            CREATE TABLE IF NOT EXISTS facts (  -- append-only: one row per extraction = one version
                id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                based_on TEXT NOT NULL, facts TEXT NOT NULL, model TEXT, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS explorations (
                session_id TEXT PRIMARY KEY, based_on TEXT NOT NULL, data TEXT NOT NULL, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS assessments (
                session_id TEXT PRIMARY KEY, stamp TEXT NOT NULL, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS api_cache (
                namespace  TEXT NOT NULL,
                cache_key  TEXT NOT NULL,
                value      TEXT NOT NULL,
                created    REAL NOT NULL,
                expires_at REAL,
                PRIMARY KEY (namespace, cache_key)
            );
            CREATE INDEX IF NOT EXISTS idx_msg_session ON messages(session_id);
            CREATE INDEX IF NOT EXISTS idx_att_session ON attachments(session_id);
            CREATE INDEX IF NOT EXISTS idx_att_session_art ON attachments(session_id, artifact_id);
            CREATE INDEX IF NOT EXISTS idx_att_bytes_ref ON attachments(bytes_ref);
            CREATE INDEX IF NOT EXISTS idx_facts_session ON facts(session_id);
            CREATE INDEX IF NOT EXISTS idx_sess_updated ON sessions(updated);
            """
