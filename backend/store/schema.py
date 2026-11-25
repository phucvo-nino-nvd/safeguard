"""Store schema: SQLite tables for sessions, messages and attachments (ported from scop3.llm.sessions)."""

SESSIONS_DDL = """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, title TEXT, created TEXT NOT NULL, updated TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL, role TEXT NOT NULL,
                content TEXT, tool_calls TEXT, tool_name TEXT, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY, session_id TEXT NOT NULL, artifact_id TEXT,
                filename TEXT, kind TEXT, sha256 TEXT, bytes_ref TEXT, created TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_msg_session ON messages(session_id);
            CREATE INDEX IF NOT EXISTS idx_att_session ON attachments(session_id);
            """
