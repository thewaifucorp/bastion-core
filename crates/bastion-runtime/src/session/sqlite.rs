use crate::types::{BastionError, Message, MessageContent, Role};
use std::time::{SystemTime, UNIX_EPOCH};

/// Open a SQLite connection with WAL mode and a 5-second busy timeout.
/// All internal functions must use this helper so that concurrent writes
/// from the daemon (Telegram double-tap, channel overlap) do not cause
/// SQLITE_BUSY errors (CONC-1).
///
/// The busy timeout is installed FIRST: switching the journal mode needs a
/// lock too, and without a busy handler a connection opened while another
/// one writes (two loops serving different sessions at once) failed at once
/// with `database is locked` instead of waiting.
fn open_conn(path: &str) -> rusqlite::Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;
    Ok(conn)
}

/// Ciclo 2.4 (`docs/SUPPORT-MATRIX.md` §3 mode 3):
/// `Clone` added so a delegated task's spawned tokio task (which outlives the
/// `run_turn_for` call that started it) can hold its own handle to persist/
/// delete its `runtime_sessions` row without borrowing `AgentLoop` — cheap
/// (wraps one `String`), no new state, every existing call site unaffected.
#[derive(Clone)]
pub struct SessionManager {
    db_path: String,
}

/// One recovered audit-evidence row for a turn the admission/egress gate
/// refused before it ever reached session history (WR-13-02, ADR-8). See
/// [`SessionManager::record_blocked_turn`] / [`SessionManager::load_blocked_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTurn {
    pub session_id: String,
    pub owner_id: String,
    /// The raw, un-redacted user input that was refused — evidence, not
    /// context (never replayed into the LLM's conversation history).
    pub payload: String,
    /// Human-readable reason the gate refused this turn (e.g. the
    /// `Display` of the `BastionError` variant that triggered this record).
    pub reason: String,
    pub created_at: i64,
}

impl SessionManager {
    pub fn new(db_path: impl Into<String>) -> Self {
        Self {
            db_path: db_path.into(),
        }
    }

    pub async fn init_schema(&self) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            conn.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS sessions (
                    id         TEXT    PRIMARY KEY,
                    owner_id   TEXT    NOT NULL DEFAULT '_local',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id  TEXT    NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    role        TEXT    NOT NULL,
                    content     TEXT    NOT NULL,
                    tokens_used INTEGER,
                    created_at  INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_messages_session
                    ON messages(session_id, created_at);

                CREATE TABLE IF NOT EXISTS budget (
                    date      TEXT PRIMARY KEY,
                    total_usd REAL NOT NULL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS beliefs (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id    TEXT    NOT NULL,
                    persona_tag TEXT,
                    content     TEXT    NOT NULL,
                    weight      REAL    NOT NULL DEFAULT 1.0,
                    revoked     INTEGER NOT NULL DEFAULT 0,
                    is_core     INTEGER NOT NULL DEFAULT 0,
                    created_at  INTEGER NOT NULL,
                    revoked_at  INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_beliefs_owner_persona
                    ON beliefs(owner_id, persona_tag, revoked, weight);

                CREATE TABLE IF NOT EXISTS provenance (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    belief_id  INTEGER NOT NULL REFERENCES beliefs(id) ON DELETE CASCADE,
                    session_id TEXT    NOT NULL,
                    source     TEXT,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_provenance_belief ON provenance(belief_id);

                CREATE TABLE IF NOT EXISTS goals (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id         TEXT    NOT NULL,
                    description      TEXT    NOT NULL,
                    metric           TEXT,
                    deadline         INTEGER,
                    guardian_persona TEXT,
                    last_confirmed   INTEGER,
                    created_at       INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS pending_corrections (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    belief_id  INTEGER NOT NULL,
                    owner_id   TEXT    NOT NULL,
                    tier       TEXT,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_pending_corrections_owner ON pending_corrections(owner_id);

                CREATE TABLE IF NOT EXISTS reflector_state (
                    owner_id       TEXT    PRIMARY KEY,
                    last_watermark INTEGER NOT NULL DEFAULT 0,
                    updated_at     INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approval_queue (
                    id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id          TEXT    NOT NULL,
                    capability_name   TEXT    NOT NULL,
                    args_json         TEXT    NOT NULL,
                    idempotency_hash  TEXT    NOT NULL,
                    status            TEXT    NOT NULL DEFAULT 'pending',
                    result_json       TEXT,
                    created_at        INTEGER NOT NULL,
                    resolved_at       INTEGER,
                    executed_at       INTEGER
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_queue_hash
                    ON approval_queue(idempotency_hash);
                CREATE INDEX IF NOT EXISTS idx_approval_queue_owner_status
                    ON approval_queue(owner_id, status);

                CREATE TABLE IF NOT EXISTS composio_connections (
                    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id             TEXT    NOT NULL,
                    toolkit              TEXT    NOT NULL,
                    connected_account_id TEXT    NOT NULL,
                    status               TEXT    NOT NULL DEFAULT 'pending',
                    created_at           INTEGER NOT NULL,
                    updated_at           INTEGER NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_composio_connections_owner_toolkit
                    ON composio_connections(owner_id, toolkit);

                CREATE TABLE IF NOT EXISTS composio_oauth_state (
                    state      TEXT    PRIMARY KEY,
                    owner_id   TEXT    NOT NULL,
                    toolkit    TEXT    NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                -- Ciclo 2.4 (docs/SUPPORT-MATRIX.md §3):
                -- persisted AgentRuntime SessionHandle for restart recovery.
                -- `key` is caller-chosen: the Bastion session_id for a
                -- runtime-backed conversation (mode 2), or a per-task key for
                -- a delegated task (mode 3) -- this table has no opinion on
                -- what a \"session\" vs \"task\" is.
                CREATE TABLE IF NOT EXISTS runtime_sessions (
                    key          TEXT    PRIMARY KEY,
                    runtime_id   TEXT    NOT NULL,
                    owner_id     TEXT    NOT NULL,
                    external_ref TEXT    NOT NULL,
                    updated_at   INTEGER NOT NULL
                );

                -- Loop 3-A / 6a (docs/ARCHITECTURE.md
                -- section 6a): owner-scoped, persisted cross-turn queue for a
                -- harness's PermissionRequest events. `id` is Bastion's own
                -- identity (the correlation key a later turn resolves by);
                -- `req_id` is the harness's OWN PermissionRequestId, stored
                -- only so a resolved row can answer
                -- RuntimeSession::respond_permission on the real session --
                -- it is only unique WITHIN one harness session, never used
                -- as this table's key. `status` is 'pending' | 'resolved';
                -- a resolved row's `decision_json` records the FINAL
                -- PermissionDecision (an explicit later-turn answer, or a
                -- fail-closed timeout Deny{Turn}) -- never rewritten again
                -- once set.
                CREATE TABLE IF NOT EXISTS permission_queue (
                    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                    req_id                INTEGER NOT NULL,
                    owner_id              TEXT    NOT NULL,
                    session_runtime_id    TEXT    NOT NULL,
                    session_owner         TEXT    NOT NULL,
                    session_external_ref  TEXT    NOT NULL,
                    action_json           TEXT    NOT NULL,
                    detail                TEXT    NOT NULL,
                    status                TEXT    NOT NULL DEFAULT 'pending',
                    decision_json         TEXT,
                    raised_at             INTEGER NOT NULL,
                    expires_at            INTEGER NOT NULL,
                    resolved_at           INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_permission_queue_owner_status
                    ON permission_queue(owner_id, status);

                -- WR-13-02 (ADR-8): auditable evidence for a turn the
                -- admission/egress gate refused before it ever reached
                -- session history. `payload` is the RAW, un-redacted user
                -- input — this table (never a `tracing::` call) is the ONE
                -- place that payload is allowed to be written down, because
                -- it is evidence, not context (ADR-8's own distinction).
                -- `id` is the recoverable audit reference the caller
                -- surfaces back to the owner (e.g. in the assistant
                -- refusal message).
                CREATE TABLE IF NOT EXISTS blocked_turns (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT    NOT NULL,
                    owner_id   TEXT    NOT NULL,
                    payload    TEXT    NOT NULL,
                    reason     TEXT    NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_blocked_turns_session
                    ON blocked_turns(session_id, created_at);

                -- BUP-04: usage and dollars accumulated per session, one row
                -- per session, fed by every model call of every turn (a
                -- plain Respond/Act turn included). `coverage_rank` is the
                -- least certain fidelity seen so far (0 unknown, 1
                -- estimated, 2 reported).
                CREATE TABLE IF NOT EXISTS session_usage (
                    session_id         TEXT    PRIMARY KEY,
                    llm_calls          INTEGER NOT NULL DEFAULT 0,
                    input_tokens       INTEGER NOT NULL DEFAULT 0,
                    output_tokens      INTEGER NOT NULL DEFAULT 0,
                    cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
                    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd           REAL,
                    coverage_rank      INTEGER NOT NULL,
                    updated_at         INTEGER NOT NULL
                );
            ",
            )?;
            // Additive migration for pre-existing single-user DBs (idempotent —
            // errors with "duplicate column" on fresh DBs where CREATE already added it).
            let _ = conn.execute(
                "ALTER TABLE sessions ADD COLUMN owner_id TEXT NOT NULL DEFAULT '_local'",
                [],
            );
            // Additive migration: add privacy_tier column to beliefs.
            // NULL = deny-on-ambiguity (safe default — existing rows treated as LocalOnly by egress gate).
            // Ignores "duplicate column name" error on DBs that already have this column (safe re-run).
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN privacy_tier TEXT", []);
            // Additive migration (LEARN-01): procedural belief columns. DEFAULT 'factual'
            // guarantees every pre-Phase-7 row keeps behaving exactly as before this
            // migration — no backfill of existing rows required.
            let _ = conn.execute(
                "ALTER TABLE beliefs ADD COLUMN kind TEXT NOT NULL DEFAULT 'factual'",
                [],
            );
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN keywords TEXT", []);
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN issue TEXT", []);
            let _ = conn.execute(
                "ALTER TABLE beliefs ADD COLUMN helpful_count INTEGER NOT NULL DEFAULT 0",
                [],
            );
            let _ = conn.execute(
                "ALTER TABLE beliefs ADD COLUMN harmful_count INTEGER NOT NULL DEFAULT 0",
                [],
            );
            let _ = conn.execute(
                "ALTER TABLE beliefs ADD COLUMN neutral_count INTEGER NOT NULL DEFAULT 0",
                [],
            );
            // Additive migration (MEM-01/D-10): bi-temporal validity columns.
            // valid_from/valid_until describe the belief's real-world validity
            // window: NULL valid_from = no asserted start, NULL valid_until =
            // open/no expiry yet (PERMISSIVE-on-NULL).
            //
            // IMPORTANT: this is the OPPOSITE convention from `privacy_tier`
            // above, where NULL means deny-on-ambiguity (restrictive). Do NOT
            // "fix" valid_until's NULL handling to match privacy_tier's — an
            // open-ended belief (valid_until IS NULL) must remain visible/valid
            // by design; only an explicit past valid_until closes it out.
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN valid_from INTEGER", []);
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN valid_until INTEGER", []);
            // superseded_by/supersedes_at: set only on the OLD/superseded row
            // (never on the surviving belief) when a later belief replaces it.
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN superseded_by INTEGER", []);
            let _ = conn.execute("ALTER TABLE beliefs ADD COLUMN supersedes_at INTEGER", []);
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    /// Create a session owned by the default single-user identity.
    /// Multi-owner callers (channels binding a chat to a user) MUST use
    /// `create_session_for` so message content is owner-scoped (goal scoring,
    /// life-log, and any per-owner read depend on sessions.owner_id).
    pub async fn create_session(&self) -> anyhow::Result<String> {
        self.create_session_for("_local").await
    }

    /// Create a session owned by `owner_id`. The owner scopes every message
    /// written under this session for cross-tenant isolation.
    pub async fn create_session_for(&self, owner_id: &str) -> anyhow::Result<String> {
        let path = self.db_path.clone();
        let owner_id = owner_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let now: i64 = now_nanos();
            // Use nanosecond timestamp as session ID — unique enough per owner
            let session_id = now.to_string();
            conn.execute(
                "INSERT INTO sessions (id, owner_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![session_id, owner_id, now, now],
            )?;
            Ok::<_, anyhow::Error>(session_id)
        }).await?
    }

    /// Make sure the host-named session `session_id` exists and belongs to
    /// `owner_id`: creates it for `owner_id` when absent, accepts it when the
    /// owner matches, and fails with [`BastionError::SessionOwnerMismatch`]
    /// when it belongs to someone else. Insert and check run in one
    /// statement pair on one connection, so two concurrent first turns of
    /// the same new session both land on the single row.
    pub async fn ensure_session_for(&self, session_id: &str, owner_id: &str) -> anyhow::Result<()> {
        if session_id.is_empty() {
            anyhow::bail!(BastionError::Session("empty session id".into()));
        }
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        let owner = owner_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let now = now_nanos();
            conn.execute(
                "INSERT OR IGNORE INTO sessions (id, owner_id, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![sid, owner, now, now],
            )?;
            let stored: String = conn.query_row(
                "SELECT owner_id FROM sessions WHERE id = ?1",
                rusqlite::params![sid],
                |row| row.get(0),
            )?;
            if stored != owner {
                anyhow::bail!(BastionError::SessionOwnerMismatch { session_id: sid });
            }
            Ok(())
        })
        .await?
    }

    /// The most recent session of any owner. A counterpart's session is never
    /// resumed this way: it would open to whoever sits at the console.
    pub async fn load_most_recent_id(&self) -> anyhow::Result<Option<String>> {
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let mut stmt = conn.prepare(
                "SELECT id FROM sessions WHERE instr(owner_id, ?1) = 0 \
                 ORDER BY updated_at DESC LIMIT 1",
            )?;
            let mut rows = stmt.query([crate::agent::turn::COUNTERPART_SESSION_MARK])?;
            if let Some(row) = rows.next()? {
                Ok::<_, anyhow::Error>(Some(row.get::<_, String>(0)?))
            } else {
                Ok(None)
            }
        })
        .await?
    }

    /// Owner-scoped session lookup — returns the most recent session for `owner_id`.
    /// Used by `run_turn_for` to ensure each owner gets their own conversation thread
    /// and never sees another owner's history (CR-04).
    pub async fn load_most_recent_id_for(&self, owner_id: &str) -> anyhow::Result<Option<String>> {
        let path = self.db_path.clone();
        let owner = owner_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let mut stmt = conn.prepare(
                "SELECT id FROM sessions WHERE owner_id = ?1 ORDER BY updated_at DESC LIMIT 1",
            )?;
            let mut rows = stmt.query(rusqlite::params![owner])?;
            if let Some(row) = rows.next()? {
                Ok::<_, anyhow::Error>(Some(row.get::<_, String>(0)?))
            } else {
                Ok(None)
            }
        })
        .await?
    }

    pub async fn load_recent(&self, session_id: &str) -> anyhow::Result<Vec<Message>> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let mut stmt = conn.prepare(
                "SELECT role, content FROM messages WHERE session_id = ?1 ORDER BY created_at ASC",
            )?;
            let messages: Vec<Message> = stmt
                .query_map(rusqlite::params![sid], |row| {
                    let role_str: String = row.get(0)?;
                    let content_str: String = row.get(1)?;
                    Ok((role_str, content_str))
                })?
                .map(|r| -> anyhow::Result<Message> {
                    let (role_str, content_str) = r?;
                    let role: Role = role_str.parse()?;
                    let content: MessageContent = serde_json::from_str(&content_str)
                        .map_err(|e| anyhow::anyhow!("failed to parse content: {}", e))?;
                    Ok(Message { role, content })
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(messages)
        })
        .await?
    }

    pub async fn append(
        &self,
        session_id: &str,
        msg: Message,
        tokens_used: Option<u32>,
    ) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;

            // Enforce role sequence integrity: a Tool message must belong to an
            // active tool-dispatch sequence — the immediately preceding row must
            // be either the Assistant message that requested it, or another Tool
            // result from the SAME round (Ciclo 2.1: `dispatch_tool_loop` appends
            // one Tool row per `tool_calls` entry, sequentially, for a
            // multi-tool-call round — e.g. the "denied tool + a skipped-not-executed
            // tool" pairing DenyScope::Turn produces, `docs/SECURITY-INVARIANTS.md`
            // §3 — the second and later Tool rows in that same round were
            // previously and incorrectly rejected as orphaned). Tool after
            // User/System/nothing is still rejected — unchanged.
            if msg.role == Role::Tool {
                let mut stmt = conn.prepare(
                    "SELECT role FROM messages WHERE session_id = ?1 ORDER BY created_at DESC LIMIT 1"
                )?;
                let mut rows = stmt.query(rusqlite::params![sid])?;
                let preceding_role = rows.next()?
                    .map(|r| r.get::<_, String>(0))
                    .transpose()?;

                match preceding_role.as_deref() {
                    Some("assistant") | Some("tool") => {}, // OK
                    _ => return Err(anyhow::anyhow!(BastionError::OrphanedToolResult)),
                }
            }

            let now = now_nanos();
            let role_str = msg.role.to_string();
            let content_str = serde_json::to_string(&msg.content)
                .map_err(|e| anyhow::anyhow!("failed to serialize content: {}", e))?;

            conn.execute(
                "INSERT INTO messages (session_id, role, content, tokens_used, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![sid, role_str, content_str, tokens_used, now],
            )?;

            conn.execute(
                "UPDATE sessions SET updated_at = ?1 WHERE id = ?2",
                rusqlite::params![now, sid],
            )?;

            Ok::<_, anyhow::Error>(())
        }).await?
    }

    /// WR-13-01/04 (ADR-8): undo the single most-recently-appended message
    /// for `session_id`.
    ///
    /// Built to undo ONE specific write: `AgentLoop::run_turn_for_with_trust`
    /// appends the user's turn eagerly, before the admission/egress gate
    /// decides whether the turn is even allowed; when that gate later
    /// fails (a denial, or the gate itself erroring), the caller undoes
    /// that exact append with this method before deciding what — if
    /// anything — replaces it in history. It deletes the row with the
    /// highest `id` for this session (monotonic autoincrement, so this is
    /// well-defined even for same-nanosecond writes) — it is NOT a general
    /// transactional rollback of an arbitrary number of writes, and callers
    /// must not rely on it to undo more than the one append they made
    /// immediately before calling it.
    ///
    /// A no-op or session with no rows is not an error (mirrors the
    /// "no rows" convention used elsewhere in this crate, e.g.
    /// `ApprovalGate::pending_for_owner`) — deleting from an empty result
    /// set is a valid (if surprising) call, never a failure.
    pub async fn remove_last(&self, session_id: &str) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            conn.execute(
                "DELETE FROM messages WHERE id = (\
                    SELECT id FROM messages WHERE session_id = ?1 ORDER BY id DESC LIMIT 1\
                )",
                rusqlite::params![sid],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    /// WR-13-02 (ADR-8): persist a refused turn's raw payload as auditable
    /// evidence — "payload vai para auditoria, que é evidência, não
    /// contexto". Returns the new row's id, the recoverable audit
    /// reference (`load_blocked_turn` looks it back up) the caller can
    /// surface to the owner, e.g. in the paired assistant refusal message
    /// (WR-13-03).
    pub async fn record_blocked_turn(
        &self,
        session_id: &str,
        owner_id: &str,
        payload: &str,
        reason: &str,
    ) -> anyhow::Result<i64> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        let owner = owner_id.to_owned();
        let payload = payload.to_owned();
        let reason = reason.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let now = now_nanos();
            conn.execute(
                "INSERT INTO blocked_turns (session_id, owner_id, payload, reason, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![sid, owner, payload, reason, now],
            )?;
            Ok::<_, anyhow::Error>(conn.last_insert_rowid())
        })
        .await?
    }

    /// WR-13-02: recover a previously-recorded blocked-turn payload by its
    /// audit reference (the id `record_blocked_turn` returned). `None` when
    /// no such row exists — never an error for the "not found" case.
    pub async fn load_blocked_turn(&self, audit_ref: i64) -> anyhow::Result<Option<BlockedTurn>> {
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let mut stmt = conn.prepare(
                "SELECT session_id, owner_id, payload, reason, created_at \
                 FROM blocked_turns WHERE id = ?1",
            )?;
            let mut rows = stmt.query(rusqlite::params![audit_ref])?;
            if let Some(row) = rows.next()? {
                Ok::<_, anyhow::Error>(Some(BlockedTurn {
                    session_id: row.get(0)?,
                    owner_id: row.get(1)?,
                    payload: row.get(2)?,
                    reason: row.get(3)?,
                    created_at: row.get(4)?,
                }))
            } else {
                Ok(None)
            }
        })
        .await?
    }

    pub async fn replace_with_summary(
        &self,
        session_id: &str,
        summary: String,
        recent: &[Message],
    ) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        let recent = recent.to_vec();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;

            // Delete all old messages for this session
            conn.execute(
                "DELETE FROM messages WHERE session_id = ?1",
                rusqlite::params![sid],
            )?;

            let now: i64 = now_nanos();

            // Insert summary as system message
            let summary_content = serde_json::to_string(&MessageContent::Text(summary))
                .map_err(|e| anyhow::anyhow!("failed to serialize summary: {}", e))?;
            conn.execute(
                "INSERT INTO messages (session_id, role, content, tokens_used, created_at) VALUES (?1, 'system', ?2, NULL, ?3)",
                rusqlite::params![sid, summary_content, now],
            )?;

            // Insert recent messages in order
            for (i, msg) in recent.iter().enumerate() {
                let ts: i64 = now + (i as i64) + 1;
                let role_str = msg.role.to_string();
                let content_str = serde_json::to_string(&msg.content)
                    .map_err(|e| anyhow::anyhow!("failed to serialize content: {}", e))?;
                conn.execute(
                    "INSERT INTO messages (session_id, role, content, tokens_used, created_at) VALUES (?1, ?2, ?3, NULL, ?4)",
                    rusqlite::params![sid, role_str, content_str, ts],
                )?;
            }

            conn.execute(
                "UPDATE sessions SET updated_at = ?1 WHERE id = ?2",
                rusqlite::params![now, sid],
            )?;

            Ok::<_, anyhow::Error>(())
        }).await?
    }

    pub async fn update_budget(&self, cost_usd: f64) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let today = today_utc();
            conn.execute(
                "INSERT INTO budget(date, total_usd) VALUES(?1, ?2) \
                 ON CONFLICT(date) DO UPDATE SET total_usd = total_usd + ?2",
                rusqlite::params![today, cost_usd],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    pub async fn check_budget(&self, daily_limit: f64) -> anyhow::Result<bool> {
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let today = today_utc();
            let mut stmt = conn.prepare("SELECT total_usd FROM budget WHERE date = ?1")?;
            let mut rows = stmt.query(rusqlite::params![today])?;
            if let Some(row) = rows.next()? {
                let total: f64 = row.get(0)?;
                Ok::<_, anyhow::Error>(total < daily_limit)
            } else {
                Ok(true) // no spend today
            }
        })
        .await?
    }

    /// Dollars recorded against today's budget so far (`0.0` when nothing
    /// was spent) — the same figure [`SessionManager::check_budget`] compares.
    pub async fn spent_today(&self) -> anyhow::Result<f64> {
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let total = conn
                .query_row(
                    "SELECT total_usd FROM budget WHERE date = ?1",
                    rusqlite::params![today_utc()],
                    |row| row.get::<_, f64>(0),
                )
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(0.0),
                    other => Err(other),
                })?;
            Ok::<_, anyhow::Error>(total)
        })
        .await?
    }

    /// BUP-04: fold one call's (or one turn's) usage into `session_id`'s
    /// running total. `cost_usd` adds when the delta carries a figure; the
    /// stored fidelity degrades to the least certain one seen.
    pub async fn record_session_usage(
        &self,
        session_id: &str,
        delta: &crate::task::UsageAccum,
    ) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        let d = *delta;
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            conn.execute(
                "INSERT INTO session_usage(session_id, llm_calls, input_tokens, output_tokens, \
                     cache_read_tokens, cache_write_tokens, cost_usd, coverage_rank, updated_at) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(session_id) DO UPDATE SET \
                     llm_calls = llm_calls + ?2, \
                     input_tokens = input_tokens + ?3, \
                     output_tokens = output_tokens + ?4, \
                     cache_read_tokens = cache_read_tokens + ?5, \
                     cache_write_tokens = cache_write_tokens + ?6, \
                     cost_usd = CASE WHEN ?7 IS NULL THEN cost_usd \
                                     ELSE COALESCE(cost_usd, 0.0) + ?7 END, \
                     coverage_rank = MIN(coverage_rank, ?8), \
                     updated_at = ?9",
                rusqlite::params![
                    sid,
                    i64::from(d.llm_calls),
                    d.input_tokens as i64,
                    d.output_tokens as i64,
                    d.cache_read_tokens as i64,
                    d.cache_write_tokens as i64,
                    d.cost_usd,
                    coverage_rank(d.cost_coverage),
                    now_nanos(),
                ],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    /// BUP-04: the running usage total of `session_id` (a default, empty
    /// accumulator when the session recorded nothing).
    pub async fn session_usage(&self, session_id: &str) -> anyhow::Result<crate::task::UsageAccum> {
        let path = self.db_path.clone();
        let sid = session_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let row = conn.query_row(
                "SELECT llm_calls, input_tokens, output_tokens, cache_read_tokens, \
                        cache_write_tokens, cost_usd, coverage_rank \
                 FROM session_usage WHERE session_id = ?1",
                rusqlite::params![sid],
                |row| {
                    Ok(crate::task::UsageAccum {
                        llm_calls: row.get::<_, i64>(0)?.max(0) as u32,
                        input_tokens: row.get::<_, i64>(1)?.max(0) as u64,
                        output_tokens: row.get::<_, i64>(2)?.max(0) as u64,
                        cache_read_tokens: row.get::<_, i64>(3)?.max(0) as u64,
                        cache_write_tokens: row.get::<_, i64>(4)?.max(0) as u64,
                        cost_usd: row.get::<_, Option<f64>>(5)?,
                        cost_coverage: coverage_from_rank(row.get::<_, i64>(6)?),
                        ..Default::default()
                    })
                },
            );
            match row {
                Ok(u) => Ok::<_, anyhow::Error>(u),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(crate::task::UsageAccum::default()),
                Err(e) => Err(e.into()),
            }
        })
        .await?
    }

    /// Ciclo 2.4 (`docs/SUPPORT-MATRIX.md` §3): persists an
    /// `AgentRuntime::SessionHandle` under a caller-chosen `key`, upserting on
    /// a re-save (e.g. a re-issued handle after `resume`). `key` is the
    /// Bastion session_id for a runtime-backed conversation (mode 2), or a
    /// per-task key for a delegated task (mode 3).
    pub async fn save_runtime_handle(
        &self,
        key: &str,
        handle: &bastion_agent_runtime::SessionHandle,
    ) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        let key = key.to_owned();
        let runtime_id = handle.runtime_id.clone();
        let owner = handle.owner.clone();
        let external_ref = handle.external_ref.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let now = now_nanos();
            conn.execute(
                "INSERT INTO runtime_sessions(key, runtime_id, owner_id, external_ref, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(key) DO UPDATE SET \
                    runtime_id = excluded.runtime_id, \
                    owner_id = excluded.owner_id, \
                    external_ref = excluded.external_ref, \
                    updated_at = excluded.updated_at",
                rusqlite::params![key, runtime_id, owner, external_ref, now],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    /// Loads a previously persisted handle for `key`, if any — `None` when
    /// nothing was ever saved under it (a fresh conversation/task, not an
    /// error).
    pub async fn load_runtime_handle(
        &self,
        key: &str,
    ) -> anyhow::Result<Option<bastion_agent_runtime::SessionHandle>> {
        let path = self.db_path.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            let mut stmt = conn.prepare(
                "SELECT runtime_id, owner_id, external_ref FROM runtime_sessions WHERE key = ?1",
            )?;
            let mut rows = stmt.query(rusqlite::params![key])?;
            if let Some(row) = rows.next()? {
                Ok::<_, anyhow::Error>(Some(bastion_agent_runtime::SessionHandle {
                    runtime_id: row.get(0)?,
                    owner: row.get(1)?,
                    external_ref: row.get(2)?,
                }))
            } else {
                Ok(None)
            }
        })
        .await?
    }

    /// Removes a persisted handle — the session/task is over (ended,
    /// cancelled) and no longer resumable/needed. Idempotent: deleting an
    /// already-absent key is not an error.
    pub async fn delete_runtime_handle(&self, key: &str) -> anyhow::Result<()> {
        let path = self.db_path.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            conn.execute(
                "DELETE FROM runtime_sessions WHERE key = ?1",
                rusqlite::params![key],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }
}

fn coverage_rank(c: bastion_agent_runtime::BudgetCoverage) -> i64 {
    match c {
        bastion_agent_runtime::BudgetCoverage::Unknown => 0,
        bastion_agent_runtime::BudgetCoverage::Estimated => 1,
        bastion_agent_runtime::BudgetCoverage::Reported => 2,
    }
}

fn coverage_from_rank(rank: i64) -> bastion_agent_runtime::BudgetCoverage {
    match rank {
        2 => bastion_agent_runtime::BudgetCoverage::Reported,
        1 => bastion_agent_runtime::BudgetCoverage::Estimated,
        _ => bastion_agent_runtime::BudgetCoverage::Unknown,
    }
}

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

fn today_utc() -> String {
    // Simple UTC date — seconds since epoch / 86400 → days since epoch
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = secs / 86400;
    // days since 1970-01-01 → year/month/day
    // Use a simple calculation (no chrono dependency)
    let (y, m, d) = days_to_ymd(days);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Convert days since Unix epoch to (year, month, day).
fn days_to_ymd(mut days: u64) -> (u64, u64, u64) {
    let mut year = 1970u64;
    loop {
        let leap = is_leap(year);
        let days_in_year = if leap { 366 } else { 365 };
        if days < days_in_year {
            break;
        }
        days -= days_in_year;
        year += 1;
    }
    let leap = is_leap(year);
    let month_days: [u64; 12] = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1u64;
    for &md in &month_days {
        if days < md {
            break;
        }
        days -= md;
        month += 1;
    }
    (year, month, days + 1)
}

fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    async fn make_db() -> (NamedTempFile, SessionManager) {
        let f = NamedTempFile::new().expect("tempfile");
        let path = f.path().to_str().unwrap().to_owned();
        let sm = SessionManager::new(&path);
        sm.init_schema().await.expect("init_schema");
        (f, sm)
    }

    #[tokio::test]
    async fn test_init_schema_idempotent_rerun() {
        let (_f, sm) = make_db().await;
        // Re-running init_schema against the same DB must not error.
        sm.init_schema().await.expect("second init_schema call");
    }

    #[tokio::test]
    async fn ensure_session_for_creates_accepts_and_refuses_other_owner() {
        let (_f, sm) = make_db().await;
        sm.ensure_session_for("conv-1", "alice").await.unwrap();
        // Idempotent for the same owner.
        sm.ensure_session_for("conv-1", "alice").await.unwrap();
        assert_eq!(
            sm.load_most_recent_id_for("alice")
                .await
                .unwrap()
                .as_deref(),
            Some("conv-1")
        );

        let err = sm.ensure_session_for("conv-1", "bob").await.unwrap_err();
        assert!(matches!(
            err.downcast_ref::<BastionError>(),
            Some(BastionError::SessionOwnerMismatch { session_id }) if session_id == "conv-1"
        ));
        assert!(sm.load_most_recent_id_for("bob").await.unwrap().is_none());
        assert!(sm.ensure_session_for("", "alice").await.is_err());
    }

    #[tokio::test]
    async fn test_approval_queue_table_columns() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        let mut stmt = conn
            .prepare("PRAGMA table_info(approval_queue)")
            .expect("prepare");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query_map")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");
        for expected in [
            "id",
            "owner_id",
            "capability_name",
            "args_json",
            "idempotency_hash",
            "status",
            "result_json",
            "created_at",
            "resolved_at",
            "executed_at",
        ] {
            assert!(
                cols.iter().any(|c| c == expected),
                "approval_queue missing column {expected}, has {cols:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_permission_queue_table_columns() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        let mut stmt = conn
            .prepare("PRAGMA table_info(permission_queue)")
            .expect("prepare");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query_map")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");
        for expected in [
            "id",
            "req_id",
            "owner_id",
            "session_runtime_id",
            "session_owner",
            "session_external_ref",
            "action_json",
            "detail",
            "status",
            "decision_json",
            "raised_at",
            "expires_at",
            "resolved_at",
        ] {
            assert!(
                cols.iter().any(|c| c == expected),
                "permission_queue missing column {expected}, has {cols:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_composio_connections_table_columns() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        let mut stmt = conn
            .prepare("PRAGMA table_info(composio_connections)")
            .expect("prepare");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query_map")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");
        for expected in [
            "id",
            "owner_id",
            "toolkit",
            "connected_account_id",
            "status",
            "created_at",
            "updated_at",
        ] {
            assert!(
                cols.iter().any(|c| c == expected),
                "composio_connections missing column {expected}, has {cols:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_composio_connections_unique_owner_toolkit() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        conn.execute(
            "INSERT INTO composio_connections (owner_id, toolkit, connected_account_id, status, created_at, updated_at) VALUES ('owner1', 'gmail', 'acct1', 'active', 1, 1)",
            [],
        )
        .expect("first insert");
        let second = conn.execute(
            "INSERT INTO composio_connections (owner_id, toolkit, connected_account_id, status, created_at, updated_at) VALUES ('owner1', 'gmail', 'acct2', 'active', 2, 2)",
            [],
        );
        assert!(
            second.is_err(),
            "duplicate (owner_id, toolkit) must violate UNIQUE index"
        );
    }

    /// SEC-03 forgery fix: `composio_oauth_state` is the CSPRNG state-nonce table that
    /// binds an OAuth callback to the owner/toolkit that actually initiated it — the
    /// callback handler must never trust `owner`/`toolkit` fields on the request body
    /// (T-11-06-01, OAuth callback forgery / IDOR).
    #[tokio::test]
    async fn test_composio_oauth_state_table_columns() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        let mut stmt = conn
            .prepare("PRAGMA table_info(composio_oauth_state)")
            .expect("prepare");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query_map")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");
        for expected in ["state", "owner_id", "toolkit", "expires_at"] {
            assert!(
                cols.iter().any(|c| c == expected),
                "composio_oauth_state missing column {expected}, has {cols:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_composio_oauth_state_primary_key_rejects_duplicate() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        conn.execute(
            "INSERT INTO composio_oauth_state (state, owner_id, toolkit, expires_at) VALUES ('tok1', 'owner1', 'gmail', 999999999999)",
            [],
        )
        .expect("first insert");
        let second = conn.execute(
            "INSERT INTO composio_oauth_state (state, owner_id, toolkit, expires_at) VALUES ('tok1', 'owner2', 'slack', 999999999999)",
            [],
        );
        assert!(
            second.is_err(),
            "duplicate state token must violate PRIMARY KEY (single-use, CSPRNG-collision-resistant)"
        );
    }

    #[tokio::test]
    async fn test_approval_queue_unique_idempotency_hash() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");
        conn.execute(
            "INSERT INTO approval_queue (owner_id, capability_name, args_json, idempotency_hash, created_at) VALUES ('owner1', 'cap.send_email', '{}', 'hash1', 1)",
            [],
        )
        .expect("first insert");
        let second = conn.execute(
            "INSERT INTO approval_queue (owner_id, capability_name, args_json, idempotency_hash, created_at) VALUES ('owner1', 'cap.send_email', '{}', 'hash1', 2)",
            [],
        );
        assert!(
            second.is_err(),
            "duplicate idempotency_hash must violate UNIQUE constraint"
        );
    }

    #[tokio::test]
    async fn test_init_schema_idempotent_rerun_after_beliefs_migration() {
        let (_f, sm) = make_db().await;
        // Re-running init_schema a second time (post bi-temporal ALTER TABLE
        // additions) must still be a no-op — duplicate-column errors swallowed.
        sm.init_schema().await.expect("second init_schema call");
    }

    #[tokio::test]
    async fn test_beliefs_bitemporal_columns_nullable_and_default_null() {
        let (_f, sm) = make_db().await;
        let path = sm.db_path.clone();
        let conn = open_conn(&path).expect("open_conn");

        // Pre-existing-style insert that omits the new bi-temporal columns.
        conn.execute(
            "INSERT INTO beliefs (owner_id, persona_tag, content, weight, revoked, is_core, created_at) VALUES ('owner1', NULL, 'test belief', 1.0, 0, 0, 1)",
            [],
        )
        .expect("insert belief");

        let mut stmt = conn.prepare("PRAGMA table_info(beliefs)").expect("prepare");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query_map")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");
        for expected in [
            "valid_from",
            "valid_until",
            "superseded_by",
            "supersedes_at",
        ] {
            assert!(
                cols.iter().any(|c| c == expected),
                "beliefs missing column {expected}, has {cols:?}"
            );
        }

        let mut stmt = conn
            .prepare(
                "SELECT valid_from, valid_until, superseded_by, supersedes_at FROM beliefs WHERE content = 'test belief'",
            )
            .expect("prepare select");
        let mut rows = stmt.query([]).expect("query");
        let row = rows.next().expect("row").expect("row present");
        let valid_from: Option<i64> = row.get(0).expect("valid_from");
        let valid_until: Option<i64> = row.get(1).expect("valid_until");
        let superseded_by: Option<i64> = row.get(2).expect("superseded_by");
        let supersedes_at: Option<i64> = row.get(3).expect("supersedes_at");
        assert_eq!(valid_from, None);
        assert_eq!(valid_until, None);
        assert_eq!(superseded_by, None);
        assert_eq!(supersedes_at, None);
    }

    // ── Ciclo 2.4 — runtime_sessions (SessionHandle persistence) ─────────────

    fn sample_handle(external_ref: &str) -> bastion_agent_runtime::SessionHandle {
        bastion_agent_runtime::SessionHandle {
            runtime_id: "codex_app_server".to_string(),
            owner: "alice".to_string(),
            external_ref: external_ref.to_string(),
        }
    }

    #[tokio::test]
    async fn test_load_runtime_handle_returns_none_when_never_saved() {
        let (_f, sm) = make_db().await;
        assert!(sm
            .load_runtime_handle("sess-1")
            .await
            .expect("load must not error")
            .is_none());
    }

    #[tokio::test]
    async fn test_save_then_load_runtime_handle_round_trips() {
        let (_f, sm) = make_db().await;
        let handle = sample_handle("thread-abc");
        sm.save_runtime_handle("sess-1", &handle)
            .await
            .expect("save");
        let loaded = sm
            .load_runtime_handle("sess-1")
            .await
            .expect("load")
            .expect("must be present after save");
        assert_eq!(loaded.runtime_id, handle.runtime_id);
        assert_eq!(loaded.owner, handle.owner);
        assert_eq!(loaded.external_ref, handle.external_ref);
    }

    /// Re-saving under the same key upserts (e.g. a re-issued handle after a
    /// `resume`) rather than erroring on the PRIMARY KEY conflict.
    #[tokio::test]
    async fn test_save_runtime_handle_upserts_on_same_key() {
        let (_f, sm) = make_db().await;
        sm.save_runtime_handle("sess-1", &sample_handle("thread-old"))
            .await
            .expect("first save");
        sm.save_runtime_handle("sess-1", &sample_handle("thread-new"))
            .await
            .expect("second save must upsert, not error");
        let loaded = sm
            .load_runtime_handle("sess-1")
            .await
            .expect("load")
            .expect("present");
        assert_eq!(loaded.external_ref, "thread-new");
    }

    /// Two different keys (e.g. a conversation session + a delegated task)
    /// persist independently.
    #[tokio::test]
    async fn test_runtime_handles_are_isolated_per_key() {
        let (_f, sm) = make_db().await;
        sm.save_runtime_handle("sess-1", &sample_handle("thread-conversation"))
            .await
            .expect("save conversation handle");
        sm.save_runtime_handle("task-42", &sample_handle("thread-task"))
            .await
            .expect("save task handle");
        assert_eq!(
            sm.load_runtime_handle("sess-1")
                .await
                .expect("load")
                .expect("present")
                .external_ref,
            "thread-conversation"
        );
        assert_eq!(
            sm.load_runtime_handle("task-42")
                .await
                .expect("load")
                .expect("present")
                .external_ref,
            "thread-task"
        );
    }

    #[tokio::test]
    async fn test_delete_runtime_handle_removes_it() {
        let (_f, sm) = make_db().await;
        sm.save_runtime_handle("sess-1", &sample_handle("thread-abc"))
            .await
            .expect("save");
        sm.delete_runtime_handle("sess-1").await.expect("delete");
        assert!(sm
            .load_runtime_handle("sess-1")
            .await
            .expect("load must not error")
            .is_none());
    }

    /// Deleting a key that was never saved is not an error (idempotent).
    #[tokio::test]
    async fn test_delete_runtime_handle_on_absent_key_is_not_an_error() {
        let (_f, sm) = make_db().await;
        sm.delete_runtime_handle("never-existed")
            .await
            .expect("delete of absent key must not error");
    }

    // ── WR-13 (ADR-8) — remove_last / blocked_turns audit ────────────────

    /// WR-13-01: `remove_last` deletes exactly the one row just appended,
    /// leaving any earlier history untouched.
    #[tokio::test]
    async fn test_remove_last_deletes_only_the_most_recent_message() {
        let (_f, sm) = make_db().await;
        let sid = sm.create_session().await.expect("create_session");
        sm.append(
            &sid,
            Message {
                role: Role::User,
                content: MessageContent::Text("kept".to_owned()),
            },
            None,
        )
        .await
        .expect("append kept");
        sm.append(
            &sid,
            Message {
                role: Role::User,
                content: MessageContent::Text("to be removed".to_owned()),
            },
            None,
        )
        .await
        .expect("append to be removed");

        sm.remove_last(&sid).await.expect("remove_last");

        let remaining = sm.load_recent(&sid).await.expect("load_recent");
        assert_eq!(remaining.len(), 1);
        match &remaining[0].content {
            MessageContent::Text(t) => assert_eq!(t, "kept"),
            other => panic!("expected Text(\"kept\"), got: {other:?}"),
        }
    }

    /// `remove_last` on a session with no messages is not an error.
    #[tokio::test]
    async fn test_remove_last_on_empty_session_is_not_an_error() {
        let (_f, sm) = make_db().await;
        let sid = sm.create_session().await.expect("create_session");
        sm.remove_last(&sid)
            .await
            .expect("remove_last on empty must not error");
    }

    /// WR-13-02: a recorded blocked turn round-trips with its full,
    /// un-redacted payload and reason, and is recoverable by the returned id.
    #[tokio::test]
    async fn test_record_and_load_blocked_turn_round_trips() {
        let (_f, sm) = make_db().await;
        let sid = sm.create_session().await.expect("create_session");
        let audit_ref = sm
            .record_blocked_turn(
                &sid,
                "alice",
                "the exact refused payload",
                "Privacy egress blocked: local-only context bound for non-Ollama provider",
            )
            .await
            .expect("record_blocked_turn");

        let recovered = sm
            .load_blocked_turn(audit_ref)
            .await
            .expect("load_blocked_turn")
            .expect("must be present after record");
        assert_eq!(recovered.session_id, sid);
        assert_eq!(recovered.owner_id, "alice");
        assert_eq!(recovered.payload, "the exact refused payload");
        assert!(recovered.reason.contains("Privacy egress blocked"));
    }

    /// Loading an audit reference that was never recorded is `None`, not an error.
    #[tokio::test]
    async fn test_load_blocked_turn_returns_none_when_never_recorded() {
        let (_f, sm) = make_db().await;
        assert!(sm
            .load_blocked_turn(1)
            .await
            .expect("load must not error")
            .is_none());
    }
}
