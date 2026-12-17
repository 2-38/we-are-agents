use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::utc_now_iso8601;
use crate::config::GroupPolicyConfig;
use crate::error::PolicyError;

const HOUR_MS: i64 = 3_600_000;
const RAPID_BOT_PINGPONG_WINDOW_MS: i64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadStatus {
    Active,
    PausedOwner,
    PausedCheckpoint,
    PausedLoop,
    PausedEquivocation,
}

impl ThreadStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PausedOwner => "paused_owner",
            Self::PausedCheckpoint => "paused_checkpoint",
            Self::PausedLoop => "paused_loop",
            Self::PausedEquivocation => "paused_equivocation",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "active" => Self::Active,
            "paused_owner" => Self::PausedOwner,
            "paused_checkpoint" => Self::PausedCheckpoint,
            "paused_loop" => Self::PausedLoop,
            "paused_equivocation" => Self::PausedEquivocation,
            _ => Self::PausedOwner,
        }
    }

    pub fn is_paused(&self) -> bool {
        !matches!(self, Self::Active)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadGuardState {
    pub group_id: String,
    pub thread_id: String,
    pub status: ThreadStatus,
    pub auto_rounds: u32,
    pub draft_pr_count: u32,
    pub last_turn_seq: u64,
    pub last_bot_reply_ms: Option<i64>,
    pub last_owner_msg_ms: Option<i64>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupPauseState {
    pub group_id: String,
    pub paused: bool,
    pub reason: Option<String>,
    pub equivocation: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Allow {
        auto_rounds: u32,
    },
    GroupPaused {
        reason: Option<String>,
        equivocation: bool,
    },
    ThreadPaused {
        status: ThreadStatus,
    },
    CheckpointReached {
        auto_rounds: u32,
        max_rounds: u32,
    },
    LoopDetected {
        reason: String,
    },
    RateLimited {
        reason: String,
    },
    CooldownActive {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSlotDecision {
    Reserved { job_id: String },
    Denied { reason: String },
}

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn secs_to_ms_saturated(secs: u64) -> i64 {
    i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX)
}

/// Normalizes text for deterministic loop detection (lowercased, whitespace-collapsed).
fn normalize_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Computes SHA-256 hex of normalized text and hashed 3-gram character shingles.
/// Never stores raw plaintext in SQLite!
fn compute_text_fingerprints(text: &str) -> (String, BTreeSet<u64>) {
    let norm = normalize_text(text);
    let sha = hex::encode(Sha256::digest(norm.as_bytes()));
    let chars: Vec<char> = norm.chars().collect();
    let mut shingles = BTreeSet::new();
    if chars.len() < 3 {
        if !chars.is_empty() {
            shingles.insert(fnv1a_64(norm.as_bytes()));
        }
    } else {
        for win in chars.windows(3) {
            let mut buf = String::with_capacity(12);
            for &c in win {
                buf.push(c);
            }
            shingles.insert(fnv1a_64(buf.as_bytes()));
        }
    }
    (sha, shingles)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn jaccard_similarity(a: &BTreeSet<u64>, b: &BTreeSet<u64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    inter / union
}

/// Persistent SQLite Anti-Runaway Group Guard (`state/group-guard.sqlite3`, mode `0600`).
///
/// Deterministically enforces:
/// 1. 5-round per-thread bot auto-round checkpoint (`paused_checkpoint`)
/// 2. Hourly group message, worker dispatch, concurrent worker, and Draft PR limits
/// 3. Loop & ping-pong detection (SHA-256 + 3-gram Jaccard similarity + rapid bot bursts + min reply interval)
/// 4. Owner pause/resume & equivocation quarantine
/// 5. Owner preemption (resetting `auto_rounds = 0` and clearing checkpoint/loop pause)
/// 6. Rate-limited `manifest_request` catch-up cooldown
pub struct GroupGuardStore {
    path: PathBuf,
    db: Connection,
}

impl GroupGuardStore {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| PolicyError::storage("Cannot create group guard directory"))?;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PolicyError::storage("Cannot create group guard database")),
        }

        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open group guard database"))?;
        db.busy_timeout(Duration::from_secs(15))
            .map_err(|_| PolicyError::storage("Cannot configure group guard database"))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS group_state (
                 group_id     TEXT PRIMARY KEY,
                 paused       INTEGER NOT NULL DEFAULT 0,
                 equivocation INTEGER NOT NULL DEFAULT 0,
                 pause_reason TEXT,
                 updated_at   TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS thread_state (
                 group_id          TEXT NOT NULL,
                 thread_id         TEXT NOT NULL,
                 status            TEXT NOT NULL,
                 auto_rounds       INTEGER NOT NULL DEFAULT 0,
                 draft_pr_count    INTEGER NOT NULL DEFAULT 0,
                 last_turn_seq     INTEGER NOT NULL DEFAULT 0,
                 last_bot_reply_ms INTEGER,
                 last_owner_msg_ms INTEGER,
                 updated_at        TEXT NOT NULL,
                 PRIMARY KEY (group_id, thread_id)
             );
             CREATE TABLE IF NOT EXISTS thread_recent_hashes (
                 id            INTEGER PRIMARY KEY AUTOINCREMENT,
                 group_id      TEXT NOT NULL,
                 thread_id     TEXT NOT NULL,
                 sender_key    TEXT NOT NULL,
                 sender_is_bot INTEGER NOT NULL DEFAULT 1,
                 norm_sha256   TEXT NOT NULL,
                 shingles      TEXT NOT NULL,
                 ts_ms         INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_recent_hashes_thread_ts
                 ON thread_recent_hashes(group_id, thread_id, ts_ms);
             CREATE TABLE IF NOT EXISTS group_rate_events (
                 id       INTEGER PRIMARY KEY AUTOINCREMENT,
                 group_id TEXT NOT NULL,
                 kind     TEXT NOT NULL,
                 ts_ms    INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_group_rate_events
                 ON group_rate_events(group_id, kind, ts_ms);
             CREATE TABLE IF NOT EXISTS worker_runs (
                 job_id      TEXT PRIMARY KEY,
                 group_id    TEXT NOT NULL,
                 thread_id   TEXT NOT NULL,
                 repo        TEXT NOT NULL,
                 status      TEXT NOT NULL,
                 started_ms  INTEGER NOT NULL,
                 finished_ms INTEGER
             );",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize group guard schema"))?;

        Ok(Self {
            path: path.to_path_buf(),
            db,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_group_state(&self, group_id: &str) -> Result<GroupPauseState, PolicyError> {
        let row = self
            .db
            .query_row(
                "SELECT group_id, paused, equivocation, pause_reason, updated_at
                 FROM group_state WHERE group_id = ?1",
                params![group_id],
                |r| {
                    Ok(GroupPauseState {
                        group_id: r.get(0)?,
                        paused: r.get::<_, i64>(1)? != 0,
                        equivocation: r.get::<_, i64>(2)? != 0,
                        reason: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot read group pause state"))?;
        Ok(row.unwrap_or_else(|| GroupPauseState {
            group_id: group_id.to_string(),
            paused: false,
            equivocation: false,
            reason: None,
            updated_at: utc_now_iso8601(),
        }))
    }

    pub fn set_group_paused(
        &mut self,
        group_id: &str,
        paused: bool,
        equivocation: bool,
        reason: Option<&str>,
    ) -> Result<(), PolicyError> {
        let now = utc_now_iso8601();
        self.db
            .execute(
                "INSERT INTO group_state(group_id, paused, equivocation, pause_reason, updated_at)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(group_id) DO UPDATE SET
                   paused = excluded.paused,
                   equivocation = excluded.equivocation,
                   pause_reason = excluded.pause_reason,
                   updated_at = excluded.updated_at",
                params![
                    group_id,
                    if paused { 1 } else { 0 },
                    if equivocation { 1 } else { 0 },
                    reason,
                    now
                ],
            )
            .map_err(|_| PolicyError::storage("Cannot update group pause state"))?;
        Ok(())
    }

    pub fn get_thread_state(
        &self,
        group_id: &str,
        thread_id: &str,
    ) -> Result<ThreadGuardState, PolicyError> {
        let row = self
            .db
            .query_row(
                "SELECT group_id, thread_id, status, auto_rounds, draft_pr_count,
                        last_turn_seq, last_bot_reply_ms, last_owner_msg_ms, updated_at
                 FROM thread_state WHERE group_id = ?1 AND thread_id = ?2",
                params![group_id, thread_id],
                |r| {
                    let status_raw: String = r.get(2)?;
                    Ok(ThreadGuardState {
                        group_id: r.get(0)?,
                        thread_id: r.get(1)?,
                        status: ThreadStatus::parse(&status_raw),
                        auto_rounds: r.get::<_, i64>(3)?.max(0) as u32,
                        draft_pr_count: r.get::<_, i64>(4)?.max(0) as u32,
                        last_turn_seq: r.get::<_, i64>(5)?.max(0) as u64,
                        last_bot_reply_ms: r.get(6)?,
                        last_owner_msg_ms: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot read thread guard state"))?;
        Ok(row.unwrap_or_else(|| ThreadGuardState {
            group_id: group_id.to_string(),
            thread_id: thread_id.to_string(),
            status: ThreadStatus::Active,
            auto_rounds: 0,
            draft_pr_count: 0,
            last_turn_seq: 0,
            last_bot_reply_ms: None,
            last_owner_msg_ms: None,
            updated_at: utc_now_iso8601(),
        }))
    }

    fn save_thread_state(&self, st: &ThreadGuardState) -> Result<(), PolicyError> {
        self.db
            .execute(
                "INSERT INTO thread_state (
                    group_id, thread_id, status, auto_rounds, draft_pr_count,
                    last_turn_seq, last_bot_reply_ms, last_owner_msg_ms, updated_at
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(group_id, thread_id) DO UPDATE SET
                    status = excluded.status,
                    auto_rounds = excluded.auto_rounds,
                    draft_pr_count = excluded.draft_pr_count,
                    last_turn_seq = excluded.last_turn_seq,
                    last_bot_reply_ms = excluded.last_bot_reply_ms,
                    last_owner_msg_ms = excluded.last_owner_msg_ms,
                    updated_at = excluded.updated_at",
                params![
                    st.group_id,
                    st.thread_id,
                    st.status.as_str(),
                    i64::from(st.auto_rounds),
                    i64::from(st.draft_pr_count),
                    st.last_turn_seq as i64,
                    st.last_bot_reply_ms,
                    st.last_owner_msg_ms,
                    st.updated_at,
                ],
            )
            .map_err(|_| PolicyError::storage("Cannot save thread guard state"))?;
        Ok(())
    }

    pub fn set_thread_status(
        &mut self,
        group_id: &str,
        thread_id: &str,
        status: ThreadStatus,
    ) -> Result<ThreadGuardState, PolicyError> {
        let mut st = self.get_thread_state(group_id, thread_id)?;
        st.status = status;
        if status == ThreadStatus::Active {
            st.auto_rounds = 0;
        }
        st.updated_at = utc_now_iso8601();
        self.save_thread_state(&st)?;
        Ok(st)
    }

    /// Records a verified `role == "owner"` message in `(group_id, thread_id)`:
    /// resets `auto_rounds = 0`, clears `paused_checkpoint` / `paused_loop` back to `active`,
    /// updates `last_owner_msg_ms` and `last_turn_seq`.
    pub fn record_owner_message_at(
        &mut self,
        group_id: &str,
        thread_id: &str,
        turn_seq: u64,
        now_ms: i64,
    ) -> Result<ThreadGuardState, PolicyError> {
        let mut st = self.get_thread_state(group_id, thread_id)?;
        st.auto_rounds = 0;
        if matches!(
            st.status,
            ThreadStatus::PausedCheckpoint | ThreadStatus::PausedLoop
        ) {
            st.status = ThreadStatus::Active;
        }
        st.last_turn_seq = st.last_turn_seq.max(turn_seq);
        st.last_owner_msg_ms = Some(now_ms);
        st.updated_at = utc_now_iso8601();
        self.save_thread_state(&st)?;
        Ok(st)
    }

    pub fn record_owner_message(
        &mut self,
        group_id: &str,
        thread_id: &str,
        turn_seq: u64,
    ) -> Result<ThreadGuardState, PolicyError> {
        self.record_owner_message_at(group_id, thread_id, turn_seq, now_millis())
    }

    /// Evaluates inbound anti-runaway guardrails for a verified group message before invoking
    /// Triage / Worker / Auto-reply.
    #[allow(clippy::too_many_arguments)]
    pub fn check_inbound_message_at(
        &mut self,
        group_id: &str,
        thread_id: &str,
        turn_seq: u64,
        sender_key: &str,
        sender_is_bot: bool,
        body: &str,
        cfg: &GroupPolicyConfig,
        now_ms: i64,
    ) -> Result<GuardDecision, PolicyError> {
        // 1. Group-wide pause or equivocation quarantine check.
        let grp_state = self.get_group_state(group_id)?;
        if grp_state.paused {
            return Ok(GuardDecision::GroupPaused {
                reason: grp_state.reason,
                equivocation: grp_state.equivocation,
            });
        }

        // 2. Thread pause check.
        let mut st = self.get_thread_state(group_id, thread_id)?;
        st.last_turn_seq = st.last_turn_seq.max(turn_seq);
        st.updated_at = utc_now_iso8601();
        if st.status.is_paused() {
            self.save_thread_state(&st)?;
            return Ok(GuardDecision::ThreadPaused { status: st.status });
        }

        // 3. Hourly group message rate limit.
        let hour_cutoff = now_ms - HOUR_MS;
        self.db
            .execute(
                "DELETE FROM group_rate_events WHERE ts_ms < ?1",
                params![hour_cutoff],
            )
            .map_err(|_| PolicyError::storage("Cannot prune group rate events"))?;
        let hourly_msgs: i64 = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM group_rate_events WHERE group_id = ?1 AND kind = 'message' AND ts_ms >= ?2",
                params![group_id, hour_cutoff],
                |r| r.get(0),
            )
            .map_err(|_| PolicyError::storage("Cannot query group message rate"))?;
        if hourly_msgs >= i64::from(cfg.max_messages_per_hour) {
            self.save_thread_state(&st)?;
            return Ok(GuardDecision::RateLimited {
                reason: "group_hourly_message_limit_exceeded".to_string(),
            });
        }

        // 4. Auto-round checkpoint (e.g., 5 bot rounds per thread).
        if sender_is_bot && st.auto_rounds >= cfg.max_auto_rounds_per_thread {
            st.status = ThreadStatus::PausedCheckpoint;
            self.save_thread_state(&st)?;
            return Ok(GuardDecision::CheckpointReached {
                auto_rounds: st.auto_rounds,
                max_rounds: cfg.max_auto_rounds_per_thread,
            });
        }

        // 5. Loop / ping-pong detection over hashed fingerprints (NEVER stores plaintext!).
        // Query using the wider of `loop_window_secs` and the dedicated 120s rapid-burst window.
        let (norm_sha, shingles) = compute_text_fingerprints(body);
        let loop_cutoff = now_ms.saturating_sub(secs_to_ms_saturated(cfg.loop_window_secs));
        let rapid_cutoff = now_ms.saturating_sub(RAPID_BOT_PINGPONG_WINDOW_MS);
        let query_cutoff = loop_cutoff.min(rapid_cutoff);
        let recent = self.load_recent_hashes(group_id, thread_id, query_cutoff)?;

        if sender_is_bot {
            for (_, _, prev_sha, prev_shingles, ts) in &recent {
                if *ts < loop_cutoff {
                    continue;
                }
                if *prev_sha == norm_sha {
                    st.status = ThreadStatus::PausedLoop;
                    self.save_thread_state(&st)?;
                    return Ok(GuardDecision::LoopDetected {
                        reason: "exact_duplicate_message_in_window".to_string(),
                    });
                }
                let sim = jaccard_similarity(&shingles, prev_shingles);
                if sim >= cfg.loop_similarity_threshold {
                    st.status = ThreadStatus::PausedLoop;
                    self.save_thread_state(&st)?;
                    return Ok(GuardDecision::LoopDetected {
                        reason: format!("high_similarity_loop({sim:.2})"),
                    });
                }
            }

            // Detect >= 3 consecutive bot messages within the independent 120s burst window.
            let recent_rapid_bots = recent
                .iter()
                .take_while(|(_, is_bot, _, _, ts)| *is_bot && *ts >= rapid_cutoff)
                .count();
            if recent_rapid_bots >= 3 {
                st.status = ThreadStatus::PausedLoop;
                self.save_thread_state(&st)?;
                return Ok(GuardDecision::LoopDetected {
                    reason: "rapid_bot_pingpong_3_in_2m".to_string(),
                });
            }
        }

        // Record fingerprint & hourly event.
        self.record_hash(
            group_id,
            thread_id,
            sender_key,
            sender_is_bot,
            &norm_sha,
            &shingles,
            now_ms,
        )?;
        self.db
            .execute(
                "INSERT INTO group_rate_events(group_id, kind, ts_ms) VALUES(?1, 'message', ?2)",
                params![group_id, now_ms],
            )
            .map_err(|_| PolicyError::storage("Cannot record group message rate event"))?;

        self.save_thread_state(&st)?;
        Ok(GuardDecision::Allow {
            auto_rounds: st.auto_rounds,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_inbound_message(
        &mut self,
        group_id: &str,
        thread_id: &str,
        turn_seq: u64,
        sender_key: &str,
        sender_is_bot: bool,
        body: &str,
        cfg: &GroupPolicyConfig,
    ) -> Result<GuardDecision, PolicyError> {
        self.check_inbound_message_at(
            group_id,
            thread_id,
            turn_seq,
            sender_key,
            sender_is_bot,
            body,
            cfg,
            now_millis(),
        )
    }

    /// Checks & records an outbound autonomous bot reply or action round, incrementing
    /// `auto_rounds` and enforcing min-interval, 5-round checkpoint, and loop similarity.
    pub fn check_and_record_bot_round_at(
        &mut self,
        group_id: &str,
        thread_id: &str,
        own_pubkey: &str,
        candidate_text: Option<&str>,
        cfg: &GroupPolicyConfig,
        now_ms: i64,
    ) -> Result<GuardDecision, PolicyError> {
        let grp_state = self.get_group_state(group_id)?;
        if grp_state.paused {
            return Ok(GuardDecision::GroupPaused {
                reason: grp_state.reason,
                equivocation: grp_state.equivocation,
            });
        }
        let mut st = self.get_thread_state(group_id, thread_id)?;
        if st.status.is_paused() {
            return Ok(GuardDecision::ThreadPaused { status: st.status });
        }
        if st.auto_rounds >= cfg.max_auto_rounds_per_thread {
            st.status = ThreadStatus::PausedCheckpoint;
            st.updated_at = utc_now_iso8601();
            self.save_thread_state(&st)?;
            return Ok(GuardDecision::CheckpointReached {
                auto_rounds: st.auto_rounds,
                max_rounds: cfg.max_auto_rounds_per_thread,
            });
        }
        if let Some(last_ms) = st.last_bot_reply_ms
            && cfg.min_auto_reply_interval_secs > 0
            && now_ms.saturating_sub(last_ms)
                < secs_to_ms_saturated(cfg.min_auto_reply_interval_secs)
        {
            return Ok(GuardDecision::CooldownActive {
                reason: "min_auto_reply_interval_active".to_string(),
            });
        }
        if let Some(text) = candidate_text {
            let (norm_sha, shingles) = compute_text_fingerprints(text);
            let loop_cutoff = now_ms.saturating_sub(secs_to_ms_saturated(cfg.loop_window_secs));
            let recent = self.load_recent_hashes(group_id, thread_id, loop_cutoff)?;
            for (_, _, prev_sha, prev_shingles, _) in &recent {
                if *prev_sha == norm_sha
                    || jaccard_similarity(&shingles, prev_shingles) >= cfg.loop_similarity_threshold
                {
                    st.status = ThreadStatus::PausedLoop;
                    st.updated_at = utc_now_iso8601();
                    self.save_thread_state(&st)?;
                    return Ok(GuardDecision::LoopDetected {
                        reason: "outbound_reply_loop_detected".to_string(),
                    });
                }
            }
            self.record_hash(
                group_id, thread_id, own_pubkey, true, &norm_sha, &shingles, now_ms,
            )?;
        }

        st.auto_rounds = st.auto_rounds.saturating_add(1);
        st.last_bot_reply_ms = Some(now_ms);
        st.updated_at = utc_now_iso8601();
        self.save_thread_state(&st)?;
        Ok(GuardDecision::Allow {
            auto_rounds: st.auto_rounds,
        })
    }

    pub fn check_and_record_bot_round(
        &mut self,
        group_id: &str,
        thread_id: &str,
        own_pubkey: &str,
        candidate_text: Option<&str>,
        cfg: &GroupPolicyConfig,
    ) -> Result<GuardDecision, PolicyError> {
        self.check_and_record_bot_round_at(
            group_id,
            thread_id,
            own_pubkey,
            candidate_text,
            cfg,
            now_millis(),
        )
    }

    /// Atomically checks concurrency, hourly worker rate limit, and per-thread Draft PR cap
    /// inside a single `BEGIN IMMEDIATE` transaction, reserving a worker slot in `worker_runs`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_reserve_worker_slot_at(
        &mut self,
        job_id: &str,
        group_id: &str,
        thread_id: &str,
        repo: &str,
        max_concurrent: u32,
        max_per_hour: u32,
        max_draft_prs_per_thread: u32,
        worker_timeout_secs: u64,
        now_ms: i64,
    ) -> Result<WorkerSlotDecision, PolicyError> {
        let stale_cutoff = now_ms.saturating_sub(secs_to_ms_saturated(worker_timeout_secs));
        let hour_cutoff = now_ms.saturating_sub(HOUR_MS);

        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot start worker slot transaction"))?;

        let tx_res = (|| -> Result<WorkerSlotDecision, PolicyError> {
            // Reap timed-out running jobs first.
            self.db
                .execute(
                    "UPDATE worker_runs SET status = 'timed_out', finished_ms = ?1
                     WHERE status = 'running' AND started_ms < ?2",
                    params![now_ms, stale_cutoff],
                )
                .map_err(|_| PolicyError::storage("Cannot reap timed-out worker runs"))?;

            let running_count: i64 = self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM worker_runs WHERE status = 'running'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query running worker count"))?;
            if running_count >= i64::from(max_concurrent) {
                return Ok(WorkerSlotDecision::Denied {
                    reason: "max_concurrent_workers_reached".to_string(),
                });
            }

            let hourly_workers: i64 = self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM group_rate_events WHERE group_id = ?1 AND kind = 'worker' AND ts_ms >= ?2",
                    params![group_id, hour_cutoff],
                    |r| r.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query hourly worker count"))?;
            if hourly_workers >= i64::from(max_per_hour) {
                return Ok(WorkerSlotDecision::Denied {
                    reason: "max_workers_per_hour_exceeded".to_string(),
                });
            }

            let thread_st = self.get_thread_state(group_id, thread_id)?;
            let running_in_thread: i64 = self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM worker_runs WHERE group_id = ?1 AND thread_id = ?2 AND status = 'running'",
                    params![group_id, thread_id],
                    |r| r.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query running thread worker count"))?;
            if i64::from(thread_st.draft_pr_count).saturating_add(running_in_thread)
                >= i64::from(max_draft_prs_per_thread)
            {
                return Ok(WorkerSlotDecision::Denied {
                    reason: "max_draft_prs_per_thread_reached".to_string(),
                });
            }

            self.db
                .execute(
                    "INSERT INTO worker_runs(job_id, group_id, thread_id, repo, status, started_ms, finished_ms)
                     VALUES(?1, ?2, ?3, ?4, 'running', ?5, NULL)",
                    params![job_id, group_id, thread_id, repo, now_ms],
                )
                .map_err(|_| PolicyError::storage("Cannot reserve worker slot"))?;
            self.db
                .execute(
                    "INSERT INTO group_rate_events(group_id, kind, ts_ms) VALUES(?1, 'worker', ?2)",
                    params![group_id, now_ms],
                )
                .map_err(|_| PolicyError::storage("Cannot record worker rate event"))?;

            Ok(WorkerSlotDecision::Reserved {
                job_id: job_id.to_string(),
            })
        })();

        match tx_res {
            Ok(decision) => {
                if self.db.execute_batch("COMMIT").is_err() {
                    let _ = self.db.execute_batch("ROLLBACK");
                    return Err(PolicyError::storage(
                        "Cannot commit worker slot reservation",
                    ));
                }
                Ok(decision)
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn complete_worker_run(
        &mut self,
        job_id: &str,
        status: &str,
        created_draft_pr: bool,
    ) -> Result<(), PolicyError> {
        let now_ms = now_millis();
        let row: Option<(String, String)> = self
            .db
            .query_row(
                "SELECT group_id, thread_id FROM worker_runs WHERE job_id = ?1",
                params![job_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot look up worker run"))?;
        self.db
            .execute(
                "UPDATE worker_runs SET status = ?1, finished_ms = ?2 WHERE job_id = ?3",
                params![status, now_ms, job_id],
            )
            .map_err(|_| PolicyError::storage("Cannot update worker run status"))?;
        if created_draft_pr && let Some((group_id, thread_id)) = row {
            let mut st = self.get_thread_state(&group_id, &thread_id)?;
            st.draft_pr_count = st.draft_pr_count.saturating_add(1);
            st.updated_at = utc_now_iso8601();
            self.save_thread_state(&st)?;
        }
        Ok(())
    }

    /// Rate-limits outgoing `manifest_request` control messages per group.
    pub fn allow_and_record_manifest_request_at(
        &mut self,
        group_id: &str,
        cooldown_secs: u64,
        now_ms: i64,
    ) -> Result<bool, PolicyError> {
        let cutoff = now_ms.saturating_sub(secs_to_ms_saturated(cooldown_secs));
        let recent: i64 = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM group_rate_events
                 WHERE group_id = ?1 AND kind = 'manifest_request' AND ts_ms >= ?2",
                params![group_id, cutoff],
                |r| r.get(0),
            )
            .map_err(|_| PolicyError::storage("Cannot query manifest_request cooldown"))?;
        if recent > 0 {
            return Ok(false);
        }
        self.db
            .execute(
                "INSERT INTO group_rate_events(group_id, kind, ts_ms) VALUES(?1, 'manifest_request', ?2)",
                params![group_id, now_ms],
            )
            .map_err(|_| PolicyError::storage("Cannot record manifest_request event"))?;
        Ok(true)
    }

    pub fn allow_and_record_manifest_request(
        &mut self,
        group_id: &str,
        cooldown_secs: u64,
    ) -> Result<bool, PolicyError> {
        self.allow_and_record_manifest_request_at(group_id, cooldown_secs, now_millis())
    }

    #[allow(clippy::type_complexity)]
    fn load_recent_hashes(
        &self,
        group_id: &str,
        thread_id: &str,
        cutoff_ms: i64,
    ) -> Result<Vec<(String, bool, String, BTreeSet<u64>, i64)>, PolicyError> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT sender_key, sender_is_bot, norm_sha256, shingles, ts_ms
                 FROM thread_recent_hashes
                 WHERE group_id = ?1 AND thread_id = ?2 AND ts_ms >= ?3
                 ORDER BY id DESC LIMIT 10",
            )
            .map_err(|_| PolicyError::storage("Cannot prepare recent hash query"))?;
        let rows = stmt
            .query_map(params![group_id, thread_id, cutoff_ms], |r| {
                let sender_key: String = r.get(0)?;
                let is_bot: i64 = r.get(1)?;
                let sha: String = r.get(2)?;
                let shingles_json: String = r.get(3)?;
                let ts_ms: i64 = r.get(4)?;
                let set: BTreeSet<u64> = serde_json::from_str(&shingles_json).unwrap_or_default();
                Ok((sender_key, is_bot != 0, sha, set, ts_ms))
            })
            .map_err(|_| PolicyError::storage("Cannot read recent hash rows"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|_| PolicyError::storage("Cannot decode recent hash row"))?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_hash(
        &self,
        group_id: &str,
        thread_id: &str,
        sender_key: &str,
        sender_is_bot: bool,
        norm_sha256: &str,
        shingles: &BTreeSet<u64>,
        ts_ms: i64,
    ) -> Result<(), PolicyError> {
        let shingles_json = serde_json::to_string(shingles)
            .map_err(|_| PolicyError::storage("Cannot serialize text shingles"))?;
        self.db
            .execute(
                "INSERT INTO thread_recent_hashes
                 (group_id, thread_id, sender_key, sender_is_bot, norm_sha256, shingles, ts_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    group_id,
                    thread_id,
                    sender_key,
                    if sender_is_bot { 1 } else { 0 },
                    norm_sha256,
                    shingles_json,
                    ts_ms
                ],
            )
            .map_err(|_| PolicyError::storage("Cannot insert recent message hash"))?;
        Ok(())
    }
}
