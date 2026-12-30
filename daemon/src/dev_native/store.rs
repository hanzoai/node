// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Durable ZapDB-3 store (`<data>/hanzo/dev/zapdb`) for `DevNative` sessions,
//! seamless `backend_session_id` schema evolution, deduplicated `action_ledger`,
//! and git checkpoints.

use super::{
    new_session_id, now_ms, CheckpointRow, CreateSessionReq, DevNative, LedgerEventRow,
    SessionSummary, HARNESS_NAME,
};
use crate::local_db::{
    decode_scoped_u64_id, encode_scope_prefix, encode_scoped_u64_key, open_keyspace, open_local_db,
    zapdb_io,
};
use dev_core::Session;
use dev_protocol::{Cancel, Config, Event};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use zapdb::{Database, Keyspace, PersistMode};

const KS_SESSIONS: &str = "sessions";
const KS_SNAPSHOTS: &str = "snapshots";
const KS_ACTION_LEDGER: &str = "action_ledger";
const KS_CHECKPOINTS: &str = "checkpoints";

pub(super) struct DevStore {
    db: Database,
    sessions: Keyspace,
    snapshots: Keyspace,
    action_ledger: Keyspace,
    checkpoints: Keyspace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSession {
    id: String,
    label: String,
    workspace: String,
    model: Option<String>,
    prelude: Option<String>,
    status: String,
    next_turn_id: u64,
    created_at: i64,
    updated_at: i64,
    #[serde(default)]
    backend_session_id: Option<String>,
}

impl StoredSession {
    fn into_summary(self) -> SessionSummary {
        SessionSummary {
            id: self.id,
            label: self.label,
            workspace: self.workspace,
            model: self.model,
            status: self.status,
            runtime: HARNESS_NAME.into(),
            next_turn_id: self.next_turn_id,
            created_at: self.created_at,
            updated_at: self.updated_at,
            backend_session_id: self.backend_session_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAction {
    action_id: u64,
    kind: String,
    summary: String,
    output_text: String,
    failed: bool,
    completed_at: i64,
}

pub(super) struct LoadedSession {
    pub summary: SessionSummary,
    pub session: Session,
    pub prelude: Option<String>,
    pub backend_session_id: Option<String>,
}

impl DevNative {
    pub(super) fn with_db<T>(&self, f: impl FnOnce(&DevStore) -> io::Result<T>) -> io::Result<T> {
        let mut guard = self.store.lock().unwrap();
        if guard.is_none() {
            let db = open_local_db(&self.db_path)?;
            let sessions = open_keyspace(&db, KS_SESSIONS)?;
            let snapshots = open_keyspace(&db, KS_SNAPSHOTS)?;
            let action_ledger = open_keyspace(&db, KS_ACTION_LEDGER)?;
            let checkpoints = open_keyspace(&db, KS_CHECKPOINTS)?;
            *guard = Some(DevStore {
                db,
                sessions,
                snapshots,
                action_ledger,
                checkpoints,
            });
        }
        f(guard.as_ref().unwrap())
    }

    pub(super) fn session_counts_db(&self) -> io::Result<(i64, i64)> {
        self.with_db(|s| {
            let mut total: i64 = 0;
            let mut active: i64 = 0;
            for item in s.sessions.iter() {
                let raw = item.value().map_err(zapdb_io)?;
                if let Ok(rec) = serde_json::from_slice::<StoredSession>(raw.as_ref()) {
                    total += 1;
                    if rec.status == "active" {
                        active += 1;
                    }
                }
            }
            Ok((total, active))
        })
    }

    pub fn create_session(&self, who: &str, req: CreateSessionReq) -> io::Result<SessionSummary> {
        let id = new_session_id();
        let workspace = req
            .workspace
            .filter(|w| !w.trim().is_empty())
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap_or_else(|_| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")))
                    .display()
                    .to_string()
            });
        let label = req
            .label
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| {
                Path::new(&workspace)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| format!("{s} ({id})"))
                    .unwrap_or_else(|| id.clone())
            });
        let session = Session::new(Config {
            model: req.model.clone(),
            prelude: req.prelude.clone(),
        });
        let snap = session.snapshot().map_err(io::Error::other)?;
        let ts = now_ms();
        let stored = StoredSession {
            id: id.clone(),
            label: label.clone(),
            workspace: workspace.clone(),
            model: req.model.clone(),
            prelude: req.prelude,
            status: "active".into(),
            next_turn_id: 1,
            created_at: ts,
            updated_at: ts,
            backend_session_id: None,
        };
        let meta_bytes = serde_json::to_vec(&stored).map_err(io::Error::other)?;
        self.with_db(|s| {
            let mut batch = s.db.batch().durability(Some(PersistMode::Buffer));
            batch.insert(&s.sessions, id.as_bytes(), meta_bytes);
            batch.insert(&s.snapshots, id.as_bytes(), snap);
            batch.commit().map_err(zapdb_io)
        })?;
        self.ledger
            .record(who, "dev.session.create", &format!("{id} ({workspace})"));
        Ok(SessionSummary {
            id,
            label,
            workspace,
            model: req.model,
            status: "active".into(),
            runtime: HARNESS_NAME.into(),
            next_turn_id: 1,
            created_at: ts,
            updated_at: ts,
            backend_session_id: None,
        })
    }

    pub fn list_sessions(&self) -> io::Result<Vec<SessionSummary>> {
        self.with_db(|s| {
            let mut out = Vec::new();
            for item in s.sessions.iter() {
                let raw = item.value().map_err(zapdb_io)?;
                let rec: StoredSession =
                    serde_json::from_slice(raw.as_ref()).map_err(io::Error::other)?;
                out.push(rec.into_summary());
            }
            out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.id.cmp(&b.id)));
            Ok(out)
        })
    }

    pub fn get_session_summary(&self, id: &str) -> io::Result<SessionSummary> {
        Ok(self.load_session_full(id)?.summary)
    }

    pub(super) fn load_session_full(&self, id: &str) -> io::Result<LoadedSession> {
        self.with_db(|s| {
            let Some(meta_raw) = s.sessions.get(id.as_bytes()).map_err(zapdb_io)? else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("session {id} not found"),
                ));
            };
            let rec: StoredSession =
                serde_json::from_slice(meta_raw.as_ref()).map_err(io::Error::other)?;
            let Some(snap_raw) = s.snapshots.get(id.as_bytes()).map_err(zapdb_io)? else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("session {id} missing snapshot"),
                ));
            };
            let session = Session::restore(snap_raw.as_ref()).map_err(io::Error::other)?;
            let prelude = rec.prelude.clone();
            let backend_session_id = rec.backend_session_id.clone();
            Ok(LoadedSession {
                summary: rec.into_summary(),
                session,
                prelude,
                backend_session_id,
            })
        })
    }

    pub fn list_checkpoints(&self, id: &str) -> io::Result<Vec<CheckpointRow>> {
        let prefix = encode_scope_prefix(id)?;
        self.with_db(|s| {
            let mut out = Vec::new();
            for item in s.checkpoints.prefix(&prefix).rev() {
                let raw = item.value().map_err(zapdb_io)?;
                let row: CheckpointRow =
                    serde_json::from_slice(raw.as_ref()).map_err(io::Error::other)?;
                out.push(row);
            }
            Ok(out)
        })
    }

    pub fn list_action_events(&self, id: &str) -> io::Result<Vec<LedgerEventRow>> {
        let prefix = encode_scope_prefix(id)?;
        self.with_db(|s| {
            let mut out = Vec::new();
            for item in s.action_ledger.prefix(&prefix) {
                let raw = item.value().map_err(zapdb_io)?;
                let row: StoredAction =
                    serde_json::from_slice(raw.as_ref()).map_err(io::Error::other)?;
                out.push(LedgerEventRow {
                    action_id: row.action_id,
                    kind: row.kind,
                    summary: row.summary,
                    failed: row.failed,
                    completed_at: row.completed_at,
                });
            }
            out.sort_by(|a, b| {
                a.completed_at
                    .cmp(&b.completed_at)
                    .then_with(|| a.action_id.cmp(&b.action_id))
            });
            Ok(out)
        })
    }

    pub fn get_session_detail(&self, id: &str) -> io::Result<Value> {
        let loaded = self.load_session_full(id)?;
        let checkpoints = self.list_checkpoints(id)?;
        let prefix = encode_scope_prefix(id)?;
        let action_count: i64 = self.with_db(|s| {
            let mut count: i64 = 0;
            for item in s.action_ledger.prefix(&prefix) {
                let _ = item.key().map_err(zapdb_io)?;
                count += 1;
            }
            Ok(count)
        })?;
        Ok(json!({
            "session": loaded.summary,
            "backend_session_id": loaded.backend_session_id,
            "next_action_id": loaded.session.next_id(),
            "action_count": action_count,
            "messages": loaded.session.messages(),
            "checkpoints": checkpoints,
        }))
    }

    pub fn delete_session(&self, who: &str, id: &str) -> io::Result<bool> {
        if let Some((_, tx)) = self.tracker.active_cancels.lock().unwrap().get(id) {
            let _ = tx.send_replace(true);
        }
        let prefix = encode_scope_prefix(id)?;
        let deleted = self.with_db(|s| {
            if !s.sessions.contains_key(id.as_bytes()).map_err(zapdb_io)? {
                return Ok(false);
            }
            let mut batch = s.db.batch().durability(Some(PersistMode::Buffer));
            batch.remove(&s.sessions, id.as_bytes());
            batch.remove(&s.snapshots, id.as_bytes());
            for item in s.action_ledger.prefix(&prefix) {
                let key = item.key().map_err(zapdb_io)?;
                batch.remove(&s.action_ledger, key);
            }
            for item in s.checkpoints.prefix(&prefix) {
                let key = item.key().map_err(zapdb_io)?;
                batch.remove(&s.checkpoints, key);
            }
            batch.commit().map_err(zapdb_io)?;
            Ok(true)
        })?;
        if deleted {
            self.ledger.record(who, "dev.session.delete", id);
        }
        Ok(deleted)
    }

    pub fn set_status(&self, who: &str, id: &str, status: &str) -> io::Result<SessionSummary> {
        if status == "interrupted" {
            if let Some((_, tx)) = self.tracker.active_cancels.lock().unwrap().get(id) {
                let _ = tx.send_replace(true);
            }
        }
        let mut loaded = self.load_session_full(id)?;
        if status == "interrupted" && loaded.summary.next_turn_id > 1 {
            let active_turn = loaded.summary.next_turn_id - 1;
            let _ = loaded
                .session
                .step(Event::Cancel(Cancel { turn: active_turn }));
        }
        let snap = loaded.session.snapshot().map_err(io::Error::other)?;
        let ts = now_ms();
        let persisted_status = if status == "interrupted" {
            "active"
        } else {
            status
        };
        self.with_db(|s| {
            if let Some(raw) = s.sessions.get(id.as_bytes()).map_err(zapdb_io)? {
                let mut rec: StoredSession =
                    serde_json::from_slice(raw.as_ref()).map_err(io::Error::other)?;
                rec.status = persisted_status.into();
                rec.updated_at = ts;
                let meta_bytes = serde_json::to_vec(&rec).map_err(io::Error::other)?;
                let mut batch = s.db.batch().durability(Some(PersistMode::Buffer));
                batch.insert(&s.sessions, id.as_bytes(), meta_bytes);
                batch.insert(&s.snapshots, id.as_bytes(), snap);
                batch.commit().map_err(zapdb_io)?;
            }
            Ok(())
        })?;
        self.ledger
            .record(who, &format!("dev.session.{status}"), id);
        loaded.summary.status = persisted_status.into();
        loaded.summary.updated_at = ts;
        Ok(loaded.summary)
    }

    pub(super) fn save_snapshot(
        &self,
        id: &str,
        next_turn_id: u64,
        session: &Session,
    ) -> io::Result<()> {
        self.save_snapshot_and_backend(id, next_turn_id, session, None)
    }

    pub(super) fn save_snapshot_and_backend(
        &self,
        id: &str,
        next_turn_id: u64,
        session: &Session,
        backend_session_id: Option<&str>,
    ) -> io::Result<()> {
        let snap = session.snapshot().map_err(io::Error::other)?;
        let ts = now_ms();
        self.with_db(|s| {
            let Some(raw) = s.sessions.get(id.as_bytes()).map_err(zapdb_io)? else {
                return Ok(());
            };
            let mut rec: StoredSession =
                serde_json::from_slice(raw.as_ref()).map_err(io::Error::other)?;
            rec.next_turn_id = next_turn_id;
            if let Some(bsid) = backend_session_id {
                rec.backend_session_id = Some(bsid.to_string());
            }
            rec.updated_at = ts;
            let meta_bytes = serde_json::to_vec(&rec).map_err(io::Error::other)?;
            let mut batch = s.db.batch().durability(Some(PersistMode::Buffer));
            batch.insert(&s.sessions, id.as_bytes(), meta_bytes);
            batch.insert(&s.snapshots, id.as_bytes(), snap);
            batch.commit().map_err(zapdb_io)
        })
    }

    pub(super) fn next_ledger_action_id(&self, session_id: &str, min_next: u64) -> io::Result<u64> {
        let prefix = encode_scope_prefix(session_id)?;
        let max_db = self.with_db(|s| {
            if let Some(last) = s.action_ledger.prefix(&prefix).next_back() {
                let key = last.key().map_err(zapdb_io)?;
                Ok(decode_scoped_u64_id(session_id, key.as_ref()).unwrap_or(0))
            } else {
                Ok(0)
            }
        })?;
        Ok(max_db.max(min_next) + 1)
    }

    pub(super) fn ledger_lookup(
        &self,
        session_id: &str,
        action_id: u64,
        kind: &str,
    ) -> io::Result<Option<(String, bool)>> {
        let key = encode_scoped_u64_key(session_id, action_id)?;
        self.with_db(|s| {
            let Some(raw) = s.action_ledger.get(&key).map_err(zapdb_io)? else {
                return Ok(None);
            };
            let row: StoredAction =
                serde_json::from_slice(raw.as_ref()).map_err(io::Error::other)?;
            if row.kind == kind {
                Ok(Some((row.output_text, row.failed)))
            } else {
                Ok(None)
            }
        })
    }

    pub(super) fn ledger_record(
        &self,
        session_id: &str,
        action_id: u64,
        kind: &str,
        summary: &str,
        output_text: &str,
        failed: bool,
    ) -> io::Result<()> {
        let key = encode_scoped_u64_key(session_id, action_id)?;
        let row = StoredAction {
            action_id,
            kind: kind.to_string(),
            summary: summary.to_string(),
            output_text: output_text.to_string(),
            failed,
            completed_at: now_ms(),
        };
        let bytes = serde_json::to_vec(&row).map_err(io::Error::other)?;
        self.with_db(|s| {
            if s.action_ledger.contains_key(&key).map_err(zapdb_io)? {
                return Ok(());
            }
            s.action_ledger.insert(key, bytes).map_err(zapdb_io)
        })
    }

    pub(super) fn record_checkpoint(&self, session_id: &str, seq: u64, workspace: &Path) {
        if !workspace.join(".git").exists() {
            return;
        }
        let rev = crate::proc::bg_std_cmd("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(workspace)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        if let Some(sha) = rev.filter(|s| !s.is_empty()) {
            let ref_name = format!("refs/hanzo/checkpoints/{session_id}/{seq}");
            let _ = crate::proc::bg_std_cmd("git")
                .args(["update-ref", &ref_name, &sha])
                .current_dir(workspace)
                .output();
            let row = CheckpointRow {
                seq,
                git_ref: format!("{ref_name}@{sha}"),
                created_at: now_ms(),
            };
            if let (Ok(key), Ok(bytes)) = (
                encode_scoped_u64_key(session_id, seq),
                serde_json::to_vec(&row),
            ) {
                let _ = self.with_db(|s| s.checkpoints.insert(key, bytes).map_err(zapdb_io));
            }
        }
    }
}
