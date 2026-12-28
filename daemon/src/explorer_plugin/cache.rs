// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Bounded in-memory caches for `/v1/explorer/*` (zero DB, zero polling loops):
//!
//! 1. [`StatsCoalescer`]: per-chain 2s TTL single-flight coalescer shielding
//!    upstream RPC nodes from `/stats` request stampedes.
//! 2. [`PositiveContractCache`]: bounded positive-only `is_contract` cache keyed
//!    by `(chain_id, lowercase_address)` so confirmed contracts never flake
//!    `false` on transient `eth_getCode` timeouts (fixing the Explorer 1.6.3 bug).

use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::watch;

struct StatsEntry {
    value: Option<Value>,
    expires_at: Instant,
    inflight: Option<watch::Receiver<bool>>,
}

/// Per-chain short-TTL single-flight coalescer for `/v1/explorer/chains/:id/stats`.
pub struct StatsCoalescer {
    ttl: Duration,
    slots: Mutex<HashMap<String, StatsEntry>>,
}

impl StatsCoalescer {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl: if ttl.is_zero() {
                Duration::from_secs(2)
            } else {
                ttl
            },
            slots: Mutex::new(HashMap::new()),
        }
    }

    /// Return a cached stats payload if fresh; otherwise elect a single leader
    /// to execute `loader` while concurrent callers await that same result.
    /// Returns `(value, was_cached)`.
    pub async fn get_or_load<F, Fut>(&self, key: &str, loader: F) -> Result<(Value, bool), String>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Value, String>>,
    {
        let mut loader_opt = Some(loader);
        loop {
            let now = Instant::now();
            enum Action {
                Hit(Value),
                Wait(watch::Receiver<bool>),
                Lead {
                    tx: watch::Sender<bool>,
                    stale: Option<Value>,
                },
            }

            let action = {
                let mut map = self.slots.lock().unwrap();
                let entry = map.entry(key.to_string()).or_insert_with(|| StatsEntry {
                    value: None,
                    expires_at: now,
                    inflight: None,
                });
                if let Some(ref val) = entry.value {
                    if now < entry.expires_at {
                        Action::Hit(val.clone())
                    } else if let Some(ref rx) = entry.inflight {
                        Action::Wait(rx.clone())
                    } else {
                        let (tx, rx) = watch::channel(false);
                        entry.inflight = Some(rx);
                        Action::Lead {
                            tx,
                            stale: entry.value.clone(),
                        }
                    }
                } else if let Some(ref rx) = entry.inflight {
                    Action::Wait(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(false);
                    entry.inflight = Some(rx);
                    Action::Lead { tx, stale: None }
                }
            };

            match action {
                Action::Hit(v) => return Ok((v, true)),
                Action::Wait(mut rx) => {
                    let _ = rx.wait_for(|done| *done).await;
                    let now_after = Instant::now();
                    let cached = {
                        let map = self.slots.lock().unwrap();
                        map.get(key).and_then(|e| {
                            e.value
                                .as_ref()
                                .filter(|_| now_after < e.expires_at)
                                .cloned()
                        })
                    };
                    if let Some(v) = cached {
                        return Ok((v, true));
                    }
                    if loader_opt.is_none() {
                        return Err("stats upstream load failed".to_string());
                    }
                    continue;
                }
                Action::Lead { tx, stale } => {
                    let Some(loader_fn) = loader_opt.take() else {
                        let mut map = self.slots.lock().unwrap();
                        if let Some(entry) = map.get_mut(key) {
                            entry.inflight = None;
                        }
                        let _ = tx.send(true);
                        return Err("stats upstream load failed".to_string());
                    };
                    let res = loader_fn().await;
                    {
                        let mut map = self.slots.lock().unwrap();
                        if let Some(entry) = map.get_mut(key) {
                            if let Ok(ref v) = res {
                                entry.value = Some(v.clone());
                                entry.expires_at = Instant::now() + self.ttl;
                            }
                            entry.inflight = None;
                        }
                    }
                    let _ = tx.send(true);

                    return match res {
                        Ok(v) => Ok((v, false)),
                        Err(e) => {
                            if let Some(s) = stale {
                                Ok((s, true))
                            } else {
                                Err(e)
                            }
                        }
                    };
                }
            }
        }
    }
}

/// Bounded positive-only `is_contract` cache keyed by `(chain_id, lowercase_address)`.
///
/// Only confirmed contracts (`eth_getCode` non-empty) are inserted. EOAs / empty
/// bytecode / RPC errors are NEVER cached, so:
/// 1. Confirmed contracts stay `true` even if a later `eth_getCode` call fails.
/// 2. Newly deployed CREATE2 contracts at a previously empty address are
///    immediately observed as `true` on the next read.
pub struct PositiveContractCache {
    max_entries: usize,
    ttl: Duration,
    entries: Mutex<HashMap<(String, String), Instant>>,
    hits: AtomicU64,
}

impl PositiveContractCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl: if ttl.is_zero() {
                Duration::from_secs(300)
            } else {
                ttl
            },
            entries: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
        }
    }

    pub fn is_confirmed_contract(&self, chain_id: &str, address_lower: &str) -> bool {
        let now = Instant::now();
        let key = (chain_id.to_string(), address_lower.to_string());
        let mut map = self.entries.lock().unwrap();
        if let Some(&expires_at) = map.get(&key) {
            if now < expires_at {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            map.remove(&key);
        }
        false
    }

    pub fn record_contract(&self, chain_id: &str, address_lower: &str) {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap();
        if map.len() >= self.max_entries {
            map.retain(|_, exp| now < *exp);
            if map.len() >= self.max_entries {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        map.insert(
            (chain_id.to_string(), address_lower.to_string()),
            now + self.ttl,
        );
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    #[cfg(test)]
    pub fn hit_count(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}
