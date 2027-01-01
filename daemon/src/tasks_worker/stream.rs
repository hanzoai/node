// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Reactive cloud wake-stream listener (`ZapClient`: QUIC WebTransport ML-KEM-1024
//! primary -> binary ZAP WebSocket fallback) for `TasksWorker`.
//!
//! Keeps `sse_connected` strictly synchronized with live stream attachment, recycles
//! half-open sockets immediately on ACK timeout or transport reset with bounded
//! exponential backoff + jitter, and triggers a fresh heartbeat + claim check on
//! every reconnect (zero polling loops).

use super::{delivery, TasksWorker};
use crate::zap_ws::{
    decode_wf_wake_push_view, encode_wf_attach_bin, encode_wf_ready_bin, METHOD_WF_ATTACH,
    METHOD_WF_READY, METHOD_WF_WAKE_PUSH, METHOD_ZAP_PING,
};
use std::io::ErrorKind;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ATTACH_TIMEOUT: Duration = Duration::from_secs(10);
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Calm bounded claim-wake interval used ONLY when running over request/response
/// `POST /v1/zap` (`ZapTransport::HttpZap`) where Cloudflare/Edge has no server-push
/// stream. Never fires when duplex `:9999` PQ ZAP / QUIC is connected.
const HTTP_ZAP_WAKE_INTERVAL: Duration = Duration::from_secs(30);
const MIN_BACKOFF_MS: u64 = 1_000;
const MAX_BACKOFF_MS: u64 = 30_000;

fn backoff_with_jitter(base_ms: u64) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let jitter = nanos % (base_ms / 4).max(1);
    Duration::from_millis(base_ms + jitter)
}

fn is_transport_failure(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::TimedOut
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
    )
}

impl TasksWorker {
    /// Maintains ONE persistent zero-JSON native bidirectional ZAP wake stream
    /// (`ZapClient`: QUIC WebTransport ML-KEM-1024 primary -> binary ZAP WS fallback)
    /// to `/v1/zap` (zero polling).
    pub(super) fn spawn_zap_listener(self: &Arc<Self>) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff_ms = MIN_BACKOFF_MS;
            while !me.stopped.load(Ordering::Relaxed) {
                let cfg = me.cfg.lock().unwrap().clone();
                if !cfg.enabled {
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::select! {
                        _ = me.stop_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                    continue;
                }
                let Some(_tok) = me.active_token() else {
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::select! {
                        _ = me.stop_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                    continue;
                };
                if let Err(err) =
                    delivery::validate_transport_endpoint(&cfg.cloud_api, cfg.zap_pq_configured())
                {
                    me.state.lock().unwrap().last_error = Some(err);
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }

                // ONE transport path: strictly the shared multiplexed `ZapClient`
                // (`/v1/zap` QUIC WebTransport primary -> `/v1/ws` binary WS fallback).
                let zap_client = {
                    let mut guard = me.shared_zap.lock().unwrap();
                    if let Some(ref c) = *guard {
                        Arc::clone(c)
                    } else {
                        let me_tok = Arc::clone(&me);
                        let me_ref = Arc::clone(&me);
                        let endpoint = cfg
                            .zap_pq_endpoint
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| cfg.cloud_api.clone());
                        let c = crate::zap_client::ZapClient::spawn_with_keepalive(
                            endpoint,
                            Arc::new(move || me_tok.active_token()),
                            Some(Arc::new(move || me_ref.refresh_active_token())),
                            crate::zap_client::DEFAULT_WS_KEEPALIVE_IDLE,
                            crate::zap_client::DEFAULT_WS_PONG_TIMEOUT,
                        );
                        *guard = Some(Arc::clone(&c));
                        c
                    }
                };

                // Wait reactively for ZapClient to connect while staying interruptible on shutdown.
                let epoch = loop {
                    if me.stopped.load(Ordering::Relaxed) {
                        me.state.lock().unwrap().sse_connected = false;
                        return;
                    }
                    let stop_sig = me.stop_notify.notified();
                    tokio::pin!(stop_sig);
                    stop_sig.as_mut().enable();
                    if me.stopped.load(Ordering::Relaxed) {
                        me.state.lock().unwrap().sse_connected = false;
                        return;
                    }
                    tokio::select! {
                        res = zap_client.wait_connected() => {
                            match res {
                                Some(ep) => break ep,
                                None => {
                                    me.state.lock().unwrap().sse_connected = false;
                                    return;
                                }
                            }
                        }
                        _ = &mut stop_sig => {
                            if me.stopped.load(Ordering::Relaxed) {
                                me.state.lock().unwrap().sse_connected = false;
                                return;
                            }
                        }
                    }
                };

                // Subscribe BEFORE sending METHOD_WF_ATTACH so wake pushes emitted
                // immediately upon attach are never dropped in the attach->subscribe race.
                let mut wake_rx = zap_client.subscribe_opcode(METHOD_WF_WAKE_PUSH);
                let is_http_zap = zap_client.is_http_zap();
                let queues = me.claim_queues();
                let (busy, _) = me.busy_status().await;
                let attach_body = encode_wf_attach_bin(&cfg.worker_id, &queues, busy.is_none());
                let attach_res = zap_client
                    .call_ack(METHOD_WF_ATTACH, &attach_body, ATTACH_TIMEOUT)
                    .await;
                let attached = match attach_res {
                    Ok((200, _)) => Ok(()),
                    Ok((status, _))
                        if is_http_zap && !matches!(status, 401 | 403) && status < 500 =>
                    {
                        // Over request/response POST /v1/zap, fall back to METHOD_ZAP_PING
                        // when streaming attach isn't supported on the unary HTTP route.
                        match zap_client
                            .call_ack(METHOD_ZAP_PING, &[], ATTACH_TIMEOUT)
                            .await
                        {
                            Ok((200, _)) => Ok(()),
                            Ok((pstat, _)) => {
                                if pstat == 401 || pstat >= 500 {
                                    zap_client.force_reconnect(epoch);
                                }
                                Err(format!("zap ping rejected (HTTP {pstat})"))
                            }
                            Err(err) => {
                                if is_transport_failure(&err) {
                                    zap_client.force_reconnect(epoch);
                                }
                                Err(format!("zap ping failed: {err}"))
                            }
                        }
                    }
                    Ok((status, _)) => {
                        if status == 401 || status >= 500 {
                            zap_client.force_reconnect(epoch);
                        }
                        Err(format!("zap attach rejected (HTTP {status})"))
                    }
                    Err(err) => {
                        if is_transport_failure(&err) {
                            // Recycle stalled/half-open socket immediately instead of looping
                            // forever on the same dead connect_epoch.
                            zap_client.force_reconnect(epoch);
                        }
                        Err(format!("zap attach failed: {err}"))
                    }
                };
                if let Err(err_msg) = attached {
                    {
                        let mut st = me.state.lock().unwrap();
                        st.sse_connected = false;
                        st.stream_error = Some(err_msg);
                    }
                    tokio::time::sleep(backoff_with_jitter(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
                    continue;
                }

                backoff_ms = MIN_BACKOFF_MS;
                {
                    let mut st = me.state.lock().unwrap();
                    st.sse_connected = true;
                    st.stream_error = None;
                }
                // On every reconnect, trigger BOTH a fresh heartbeat and a claim check.
                if epoch > 1 {
                    me.reconnect_heartbeat.store(true, Ordering::Release);
                }
                me.wake();

                let mut http_wake_tick = tokio::time::interval(HTTP_ZAP_WAKE_INTERVAL);
                http_wake_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                http_wake_tick.tick().await;

                let state_notify = zap_client.state_notify();
                loop {
                    // Register waiter BEFORE checking connection state to eliminate any
                    // lost-wakeup race with Notify::notify_waiters().
                    let state_changed = state_notify.notified();
                    tokio::pin!(state_changed);
                    state_changed.as_mut().enable();
                    if me.stopped.load(Ordering::Relaxed)
                        || !zap_client.is_connected()
                        || zap_client.connect_epoch() != epoch
                    {
                        break;
                    }

                    tokio::select! {
                        recv = wake_rx.recv() => {
                            let Some(payload) = recv else { break };
                            if decode_wf_wake_push_view(&payload).is_ok() {
                                me.metrics.sse_events.fetch_add(1, Ordering::Relaxed);
                                me.wake();
                            }
                        }
                        _ = http_wake_tick.tick(), if is_http_zap => {
                            me.wake();
                        }
                        _ = me.idle_notify.notified() => {
                            let ready_body = encode_wf_ready_bin(&me.claim_queues(), true);
                            match zap_client
                                .call_ack(METHOD_WF_READY, &ready_body, READY_TIMEOUT)
                                .await
                            {
                                Ok((200, _)) => {
                                    me.wake();
                                }
                                Ok((status, _)) if is_http_zap && matches!(status, 404 | 405 | 501) => {
                                    me.wake();
                                }
                                Ok(_) => {
                                    break;
                                }
                                Err(err) => {
                                    if is_transport_failure(&err) {
                                        zap_client.force_reconnect(epoch);
                                    }
                                    break;
                                }
                            }
                        }
                        _ = &mut state_changed => {}
                    }
                }
                me.state.lock().unwrap().sse_connected = false;
            }
        });
    }
}
