// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A read spends the remainder of its quorum round. Forwarded writes have a
//! separate deadline for best-effort catch-up after the writer has answered.
//! Never wrap an entire pull in a timeout. A promise, certificate, snapshot
//! installation or commit that has started must reach its normal conclusion.

use super::*;
use tokio::time::Instant as Deadline;

#[derive(Clone, Copy)]
pub(super) enum PullMode<'a> {
    Required,
    Forward(Deadline),
    Advisory(AdvisoryView<'a>),
    ReadIndex {
        deadline: Deadline,
        term: u64,
        membership: i64,
    },
}

impl PullMode<'_> {
    pub(super) fn deadline(self) -> Option<Deadline> {
        match self {
            Self::ReadIndex { deadline, .. } | Self::Forward(deadline) => Some(deadline),
            Self::Required | Self::Advisory(_) => None,
        }
    }

    pub(super) fn expired(self) -> bool {
        self.deadline().is_some_and(|d| Deadline::now() >= d)
    }

    pub(super) fn read_index(self) -> bool {
        matches!(self, Self::ReadIndex { .. })
    }

    pub(super) fn check(self, b: &QuasarBackend) -> Result<(), BackendError> {
        if self.deadline().is_some()
            && (b.closed.load(Ordering::Acquire) || b.halted() || self.expired())
        {
            return Err(BackendError::NoLeader);
        }
        if let Self::ReadIndex { term, membership, .. } = self {
            if b.membership_rev.load(Ordering::Acquire) != membership
                || b.state.read().unwrap().term != term
            {
                return Err(BackendError::NoLeader);
            }
        }
        Ok(())
    }

    // Only for cancellable waits: entering a mutex, observing a revision
    // or receiving a read-only peer reply. No spawned work or fresh budget.
    pub(super) async fn wait<T>(
        self,
        b: &QuasarBackend,
        wait: impl std::future::Future<Output = T>,
    ) -> Result<T, BackendError> {
        let Some(deadline) = self.deadline() else {
            return Ok(wait.await);
        };
        // Register before checking closed to avoid losing the shutdown edge.
        let stopping = b.stop_notify.notified();
        self.check(b)?;
        let result = tokio::select! {
            biased;
            _ = stopping => return Err(BackendError::NoLeader),
            _ = tokio::time::sleep_until(deadline) => return Err(BackendError::NoLeader),
            answer = wait => answer,
        };
        // A ready operation may itself have overrun the deadline.
        self.check(b)?;
        Ok(result)
    }
}
