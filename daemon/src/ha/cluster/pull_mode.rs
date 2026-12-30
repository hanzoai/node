// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Only read-index pulls spend the remainder of a quorum round on catch-up.
//! Never wrap an entire pull in a timeout. A promise, certificate, snapshot
//! installation or commit that has started must reach its normal conclusion.

use super::*;
use tokio::time::Instant as Deadline;

#[derive(Clone, Copy)]
pub(super) enum PullMode<'a> {
    Required,
    Advisory(AdvisoryView<'a>),
    ReadIndex {
        deadline: Deadline,
        term: u64,
        membership: i64,
    },
}

impl PullMode<'_> {
    pub(super) fn read_index(self) -> bool {
        matches!(self, Self::ReadIndex { .. })
    }

    pub(super) fn check(self, b: &QuasarBackend) -> Result<(), BackendError> {
        if let Self::ReadIndex {
            deadline,
            term,
            membership,
        } = self
        {
            if b.closed.load(Ordering::Acquire)
                || b.halted()
                || b.membership_rev.load(Ordering::Acquire) != membership
                || b.state.read().unwrap().term != term
                || Deadline::now() >= deadline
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
        let Self::ReadIndex { deadline, .. } = self else {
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
