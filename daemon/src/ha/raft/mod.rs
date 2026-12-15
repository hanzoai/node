//! Standard Raft (openraft) engine for the infrastructure HA group.
//!
//! Selected by the HA mode file; the legacy Quasar engine stays the default.
//! One log, one leader per term chosen by vote, followers apply only committed
//! entries, and every client write carries an immutable (client id, request id)
//! so a retry applies once and a lost response is unknown, never a rejection.

mod keys;
pub mod backend;
pub mod log;
pub mod machine;
pub mod net;
pub mod node;
pub mod seed;
pub mod tcp;
pub mod tls;
pub mod types;

#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tls_tests;
