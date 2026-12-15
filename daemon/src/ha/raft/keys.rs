//! Key layout of the `raft` keyspace.

pub const VOTE: &[u8] = b"v";
pub const COMMITTED: &[u8] = b"c";
pub const PURGED: &[u8] = b"p";
/// Last applied log id and membership; written in the same batch as the effect.
pub const APPLIED: &[u8] = b"a";
/// Present while a snapshot install is in flight; at open it means the state
/// machine is unusable and must be fetched again.
pub const INSTALLING: &[u8] = b"i";
/// Last entry timestamp the state machine saw.
pub const CLOCK: &[u8] = b"k";
/// Writer leases, one record per lease name.
pub const LEASE_PREFIX: u8 = b'w';
/// The retained snapshot's metadata.
pub const SNAPSHOT_META: &[u8] = b"m";

const LOG: u8 = b'l';
const SESSION: u8 = b's';

pub fn log(index: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(LOG);
    k.extend_from_slice(&index.to_be_bytes());
    k
}

pub fn session(client_id: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(SESSION);
    k.extend_from_slice(&client_id.to_be_bytes());
    k
}

pub fn session_range() -> (Vec<u8>, Vec<u8>) {
    (vec![SESSION], vec![SESSION + 1])
}

pub fn lease(name: &str) -> Vec<u8> {
    let mut k = vec![LEASE_PREFIX];
    k.extend_from_slice(name.as_bytes());
    k
}

pub fn lease_range() -> (Vec<u8>, Vec<u8>) {
    (vec![LEASE_PREFIX], vec![LEASE_PREFIX + 1])
}
