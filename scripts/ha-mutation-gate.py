#!/usr/bin/env python3
"""Mutation gate for the Raft HA engine (CONFORMANCE section 2).

Each mutation breaks one safety property in the source, runs the test that is
named for that property, and requires it to FAIL (a test failure, not a build
error). A mutation that survives is a test gap and the gate exits non-zero.
The tree is restored after every mutation, including on interrupt.

    python3 scripts/ha-mutation-gate.py [name ...]    # default: all
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HA = os.path.join(ROOT, "daemon", "src", "ha")

# name, file (under daemon/src/ha), original text, mutated text, test filter
MUTATIONS = [
    ("vote_not_persisted", "raft/log.rs",
     "puts: vec![(keys::VOTE.to_vec(), enc(vote)?)],", "puts: vec![],",
     "ha::raft::tests::storage::vote_survives_restart"),
    ("session_lookup_skipped", "raft/machine.rs",
     "if let Some(r) = sess.recent.get(&cmd.request_id) {",
     "if let Some(r) = sess.recent.get(&u64::MAX) {",
     "ha::raft::tests::invariants::retry_same_pid_applies_once"),
    ("session_result_not_stored", "raft/machine.rs",
     "sess.recent.insert(cmd.request_id, effect.reply.clone());",
     "let _ = &effect.reply;",
     "ha::raft::tests::invariants::retry_same_pid_applies_once"),
    ("sender_taken_from_body", "raft/net.rs",
     "(claimed != from).then(", "(false).then(",
     "ha::raft::tests::invariants::sender_field_differs_from_cert_dropped"),
    ("read_without_barrier", "raft/node.rs",
     "pub async fn read_barrier(&self) -> Result<(), ProposeError> {",
     "pub async fn read_barrier(&self) -> Result<(), ProposeError> {\n        #[allow(unreachable_code)]\n        if true { return Ok(()); }",
     "ha::raft::tests::invariants::read_isolated_leader_blocks"),
    ("lease_taken_while_held", "raft/machine.rs",
     "let vacant = l.holder.is_none() || ts >= l.expires_ms;", "let vacant = true;",
     "ha::raft::tests::invariants::lease_epoch_strictly_increases_and_fences"),
    ("half_installed_state_trusted", "raft/machine.rs",
     "if wal.raft_get(keys::INSTALLING)?.is_some() {", "if false {",
     "ha::raft::tests::storage::raft_unfinished_snapshot_install_is_discarded"),
    ("member_set_unchecked", "raft/tls.rs",
     "if !self.members.contains(&id) {", "if false {",
     "ha::raft::tls_tests::client_cert_rejected_on_peer_port_and_unknown_member_refused"),
    ("dialled_member_unchecked", "raft/tls.rs",
     "if got != want {", "if false {",
     "ha::raft::tls_tests::server_certificate_must_be_the_dialled_peer"),
    ("read_only_may_write", "kine.rs",
     'Err(Status::permission_denied("read-only client"))', "Ok(())",
     "ha::raft::kine_tests::kine_rw_writes_and_ro_only_reads"),
    ("client_port_admits_peer_role", "raft/kinetls.rs",
     'Err(format!("{uri} is not a client identity"))',
     'Ok(Role::Rw("peer".into()))',
     "ha::raft::kine_tests::kine_port_refuses_peer_foreign_mixed_and_plaintext"),
]


def run(name, rel, old, new, test):
    path = os.path.join(HA, rel)
    src = open(path).read()
    if src.count(old) != 1:
        return "STALE", f"{rel}: original text found {src.count(old)} times"
    try:
        open(path, "w").write(src.replace(old, new))
        p = subprocess.run(
            ["cargo", "test", "-p", "hanzod", "--lib", test],
            cwd=ROOT, capture_output=True, text=True, timeout=1500,
        )
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return "KILLED", "test timed out (counts as caught: the property hung)"
    finally:
        open(path, "w").write(src)
    if "error[E" in out or "could not compile" in out:
        return "BROKEN", "mutation does not compile"
    if p.returncode != 0 and ("FAILED" in out or "panicked" in out):
        return "KILLED", "test failed as it must"
    return "SURVIVED", "the named test still passes"


def main():
    want = set(sys.argv[1:])
    bad = 0
    for m in MUTATIONS:
        if want and m[0] not in want:
            continue
        status, why = run(*m)
        print(f"{status:9} {m[0]:32} {m[4].split('::')[-1]}: {why}", flush=True)
        if status in ("SURVIVED", "STALE", "BROKEN"):
            bad += 1
    print("gate:", "FAIL" if bad else "PASS", f"({bad} not killed)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
