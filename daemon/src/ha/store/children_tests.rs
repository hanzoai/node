// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A listing of children gives what filtering the whole range gives, at the cost of the children.

use super::*;
use crate::ha::backend::is_child;

fn commit(store: &Arc<MvccStore>, ops: &[GroupOp]) {
    let (records, _, _, _) = store.prepare_group(1, ops);
    store.commit_records(&records).unwrap();
}

fn put(store: &Arc<MvccStore>, keys: &[String]) {
    for part in keys.chunks(500) {
        let ops: Vec<GroupOp> = part
            .iter()
            .map(|k| GroupOp::Create { key: k.clone(), value: k.as_bytes().to_vec(), lease: 0 })
            .collect();
        commit(store, &ops);
    }
}

/// What a child listing must give, taken from the whole range.
fn filtered(store: &MvccStore, prefix: &str, revision: i64) -> Vec<KeyValue> {
    let (_, mut all) = store.list(prefix, &below(prefix), 0, revision, false).unwrap();
    all.retain(|kv| is_child(&kv.key, prefix));
    all
}

#[test]
fn children_are_what_the_whole_range_holds_one_level_down() {
    let dir = tempfile::tempdir().unwrap();
    let store = MvccStore::open(dir.path(), false).unwrap();
    // Names that sort before, between and after what is below another name: '-' and '.' come
    // before '/', '0' right after it.
    let names = ["a", "a-", "a-1", "a.b", "a0", "a00", "ab", "b", "-", "0", "~", "\u{e9}", "a b"];
    let mut keys = vec!["/t".to_string(), "/t-".into(), "/t0".into(), "/t0/x".into(), "/s/x".into()];
    for (i, x) in names.iter().enumerate() {
        // Every third one exists only by what is below it.
        if i % 3 != 2 {
            keys.push(format!("/t/{x}"));
        }
        if i % 2 == 0 {
            for y in names {
                keys.push(format!("/t/{x}/{y}"));
                keys.push(format!("/t/{x}/{y}/deep"));
            }
        }
    }
    put(&store, &keys);
    let before = store.current_revision();
    let gone: Vec<GroupOp> = ["/t/a", "/t/a0", "/t/~"]
        .iter()
        .map(|k| GroupOp::Delete { key: k.to_string(), revision: 0 })
        .collect();
    commit(&store, &gone);

    for prefix in ["/", "/t/", "/t/a/", "/t/a0/", "/t0/", "/s/", "/none/", "/t/a/b/"] {
        for revision in [0, -1, before] {
            let want = filtered(&store, prefix, revision);
            let (_, got) = store.children(prefix, revision, false).unwrap();
            assert_eq!(got, want, "{prefix} at {revision}");
            let (_, names) = store.children(prefix, revision, true).unwrap();
            assert_eq!(names.len(), want.len());
            assert!(got.windows(2).all(|w| w[0].key < w[1].key), "in order");
        }
    }
    assert!(!filtered(&store, "/t/", 0).is_empty());
    assert_ne!(filtered(&store, "/t/", 0), filtered(&store, "/t/", before));
}

#[test]
fn a_listing_steps_over_what_lies_below_the_children() {
    let dir = tempfile::tempdir().unwrap();
    let store = MvccStore::open(dir.path(), false).unwrap();
    let mut keys = Vec::new();
    for r in 0..3 {
        keys.push(format!("/t/replicas/r{r}"));
        for p in 0..5_000 {
            keys.push(format!("/t/replicas/r{r}/parts/all_{p}_{p}_0"));
        }
    }
    put(&store, &keys);
    let (_, got) = store.children("/t/replicas/", 0, false).unwrap();
    assert_eq!(got.len(), 3);
    let steps = store.steps.load(Ordering::Relaxed);
    assert!(steps <= 7, "looked at {steps} keys for 3 children");
}
