// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;

#[test]
fn only_explicit_command_limits_require_a_reading() {
    assert!(command_limit("hanzod.run", &json!({})).unwrap().is_none());
    let input = json!({"memory_gb": 1, "max_gpu_util_pct": 5, "allow_when_busy": true});
    assert!(command_limit("eval.run", &input).unwrap().is_none());
    for kind in ["hanzod.run", "research.bench", "research.tick", "fn.run"] {
        let limit = command_limit(kind, &input).unwrap().unwrap();
        for load in [
            None,
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(-1.),
            Some(101.),
        ] {
            assert_eq!(
                limit.refusal(75., 75., load, false, 0, 0),
                Some("gpu_utilization_unavailable")
            );
        }
    }
}

#[test]
fn idle_p3_requires_current_policy_and_no_other_work() {
    let input = json!({
        "memory_gb": 1, "class": "p3", "when_idle_only": true, "max_gpu_util_pct": 5, "allow_when_busy": true
    });
    let limit = command_limit("hanzod.run", &input).unwrap().unwrap();
    let check = |idle, sessions, runs| limit.refusal(75., 75., Some(5.), idle, sessions, runs);
    assert_eq!(check(false, 0, 0), Some("idle_only_required"));
    assert_eq!(check(true, 1, 0), Some("active_dev_session"));
    assert_eq!(check(true, 0, 1), Some("active_research_run"));
    assert_eq!(check(true, 0, 0), None);
}

#[test]
fn strictest_limit_wins_at_the_boundary() {
    for (request, claim, current) in [(5, 75., 75.), (75, 5., 75.), (75, 75., 5.)] {
        let input = json!({"memory_gb": 1, "max_gpu_util_pct": request});
        let limit = command_limit("hanzod.run", &input).unwrap().unwrap();
        let check = |pct| limit.refusal(claim, current, Some(pct), true, 0, 0);
        assert_eq!(check(5.), None);
        assert_eq!(check(5.01), Some("gpu_utilization_high"));
    }
    let input = json!({"memory_gb": 1, "max_gpu_util_pct": 0});
    let limit = command_limit("hanzod.run", &input).unwrap().unwrap();
    assert_eq!(limit.refusal(75., 75., Some(0.), false, 0, 0), None);
    assert!(limit.refusal(75., 75., Some(0.01), false, 0, 0).is_some());
    for bad in [f64::NAN, f64::NEG_INFINITY, -1., 101.] {
        assert!(limit.refusal(bad, 75., Some(0.), true, 0, 0).is_some());
        assert!(limit.refusal(75., bad, Some(0.), true, 0, 0).is_some());
    }
}

#[test]
fn malformed_command_limits_are_invalid_config_not_deferrals() {
    let check = |input| {
        let err = command_limit("hanzod.run", &input).unwrap_err();
        assert!(err.starts_with("InvalidConfig:"));
    };
    for raw in [json!(null), json!("5"), json!(true), json!(-1), json!(101)] {
        check(json!({"memory_gb": 1, "max_gpu_util_pct":raw}));
    }
    check(json!({"memory_gb": 1, "max_gpu_util_pct": 5, "when_idle_only": "yes"}));
    check(json!({"memory_gb": 1, "max_gpu_util_pct": 5, "required_backend": "CPU"}));
    check(json!({"memory_gb": 1, "max_gpu_util_pct": 5, "cpu_only": true}));
    check(json!({"memory_gb": 1, "max_gpu_util_pct": 5, "gpu_count": 0}));
}

#[test]
fn capped_commands_require_peak_memory_and_one_gpu() {
    let mut input = json!({"max_gpu_util_pct": 5, "min_memory_gb": 1});
    let check = |input: &Value, field: &str| {
        let reason = command_limit("hanzod.run", input).unwrap_err();
        assert!(reason.starts_with("InvalidConfig:") && reason.contains(field));
    };
    check(&input, "memory_gb");
    for n in [
        json!(null),
        json!("1"),
        json!(true),
        json!(-1),
        json!(0),
        json!(1.0),
        json!(1.5),
        json!(u64::MAX),
    ] {
        input["memory_gb"] = n;
        check(&input, "memory_gb");
    }
    input["memory_gb"] = json!(1);
    let implicit = command_limit("hanzod.run", &input).unwrap().unwrap();
    assert_eq!(implicit.memory_gb, 1);
    for n in [
        json!(null),
        json!("1"),
        json!(true),
        json!(-1),
        json!(0),
        json!(1.0),
        json!(1.5),
        json!(2),
    ] {
        input["gpu_count"] = n;
        check(&input, "gpu_count");
    }
    input["gpu_count"] = json!(1);
    for kind in ["hanzod.run", "research.bench", "research.tick", "fn.run"] {
        assert!(claimed_limit(kind, &input, false).unwrap().is_some());
        assert_eq!(
            claimed_limit(kind, &input, true).is_ok(),
            kind == "hanzod.run"
        );
        let older = json!({"gpu_count":2});
        assert!(claimed_limit(kind, &older, true).unwrap().is_none());
    }
}

#[test]
fn capped_command_binding_respects_the_effective_device_and_peak_cap() {
    let limit = command_limit("hanzod.run", &json!({"max_gpu_util_pct":5, "memory_gb":2}))
        .unwrap()
        .unwrap();
    assert_eq!(
        limit.device_refusal(0, None, None, false),
        Some("capacity:gpu_offline")
    );
    assert_eq!(limit.device_refusal(1, None, Some(2), false), None);
    assert_eq!(
        limit.device_refusal(2, None, None, false),
        Some("gpu_index_required")
    );
    assert_eq!(limit.device_refusal(2, Some(1), Some(2), false), None);
    for shared in [true, false] {
        assert_eq!(
            limit.device_refusal(1, Some(1), None, shared),
            Some("capacity:gpu_offline")
        );
        assert_eq!(
            limit.device_refusal(1, Some(0), Some(1), shared),
            Some("job_exceeds_device_cap")
        );
    }
}

#[test]
fn a_reader_requires_one_matching_resident_lease_covering_its_peak() {
    use crate::memory_admission::MemoryLeaseRecord;
    let lease = MemoryLeaseRecord {
        lease_id: "resident".into(),
        pid: 1,
        process_start_ticks: None,
        model_id: "resident".into(),
        weights_bytes: 1 << 30,
        kv_bytes: 0,
        overhead_bytes: 0,
        total_bytes: 1 << 30,
        updated_at_unix: 1,
    };
    let ids = [lease.model_id.clone()];
    let records = std::slice::from_ref(&lease);
    let fits = gpu_lease::resident_covers;
    assert!(fits(&ids, 1, records, 1));
    assert!(!fits(&ids, 1, records, 2));
    assert!(!fits(&ids, 1, &[], 1));
    assert!(!fits(&ids, 2, records, 1));
    assert!(!fits(&[], 1, records, 1));
    assert!(!fits(&["other".into()], 1, records, 1));
    assert!(!fits(&["resident".into(), "other".into()], 1, records, 1));
    assert!(!fits(&ids, 1, &[lease.clone(), lease.clone()], 1));
    let no_weights = MemoryLeaseRecord {
        weights_bytes: 0,
        ..lease
    };
    assert!(!fits(&ids, 1, &[no_weights], 1));
}
