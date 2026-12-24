// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use std::fs;
use tempfile::tempdir;

fn matching_contract() -> ModelContract {
    ModelContract {
        checkpoint_sha256: "ckpt_sha256_zen7_hybrid_v1".into(),
        adapter_sha256: "adapter_sha256_none".into(),
        ple_sha256: "ple_sha256_v1".into(),
    }
}

fn local_node(link_gbps: f64, prefill_tps: f64, active_decode_seqs: u32) -> LocalNodeState {
    LocalNodeState {
        node_id: "halo-decode-0".into(),
        contract: matching_contract(),
        prefill_tok_per_s: prefill_tps,
        nic_link_gbps: link_gbps,
        active_decode_seqs,
    }
}

fn prefill_peer(peer_id: &str, link_gbps: f64, prefill_tps: f64) -> PrefillPeer {
    PrefillPeer {
        peer_id: peer_id.into(),
        endpoint: format!("http://{peer_id}.lan:8081"),
        contract: matching_contract(),
        healthy: true,
        prefill_tok_per_s: prefill_tps,
        nic_link_gbps: link_gbps,
    }
}

// ---------------------------------------------------------------------------
// NIC link-speed parsing & sysfs / InfiniBand / macOS detection
// ---------------------------------------------------------------------------

#[test]
fn linux_sysfs_speed_and_infiniband_rate_parsing() {
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("1000\n"), Some(1.0));
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("2500"), Some(2.5));
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("10000"), Some(10.0));
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("25000"), Some(25.0));
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("100000\n"), Some(100.0));
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("-1"), None);
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("0"), None);
    assert_eq!(parse_sysfs_speed_mbps_to_gbps("unknown"), None);

    assert_eq!(
        parse_infiniband_rate_gbps("200 Gb/sec (4X HDR)\n"),
        Some(200.0)
    );
    assert_eq!(
        parse_infiniband_rate_gbps("100 Gb/sec (4X EDR)"),
        Some(100.0)
    );
    assert_eq!(
        parse_infiniband_rate_gbps("400 Gb/sec (4X NDR)"),
        Some(400.0)
    );
    assert_eq!(parse_infiniband_rate_gbps("25 Gb/sec (1X EDR)"), Some(25.0));
    assert_eq!(parse_infiniband_rate_gbps("10000 Mb/sec"), Some(10.0));
    assert_eq!(parse_infiniband_rate_gbps("0 Gb/sec"), None);
    assert_eq!(parse_infiniband_rate_gbps("invalid"), None);
}

#[test]
fn linux_virtual_interface_filter_ignores_overlay_and_loopback() {
    for ignored in [
        "lo",
        "flannel.1",
        "veth9a1b2c3",
        "hanzo-k3s0",
        "hanzo-zt0",
        "docker0",
        "br-abcdef1234",
        "cni0",
        "virbr0",
        "tap0",
        "tun0",
        "cilium_host",
        "cali1234",
        "tailscale0",
        "wg0",
    ] {
        assert!(
            is_ignored_linux_iface(ignored),
            "{ignored} must be ignored as virtual/loopback"
        );
    }

    for physical in ["eth0", "enp3s0f0", "ens3f1np1", "eno1", "bond0", "ib0"] {
        assert!(
            !is_ignored_linux_iface(physical),
            "{physical} must be accepted as physical/bonded NIC"
        );
    }
}

#[test]
fn linux_sysfs_tree_selects_active_physical_nic_and_prefers_infiniband() {
    let tmp = tempdir().unwrap();
    let net = tmp.path().join("net");
    let ib = tmp.path().join("infiniband");

    let write_iface = |name: &str, operstate: &str, speed: &str| {
        let dir = net.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("operstate"), format!("{operstate}\n")).unwrap();
        fs::write(dir.join("speed"), format!("{speed}\n")).unwrap();
    };

    // Virtual / loopback / down interfaces with high fake speeds must be ignored.
    write_iface("lo", "up", "100000");
    write_iface("flannel.1", "up", "100000");
    write_iface("veth1a2b3c", "up", "10000");
    write_iface("hanzo-k3s0", "up", "100000");
    write_iface("enp1s0f1", "down", "100000");
    // Real active NICs: 1G management + 10G data link.
    write_iface("eno1", "up", "1000");
    write_iface("enp1s0f0", "up", "10000");

    let eth_link = detect_linux_link_from(&net, &ib).expect("active 10G eth detected");
    assert_eq!(eth_link.gbps, 10.0);
    assert_eq!(eth_link.source, LinkSpeedSource::LinuxSysfs);
    assert_eq!(eth_link.interface.as_deref(), Some("enp1s0f0"));

    // Down IB port is ignored; active 200G HDR IB port wins over 10G Ethernet.
    let down_port = ib.join("mlx5_0/ports/1");
    fs::create_dir_all(&down_port).unwrap();
    fs::write(down_port.join("state"), "1: DOWN\n").unwrap();
    fs::write(down_port.join("rate"), "400 Gb/sec (4X NDR)\n").unwrap();

    let active_port = ib.join("mlx5_0/ports/2");
    fs::create_dir_all(&active_port).unwrap();
    fs::write(active_port.join("state"), "4: ACTIVE\n").unwrap();
    fs::write(active_port.join("rate"), "200 Gb/sec (4X HDR)\n").unwrap();

    let ib_link = detect_linux_link_from(&net, &ib).expect("active 200G IB detected");
    assert_eq!(ib_link.gbps, 200.0);
    assert_eq!(ib_link.source, LinkSpeedSource::LinuxInfiniband);
    assert_eq!(ib_link.interface.as_deref(), Some("mlx5_0:2"));
}

#[test]
fn macos_ifconfig_media_parsing_covers_ethernet_and_thunderbolt() {
    let sample_10g = r#"
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	status: active
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	media: autoselect (1000baseT <full-duplex>)
	status: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	media: autoselect (10Gbase-T <full-duplex>)
	status: active
en6: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	media: autoselect (40Gbase-SR4 <full-duplex>)
	status: inactive
"#;
    let link = parse_macos_ifconfig_link(sample_10g).expect("10Gbase-T detected");
    assert_eq!(link.gbps, 10.0);
    assert_eq!(link.source, LinkSpeedSource::MacosIfconfig);
    assert_eq!(link.interface.as_deref(), Some("en5"));

    let sample_2500 = r#"
en4: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	media: autoselect (2500Base-T <full-duplex>)
	status: active
"#;
    assert_eq!(parse_macos_ifconfig_link(sample_2500).unwrap().gbps, 2.5);

    let sample_tb_bridge = r#"
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	member: en1 flags=3<LEARNING,DISCOVER>
	media: <unknown type>
	status: active
"#;
    let tb = parse_macos_ifconfig_link(sample_tb_bridge).expect("Thunderbolt bridge detected");
    assert_eq!(tb.gbps, 40.0);
    assert_eq!(tb.interface.as_deref(), Some("bridge0"));

    let sample_wifi_only = r#"
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	media: autoselect
	status: active
"#;
    assert_eq!(parse_macos_ifconfig_link(sample_wifi_only), None);
}

#[test]
fn env_override_parsing_and_config_lookup() {
    assert_eq!(parse_env_link_gbps("25"), Some(25.0));
    assert_eq!(parse_env_link_gbps(" 100.0 "), Some(100.0));
    assert_eq!(parse_env_link_gbps("2.5"), Some(2.5));
    assert_eq!(parse_env_link_gbps("0"), None);
    assert_eq!(parse_env_link_gbps("-10"), None);
    assert_eq!(parse_env_link_gbps("NaN"), None);
    assert_eq!(parse_env_link_gbps(""), None);

    let cfg_on = DisaggRouterConfig::from_env_lookup(|k| {
        (k == ENV_PROTECT_ACTIVE_DECODE).then(|| "true".to_string())
    });
    assert!(cfg_on.protect_active_decode);

    let cfg_off = DisaggRouterConfig::from_env_lookup(|_| None);
    assert!(!cfg_off.protect_active_decode);
}

// ---------------------------------------------------------------------------
// Break-even physics & routing policy tests
// ---------------------------------------------------------------------------

#[test]
fn hzhs_state_size_and_exact_break_even_threshold_math() {
    let router = DisaggRouter::default();
    assert_eq!(router.state_bytes(0), 62 * 1024 * 1024);
    assert_eq!(router.state_bytes(8_192), 62 * 1024 * 1024 + 53_760 * 8_192);

    // For local=2000 tok/s vs peer=15000 tok/s:
    // On 1 Gbps (100 MB/s effective), KV wire cost is 0.5376 ms/tok > prefill savings 0.4333 ms/tok.
    assert_eq!(
        router.raw_break_even_prompt_tokens(1.0, 2_000.0, 15_000.0),
        None
    );

    // On 10 / 100 / 200 Gbps, verify raw break-even N strictly satisfies the inequality while N-1 does not.
    for speed in [10.0, 100.0, 200.0] {
        let n = router
            .raw_break_even_prompt_tokens(speed, 2_000.0, 15_000.0)
            .expect("finite break-even on >=10 Gbps");
        let saved_n = router.prefill_saved_ms(n, 2_000.0, 15_000.0);
        let xfer_n = router.transfer_ms(n, speed);
        assert!(
            saved_n > xfer_n + router.config().min_net_gain_ms,
            "at N={n} on {speed} Gbps: saved={saved_n} must exceed xfer={xfer_n}+250"
        );
        let saved_prev = router.prefill_saved_ms(n - 1, 2_000.0, 15_000.0);
        let xfer_prev = router.transfer_ms(n - 1, speed);
        assert!(
            saved_prev <= xfer_prev + router.config().min_net_gain_ms,
            "at N-1={} on {speed} Gbps: saved={saved_prev} must not exceed xfer={xfer_prev}+250",
            n - 1
        );
    }
}

#[test]
fn break_even_routing_across_1_10_100_200_gbps() {
    let router = DisaggRouter::default();
    let local_tps = 2_000.0;
    let peer_tps = 15_000.0;

    // 1. Short prompt (512 tok) ALWAYS stays local on every link speed.
    for speed in [1.0, 10.0, 100.0, 200.0] {
        let decision = router.route_request(
            &RouteRequest {
                prompt_tokens: 512,
                local_prefix_hit_ratio: 0.0,
            },
            &local_node(speed, local_tps, 0),
            &[prefill_peer("spark-0", speed, peer_tps)],
        );
        assert!(
            matches!(
                decision,
                RouteDecision::Local {
                    reason: LocalReason::PromptBelowThreshold,
                    ..
                }
            ),
            "512 tok must stay local on {speed} Gbps, got {decision:?}"
        );
    }

    // 2. 8K prompt stays local on 1 Gbps, disaggregates on 10 / 100 / 200 Gbps.
    let d_8k_1g = router.route_request(
        &RouteRequest {
            prompt_tokens: 8_192,
            local_prefix_hit_ratio: 0.0,
        },
        &local_node(1.0, local_tps, 0),
        &[prefill_peer("spark-0", 1.0, peer_tps)],
    );
    assert!(
        matches!(
            d_8k_1g,
            RouteDecision::Local {
                reason: LocalReason::BelowBreakEven,
                ..
            }
        ),
        "8K prompt must stay local on 1 Gbps, got {d_8k_1g:?}"
    );

    for speed in [10.0, 100.0, 200.0] {
        let d_8k = router.route_request(
            &RouteRequest {
                prompt_tokens: 8_192,
                local_prefix_hit_ratio: 0.0,
            },
            &local_node(speed, local_tps, 0),
            &[prefill_peer("spark-0", speed, peer_tps)],
        );
        match d_8k {
            RouteDecision::Disaggregate {
                peer_id,
                reason,
                metrics,
                ..
            } => {
                assert_eq!(peer_id, "spark-0");
                assert_eq!(reason, DisaggReason::BreakEvenGain);
                assert!(metrics.net_gain_ms > DEFAULT_MIN_NET_GAIN_MS);
                assert_eq!(metrics.effective_link_gbps, speed);
            }
            other => panic!("8K prompt must disaggregate on {speed} Gbps, got {other:?}"),
        }
    }

    // 3. 32K prompt disaggregates on 10 / 100 / 200 Gbps (and respects bottleneck min(local, peer)).
    for speed in [10.0, 100.0, 200.0] {
        let d_32k = router.route_request(
            &RouteRequest {
                prompt_tokens: 32_768,
                local_prefix_hit_ratio: 0.0,
            },
            &local_node(speed, local_tps, 0),
            &[prefill_peer("dgx-0", speed, peer_tps)],
        );
        assert!(
            matches!(
                d_32k,
                RouteDecision::Disaggregate {
                    reason: DisaggReason::BreakEvenGain,
                    ..
                }
            ),
            "32K prompt must disaggregate on {speed} Gbps, got {d_32k:?}"
        );
    }

    // Bottleneck check: local has 100G NIC, peer only has 1G NIC -> bottleneck is 1G -> stays local.
    let d_bottleneck = router.route_request(
        &RouteRequest {
            prompt_tokens: 8_192,
            local_prefix_hit_ratio: 0.0,
        },
        &local_node(100.0, local_tps, 0),
        &[prefill_peer("slow-nic-peer", 1.0, peer_tps)],
    );
    assert!(matches!(
        d_bottleneck,
        RouteDecision::Local {
            reason: LocalReason::BelowBreakEven,
            ..
        }
    ));
}

#[test]
fn local_prefix_cache_hit_pins_local_even_at_32k_on_200_gbps() {
    let router = DisaggRouter::new(DisaggRouterConfig {
        protect_active_decode: true,
        ..DisaggRouterConfig::default()
    });
    let decision = router.route_request(
        &RouteRequest {
            prompt_tokens: 32_768,
            local_prefix_hit_ratio: 0.40,
        },
        &local_node(200.0, 2_000.0, 4),
        &[prefill_peer("dgx-0", 200.0, 25_000.0)],
    );
    assert_eq!(
        decision,
        RouteDecision::Local {
            reason: LocalReason::PrefixCacheHit,
            best_candidate: None,
        }
    );
}

#[test]
fn contract_mismatch_refuses_disaggregation_cleanly() {
    let router = DisaggRouter::new(DisaggRouterConfig {
        protect_active_decode: true,
        ..DisaggRouterConfig::default()
    });
    let req = RouteRequest {
        prompt_tokens: 16_384,
        local_prefix_hit_ratio: 0.0,
    };
    let local = local_node(100.0, 2_000.0, 4);

    // Different checkpoint_sha256.
    let mut bad_ckpt = prefill_peer("peer-bad-ckpt", 100.0, 20_000.0);
    bad_ckpt.contract.checkpoint_sha256 = "ckpt_sha256_different".into();
    assert_eq!(
        router.route_request(&req, &local, &[bad_ckpt]),
        RouteDecision::Local {
            reason: LocalReason::ContractMismatch,
            best_candidate: None,
        }
    );

    // Different ple_sha256.
    let mut bad_ple = prefill_peer("peer-bad-ple", 100.0, 20_000.0);
    bad_ple.contract.ple_sha256 = "ple_sha256_v2".into();
    assert_eq!(
        router.route_request(&req, &local, &[bad_ple]),
        RouteDecision::Local {
            reason: LocalReason::ContractMismatch,
            best_candidate: None,
        }
    );

    // Different adapter_sha256.
    let mut bad_adapter = prefill_peer("peer-bad-adapter", 100.0, 20_000.0);
    bad_adapter.contract.adapter_sha256 = "adapter_sha256_lora_x".into();
    assert_eq!(
        router.route_request(&req, &local, &[bad_adapter]),
        RouteDecision::Local {
            reason: LocalReason::ContractMismatch,
            best_candidate: None,
        }
    );

    // Empty local checkpoint digest never matches even if peer is also empty.
    let mut empty_local = local.clone();
    empty_local.contract.checkpoint_sha256.clear();
    let mut empty_peer = prefill_peer("peer-empty", 100.0, 20_000.0);
    empty_peer.contract.checkpoint_sha256.clear();
    assert_eq!(
        router.route_request(&req, &empty_local, &[empty_peer]),
        RouteDecision::Local {
            reason: LocalReason::ContractMismatch,
            best_candidate: None,
        }
    );
}

#[test]
fn decode_isolation_offloads_when_active_decode_seqs_busy_on_10g_plus() {
    let req = RouteRequest {
        prompt_tokens: 4_096,
        local_prefix_hit_ratio: 0.0,
    };
    // Peer has equal prefill throughput (1.0x < 1.35x), so pure break-even would stay local.
    let peers = [prefill_peer("peer-equal", 10.0, 2_000.0)];

    // Default (protect_active_decode = false): stays local.
    let default_router = DisaggRouter::default();
    assert_eq!(
        default_router.route_request(&req, &local_node(10.0, 2_000.0, 2), &peers),
        RouteDecision::Local {
            reason: LocalReason::InsufficientSpeedup,
            best_candidate: None,
        }
    );

    // Enabled (protect_active_decode = true) with active_decode_seqs == 2 on 10 Gbps: offloads!
    let iso_router = DisaggRouter::new(DisaggRouterConfig {
        protect_active_decode: true,
        ..DisaggRouterConfig::default()
    });
    match iso_router.route_request(&req, &local_node(10.0, 2_000.0, 2), &peers) {
        RouteDecision::Disaggregate {
            peer_id,
            reason,
            metrics,
            ..
        } => {
            assert_eq!(peer_id, "peer-equal");
            assert_eq!(reason, DisaggReason::DecodeIsolation);
            assert_eq!(metrics.effective_link_gbps, 10.0);
        }
        other => panic!("expected DecodeIsolation offload, got {other:?}"),
    }

    // Active decode seqs == 1 (< 2): stays local.
    assert_eq!(
        iso_router.route_request(&req, &local_node(10.0, 2_000.0, 1), &peers),
        RouteDecision::Local {
            reason: LocalReason::InsufficientSpeedup,
            best_candidate: None,
        }
    );

    // Link == 1 Gbps (< 10 Gbps): stays local even with active_decode_seqs == 3.
    let slow_peers = [prefill_peer("peer-1g", 1.0, 2_000.0)];
    assert_eq!(
        iso_router.route_request(&req, &local_node(1.0, 2_000.0, 3), &slow_peers),
        RouteDecision::Local {
            reason: LocalReason::InsufficientSpeedup,
            best_candidate: None,
        }
    );
}

#[test]
fn multi_peer_selection_picks_highest_net_gain_and_skips_unhealthy() {
    let router = DisaggRouter::default();
    let req = RouteRequest {
        prompt_tokens: 16_384,
        local_prefix_hit_ratio: 0.0,
    };
    let local = local_node(100.0, 2_000.0, 0);

    let mut unhealthy_fast = prefill_peer("dgx-down", 200.0, 50_000.0);
    unhealthy_fast.healthy = false;
    let medium = prefill_peer("spark-10g", 10.0, 12_000.0);
    let fastest = prefill_peer("dgx-100g", 100.0, 22_000.0);

    match router.route_request(&req, &local, &[unhealthy_fast, medium, fastest]) {
        RouteDecision::Disaggregate {
            peer_id, reason, ..
        } => {
            assert_eq!(peer_id, "dgx-100g");
            assert_eq!(reason, DisaggReason::BreakEvenGain);
        }
        other => panic!("expected dgx-100g disaggregation, got {other:?}"),
    }
}

#[test]
fn disagg_routing_summary_json_exposes_link_policy_and_thresholds() {
    let router = DisaggRouter::default();
    let link = DetectedLink {
        gbps: 10.0,
        source: LinkSpeedSource::LinuxSysfs,
        interface: Some("enp1s0f0".into()),
    };
    let summary = disagg_routing_summary_for(&router, &link, 2_000.0, 15_000.0);

    assert_eq!(summary["nic_link_gbps"], 10.0);
    assert_eq!(summary["link_source"], "linux_sysfs");
    assert_eq!(summary["link_interface"], "enp1s0f0");
    assert_eq!(summary["state_model"]["fixed_state_bytes"], 65_011_712);
    assert_eq!(summary["state_model"]["kv_bytes_per_tok"], 53_760);
    assert_eq!(summary["policy"]["local_prefix_hit_floor"], 0.25);
    assert_eq!(summary["policy"]["min_prompt_tokens"], 4_096);
    assert_eq!(summary["policy"]["min_net_gain_ms"], 250.0);
    assert!(summary["break_even_prompt_tokens"]["by_link_gbps"]["1"].is_null());
    assert_eq!(
        summary["break_even_prompt_tokens"]["by_link_gbps"]["10"],
        4_096
    );
    assert_eq!(
        summary["break_even_prompt_tokens"]["by_link_gbps"]["100"],
        4_096
    );
    assert_eq!(
        summary["break_even_prompt_tokens"]["by_link_gbps"]["200"],
        4_096
    );
    assert_eq!(summary["break_even_prompt_tokens"]["local_link"], 4_096);
}
