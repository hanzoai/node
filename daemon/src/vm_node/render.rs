// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What hanzod writes for the guest, and the command lines that start it. Every function
//! here is pure: the same configuration gives the same bytes.

use super::config::{Cidr, Config, GUEST_BIN, GUEST_CONFIG, GUEST_OUT};
use super::mirror::Copied;
use serde_yaml::{Mapping, Value};
use std::path::Path;

/// Run by the guest as its one command.
pub const BOOT: &str = include_str!("boot.sh");

/// Hardened leader-election parameters for k3s control-plane components backed by
/// Quasar ZAP (`lease > renew > retry`), preventing transient writer handoffs from
/// terminating the in-process apiserver + kubelet.
pub const K3S_LEADER_ELECT_ARGS: [&str; 3] = [
    "leader-elect-lease-duration=120s",
    "leader-elect-renew-deadline=90s",
    "leader-elect-retry-period=15s",
];

const LEADER_ELECT_CONTROLLERS: [&str; 3] = [
    "kube-controller-manager-arg",
    "kube-scheduler-arg",
    "kube-cloud-controller-manager-arg",
];

/// CLI flags for `k3s server` enforcing hardened leader-election across all three
/// embedded Kubernetes control-plane controllers.
pub fn k3s_leader_elect_cli_args() -> Vec<String> {
    let mut out = Vec::with_capacity(LEADER_ELECT_CONTROLLERS.len() * K3S_LEADER_ELECT_ARGS.len());
    for controller in LEADER_ELECT_CONTROLLERS {
        for arg in K3S_LEADER_ELECT_ARGS {
            out.push(format!("--{controller}={arg}"));
        }
    }
    out
}

fn is_leader_elect_timing_arg(arg: &str) -> bool {
    let stripped = arg.trim_start_matches('-');
    stripped.starts_with("leader-elect-lease-duration=")
        || stripped.starts_with("leader-elect-renew-deadline=")
        || stripped.starts_with("leader-elect-retry-period=")
}

fn merge_leader_elect_args(seeded: &[String]) -> Vec<String> {
    let mut merged: Vec<String> = seeded
        .iter()
        .filter(|arg| !is_leader_elect_timing_arg(arg))
        .cloned()
        .collect();
    merged.extend(K3S_LEADER_ELECT_ARGS.iter().map(|s| (*s).to_string()));
    merged
}

/// The keys taken from the host's own k3s config, once: kubelet and controller tuning, what
/// k3s leaves off, and the names its certificate answers to. Not its addresses, its
/// interface, or its load balancer: those belong to the host.
const SEED_KEYS: [&str; 6] = [
    "kubelet-arg",
    "kube-controller-manager-arg",
    "kube-scheduler-arg",
    "kube-cloud-controller-manager-arg",
    "disable",
    "tls-san",
];

/// Ports only the peers and the pods may reach.
const DATA_PORTS: &str = "5432, 6380, 6381, 8080, 8888, 9333, 18080, 18888, 19333";
/// Ports only the LAN and the pods may reach.
const CONTROL_PORTS: &str = "6443, 10250";
/// Ports no pod may reach on the LAN: the declared control-plane guard.
const PLANE_PORTS: &str = "22, 2379, 3690, 6443, 36900";
/// k3s's pod network.
const PODS: &str = "10.42.0.0/16";

/// The seeded keys in order, each a list.
pub type Seed = Vec<(String, Vec<String>)>;

fn list(key: &str, v: &Value) -> Result<Vec<String>, String> {
    let one = |v: &Value| match v {
        Value::String(s) if !s.is_empty() && !s.chars().any(char::is_control) => Ok(s.clone()),
        _ => Err(format!(
            "{key}: expected non-empty text without control characters"
        )),
    };
    match v {
        Value::Sequence(items) => items.iter().map(one).collect(),
        other => Ok(vec![one(other)?]),
    }
}

fn pick(doc: &str) -> Result<Seed, String> {
    let map = match serde_yaml::from_str::<Value>(doc).map_err(|e| e.to_string())? {
        Value::Mapping(m) => m,
        Value::Null => Mapping::new(),
        _ => return Err("a k3s config is a mapping".into()),
    };
    let mut out = Seed::new();
    for key in SEED_KEYS {
        if let Some(v) = map.get(key) {
            out.push((key.to_string(), list(key, v)?));
        }
    }
    Ok(out)
}

/// The text of the seed file: the allowlisted keys of the host's k3s config `host`, nothing else.
pub fn seed(host: &str) -> Result<String, String> {
    let mut m = Mapping::new();
    for (k, items) in pick(host)? {
        m.insert(
            k.into(),
            Value::Sequence(items.into_iter().map(Value::String).collect()),
        );
    }
    let body = serde_yaml::to_string(&Value::Mapping(m)).map_err(|e| e.to_string())?;
    Ok(format!(
        "# Taken once from the host's k3s config. Only these keys are.\n{body}"
    ))
}

/// The seed file's keys; any other key in it is ignored, so a seed edited by hand adds nothing new.
pub fn read_seed(text: &str) -> Result<Seed, String> {
    pick(text)
}

fn unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = Vec::new();
    for i in items {
        if !seen.contains(&i) {
            seen.push(i);
        }
    }
    seen
}

fn seq(items: Vec<String>) -> Value {
    Value::Sequence(items.into_iter().map(Value::String).collect())
}

fn from_seed<'a>(seed: &'a Seed, key: &str) -> &'a [String] {
    seed.iter()
        .find(|(k, _)| k == key)
        .map_or(&[][..], |(_, v)| v.as_slice())
}

/// Merge configured `datastore` endpoints with all non-loopback cluster Quasar peer
/// endpoints from `HANZO_HA_PEERS` (when present) so `k3s-node` always receives every
/// Quasar peer and transparently fails over while local `hanzod` restarts or upgrades.
pub fn cluster_datastore_endpoints(
    configured: &[String],
    ha_peers_env: Option<&str>,
    quasar_zap_port: u16,
) -> Vec<String> {
    let mut out = Vec::new();
    for ep in configured {
        if !out.contains(ep) {
            out.push(ep.clone());
        }
    }
    if let Some(peers) = ha_peers_env {
        let port = if quasar_zap_port == 0 {
            crate::zap_ws::ZAP_DEFAULT_PORT
        } else {
            quasar_zap_port
        };
        for item in peers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let host_port = item.split_once('@').map_or(item, |(_, hp)| hp).trim();
            let host = host_port.rsplit_once(':').map_or(host_port, |(h, _)| h).trim();
            let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let cand = format!("zap+pq://{ip}:{port}");
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

/// The k3s config of the VM's server. `token` says whether the join token file is placed.
#[allow(dead_code)]
pub fn k3s_config(
    cfg: &Config,
    seed: &Seed,
    copied: &Copied,
    token: bool,
) -> Result<String, String> {
    k3s_config_with_ha_peers(cfg, seed, copied, token, None)
}

/// Pure k3s config renderer that merges `HANZO_HA_PEERS` cluster Quasar endpoints into
/// `datastore-endpoint` so the guest k3s server fails over across all Quasar consensus
/// peers while local `hanzod` reloads.
pub fn k3s_config_with_ha_peers(
    cfg: &Config,
    seed: &Seed,
    copied: &Copied,
    token: bool,
    ha_peers: Option<&str>,
) -> Result<String, String> {
    let ip = cfg.ip().to_string();
    let mut m = Mapping::new();
    let mut put = |k: &str, v: Value| {
        m.insert(k.into(), v);
    };
    put("node-name", cfg.name.clone().into());
    put("node-ip", ip.clone().into());
    put("advertise-address", ip.clone().into());
    let san = [ip.clone(), "127.0.0.1".into(), cfg.net.gw.to_string()]
        .into_iter()
        .chain(cfg.tls_san.iter().cloned())
        .chain(from_seed(seed, "tls-san").iter().cloned());
    put("tls-san", seq(unique(san)));
    let endpoints =
        cluster_datastore_endpoints(&cfg.datastore, ha_peers, crate::zap_ws::ZAP_DEFAULT_PORT);
    put("datastore-endpoint", endpoints.join(",").into());
    if token {
        put("token-file", format!("{GUEST_CONFIG}/token").into());
    }
    put("write-kubeconfig", format!("{GUEST_OUT}/kubeconfig").into());
    put("write-kubeconfig-mode", "0644".into());
    put(
        "disable",
        seq(unique(
            ["traefik".to_string()]
                .into_iter()
                .chain(from_seed(seed, "disable").iter().cloned()),
        )),
    );
    put("flannel-iface", "eth0".into());
    let mut labels = copied.labels.clone();
    labels.extend(cfg.labels.clone());
    if !labels.is_empty() {
        put(
            "node-label",
            seq(labels.iter().map(|(k, v)| format!("{k}={v}")).collect()),
        );
    }
    let taints = unique(
        copied
            .taints
            .iter()
            .chain(&cfg.taints)
            .map(ToString::to_string),
    );
    if !taints.is_empty() {
        put("node-taint", seq(taints));
    }
    let kubelet = from_seed(seed, "kubelet-arg");
    if !kubelet.is_empty() {
        put("kubelet-arg", seq(kubelet.to_vec()));
    }
    for key in LEADER_ELECT_CONTROLLERS {
        put(key, seq(merge_leader_elect_args(from_seed(seed, key))));
    }
    serde_yaml::to_string(&Value::Mapping(m)).map_err(|e| e.to_string())
}

/// `config.yaml` without its `token-file`: the node has joined, and the file is gone.
pub fn without_token(config: &str) -> String {
    let mut out: String = config
        .lines()
        .filter(|l| !l.starts_with("token-file:"))
        .collect::<Vec<_>>()
        .join("\n");
    out.push('\n');
    out
}

fn set(cidrs: &[Cidr]) -> String {
    format!(
        "{{ {} }}",
        cidrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// The guest's own firewall, loaded before k3s starts. Traffic to the host's hostPort and
/// hostNetwork services is routed through the host once the pods live in the VM, so the host's
/// input rules no longer see it: the same intent is stated here.
pub fn guard_rules(cfg: &Config) -> String {
    let peers = cfg
        .peers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let lan = cfg.lan();
    let mut control = format!(
        "\t\tiifname \"lo\" accept\n\t\tip saddr {} accept\n\t\tip saddr {PODS} accept\n",
        set(&lan)
    );
    if !cfg.guard.extra.is_empty() {
        control.push_str(&format!("\t\tip saddr {} accept\n", set(&cfg.guard.extra)));
    }
    control.push_str("\t\tcounter drop\n");
    format!(
        "# hanzod renders this from node.vm; the guest loads it before k3s starts.\n\
         # The data plane answers the peers and the pods only; the control ports answer the\n\
         # LAN and the pods only.\n\
         table inet hanzo_data\n\
         delete table inet hanzo_data\n\
         \n\
         table inet hanzo_data {{\n\
         \tset nodes {{\n\
         \t\ttype ipv4_addr\n\
         \t\telements = {{ {peers} }}\n\
         \t}}\n\
         \n\
         \tchain input {{\n\
         \t\ttype filter hook input priority -10; policy accept;\n\
         \t\ttcp dport {{ {DATA_PORTS} }} jump guard\n\
         \t\ttcp dport {{ {CONTROL_PORTS} }} jump control\n\
         \t}}\n\
         \n\
         \tchain control {{\n\
         {control}\
         \t}}\n\
         \n\
         \tchain guard {{\n\
         \t\tiifname \"lo\" accept\n\
         \t\tip saddr @nodes accept\n\
         \t\tip saddr {PODS} accept\n\
         \t\tcounter drop\n\
         \t}}\n\
         }}\n\
         \n\
         # No pod reaches the control plane on the LAN, whatever policy says: dropped before DNAT.\n\
         table inet hanzo_pod_cp_guard\n\
         delete table inet hanzo_pod_cp_guard\n\
         \n\
         table inet hanzo_pod_cp_guard {{\n\
         \tchain prerouting {{\n\
         \t\ttype filter hook prerouting priority -300; policy accept;\n\
         \t\tip saddr {PODS} ip daddr {} tcp dport {{ {PLANE_PORTS} }} counter drop\n\
         \t}}\n\
         }}\n",
        set(&lan)
    )
}

/// The arguments of `hanzo-vm`, the VM's whole command line after its name.
pub fn vm_args(cfg: &Config, state: &Path) -> Vec<String> {
    let n = &cfg.net;
    let mut net = format!("tap={},mac={},ip={},gw={}", n.tap, n.mac, n.ip, n.gw);
    if let Some(dns) = n.dns {
        net.push_str(&format!(",dns={dns}"));
    }
    let mut a: Vec<String> = [
        "run",
        "--persist",
        &cfg.name,
        "--cpus",
        &cfg.cpus.to_string(),
        "--memory",
        &cfg.memory_mb.to_string(),
        "--disk-size",
        &cfg.root_mb.to_string(),
        "--net",
        &net,
        "--attach",
        &cfg.data.path.display().to_string(),
        "--allow-host-writes",
        "--stop-timeout",
        &cfg.stop_timeout_s.to_string(),
    ]
    .map(String::from)
    .to_vec();
    let mut mount = |host: &Path, guest: &str, write: bool| {
        a.push("--mount".into());
        a.push(format!(
            "{}:{guest}:{}",
            host.display(),
            if write { "rw" } else { "ro" }
        ));
    };
    mount(&state.join("config"), GUEST_CONFIG, false);
    mount(&state.join("out"), GUEST_OUT, true);
    mount(cfg.k3s.parent().unwrap_or(Path::new("/")), GUEST_BIN, false);
    for m in &cfg.mounts {
        mount(&m.host, &m.guest.display().to_string(), m.write);
    }
    a.extend(["--", "/bin/sh", &format!("{GUEST_CONFIG}/boot.sh")].map(String::from));
    a
}

/// The arguments of `systemd-run` that start `vm` as a transient user unit: it outlives hanzod,
/// restarts when it dies, and is given time to stop its guest before it is killed.
pub fn unit_args(cfg: &Config, digest: &str, vm: &Path, state: &Path) -> Vec<String> {
    let mut a: Vec<String> = [
        "--user",
        "--quiet",
        "--unit=hanzo-node",
        "--collect",
        &format!("--description=hanzo-node digest={digest}"),
        "--working-directory=/",
        "--property=Restart=always",
        "--property=RestartSec=5",
        &format!("--property=TimeoutStopSec={}", cfg.stop_timeout_s + 30),
        "--property=KillMode=mixed",
    ]
    .map(String::from)
    .to_vec();
    a.push(vm.display().to_string());
    a.extend(vm_args(cfg, state));
    a
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::config::tests::config;
    use super::*;

    pub const HOST: &str = include_str!("fixtures/host-config.yaml");

    #[test]
    fn the_seed_takes_the_allowlist_from_the_real_host_config() {
        let text = seed(HOST).unwrap();
        assert_eq!(
            text,
            "# Taken once from the host's k3s config. Only these keys are.\n\
             kubelet-arg:\n\
             - max-pods=250\n\
             - eviction-hard=memory.available<4Gi,nodefs.available<20Gi,nodefs.inodesFree<5%,imagefs.available<20Gi\n\
             - eviction-soft=memory.available<8Gi,nodefs.available<40Gi,imagefs.available<40Gi\n\
             - eviction-soft-grace-period=memory.available=1m,nodefs.available=2m,imagefs.available=2m\n\
             - eviction-max-pod-grace-period=60\n\
             kube-controller-manager-arg:\n\
             - leader-elect-lease-duration=60s\n\
             - leader-elect-renew-deadline=45s\n\
             - leader-elect-retry-period=5s\n\
             kube-scheduler-arg:\n\
             - leader-elect-lease-duration=60s\n\
             - leader-elect-renew-deadline=45s\n\
             - leader-elect-retry-period=5s\n\
             kube-cloud-controller-manager-arg:\n\
             - leader-elect-lease-duration=60s\n\
             - leader-elect-renew-deadline=45s\n\
             - leader-elect-retry-period=5s\n\
             tls-san:\n\
             - 198.51.100.2\n\
             - 192.0.2.19\n\
             - 192.0.2.242\n\
             - box\n\
             - box.local\n"
        );
        // The host's addresses, its interface and its balancer stay with the host.
        for host_only in [
            "node-ip",
            "advertise-address",
            "flannel-iface",
            "lb-server-port",
        ] {
            assert!(!text.contains(host_only), "{host_only} was copied");
        }
        // What was seeded reads back the same, and seeding a seed is a fixed point.
        assert_eq!(seed(&text).unwrap(), text);
        assert_eq!(read_seed(&text).unwrap(), pick(HOST).unwrap());
    }

    #[test]
    fn the_seed_refuses_what_is_not_a_list_of_text_and_ignores_the_rest() {
        let more = format!("{HOST}lb-server-port: 6445\ntoken: not-seeded\ndisable: traefik\n");
        let text = seed(&more).unwrap();
        assert!(!text.contains("6445") && !text.contains("not-seeded"));
        assert!(text.contains("disable:\n- traefik\n"));
        assert!(seed("kubelet-arg: [[nested]]").is_err());
        assert!(seed("tls-san:\n  - 5\n").is_err());
        assert!(seed("- a list\n").is_err());
        assert_eq!(
            seed("# only a comment\n").unwrap(),
            "# Taken once from the host's k3s config. Only these keys are.\n{}\n"
        );
    }

    fn copied() -> Copied {
        let mut c = Copied::default();
        c.labels
            .insert("hanzo.ai/storage-tier".into(), "archive".into());
        c.taints
            .push("hanzo.ai/dedicated=infra:NoSchedule".parse().unwrap());
        c
    }

    #[test]
    fn the_k3s_config_golden() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = config(d.path());
        cfg.labels.insert("zone".into(), "lan".into());
        cfg.taints
            .push("hanzo.ai/dedicated=infra:NoSchedule".parse().unwrap());
        let seed = read_seed(&seed(HOST).unwrap()).unwrap();
        let got = k3s_config(&cfg, &seed, &copied(), true).unwrap();
        assert_eq!(
            got,
            "node-name: box-vm\n\
             node-ip: 192.0.2.60\n\
             advertise-address: 192.0.2.60\n\
             tls-san:\n\
             - 192.0.2.60\n\
             - 127.0.0.1\n\
             - 192.0.2.19\n\
             - 198.51.100.2\n\
             - 192.0.2.242\n\
             - box\n\
             - box.local\n\
             datastore-endpoint: zap+pq://192.0.2.19:9999,zap+pq://192.0.2.57:9999,zap+pq://192.0.2.235:9999\n\
             token-file: /etc/hanzo/node/token\n\
             write-kubeconfig: /run/hanzo-out/kubeconfig\n\
             write-kubeconfig-mode: '0644'\n\
             disable:\n\
             - traefik\n\
             flannel-iface: eth0\n\
             node-label:\n\
             - hanzo.ai/storage-tier=archive\n\
             - zone=lan\n\
             node-taint:\n\
             - hanzo.ai/dedicated=infra:NoSchedule\n\
             kubelet-arg:\n\
             - max-pods=250\n\
             - eviction-hard=memory.available<4Gi,nodefs.available<20Gi,nodefs.inodesFree<5%,imagefs.available<20Gi\n\
             - eviction-soft=memory.available<8Gi,nodefs.available<40Gi,imagefs.available<40Gi\n\
             - eviction-soft-grace-period=memory.available=1m,nodefs.available=2m,imagefs.available=2m\n\
             - eviction-max-pod-grace-period=60\n\
             kube-controller-manager-arg:\n\
             - leader-elect-lease-duration=120s\n\
             - leader-elect-renew-deadline=90s\n\
             - leader-elect-retry-period=15s\n\
             kube-scheduler-arg:\n\
             - leader-elect-lease-duration=120s\n\
             - leader-elect-renew-deadline=90s\n\
             - leader-elect-retry-period=15s\n\
             kube-cloud-controller-manager-arg:\n\
             - leader-elect-lease-duration=120s\n\
             - leader-elect-renew-deadline=90s\n\
             - leader-elect-retry-period=15s\n"
        );
        // It is YAML k3s reads back to what was meant: the mode stays text.
        let back: Value = serde_yaml::from_str(&got).unwrap();
        assert_eq!(back["write-kubeconfig-mode"], Value::String("0644".into()));
        // Joined: no token file, and stripping the line from the old text agrees.
        let joined = k3s_config(&cfg, &seed, &copied(), false).unwrap();
        assert!(!joined.contains("token-file"));
        assert_eq!(without_token(&got), joined);
    }

    #[test]
    fn a_bare_config_has_no_labels_taints_or_seed() {
        let d = tempfile::tempdir().unwrap();
        let cfg = config(d.path());
        let got = k3s_config(&cfg, &Seed::new(), &Copied::default(), false).unwrap();
        for absent in ["node-label", "node-taint", "kubelet-arg", "token-file"] {
            assert!(!got.contains(absent), "{absent}");
        }
        assert!(got.contains("tls-san:\n- 192.0.2.60\n- 127.0.0.1\n- 192.0.2.19\n"));
        for controller in LEADER_ELECT_CONTROLLERS {
            assert!(
                got.contains(&format!(
                    "{controller}:\n\
                     - leader-elect-lease-duration=120s\n\
                     - leader-elect-renew-deadline=90s\n\
                     - leader-elect-retry-period=15s\n"
                )),
                "{got}"
            );
        }
    }

    #[test]
    fn leader_elect_args_preserve_extra_flags_and_upgrade_legacy_values() {
        let seeded = vec![
            "node-cidr-mask-size=24".to_string(),
            "leader-elect-lease-duration=60s".to_string(),
            "leader-elect-renew-deadline=45s".to_string(),
            "leader-elect-retry-period=5s".to_string(),
        ];
        assert_eq!(
            merge_leader_elect_args(&seeded),
            vec![
                "node-cidr-mask-size=24",
                "leader-elect-lease-duration=120s",
                "leader-elect-renew-deadline=90s",
                "leader-elect-retry-period=15s",
            ]
        );
        let cli = k3s_leader_elect_cli_args();
        assert_eq!(cli.len(), 9);
        assert!(cli.contains(&"--kube-controller-manager-arg=leader-elect-lease-duration=120s".to_string()));
        assert!(cli.contains(&"--kube-scheduler-arg=leader-elect-renew-deadline=90s".to_string()));
        assert!(cli.contains(&"--kube-cloud-controller-manager-arg=leader-elect-retry-period=15s".to_string()));
    }

    #[test]
    fn the_guard_rules_golden() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = config(d.path());
        let got = guard_rules(&cfg);
        assert_eq!(
            got,
            "# hanzod renders this from node.vm; the guest loads it before k3s starts.\n\
             # The data plane answers the peers and the pods only; the control ports answer the\n\
             # LAN and the pods only.\n\
             table inet hanzo_data\n\
             delete table inet hanzo_data\n\
             \n\
             table inet hanzo_data {\n\
             \tset nodes {\n\
             \t\ttype ipv4_addr\n\
             \t\telements = { 192.0.2.19, 192.0.2.57, 192.0.2.235, 192.0.2.60, 192.0.2.61, 192.0.2.62 }\n\
             \t}\n\
             \n\
             \tchain input {\n\
             \t\ttype filter hook input priority -10; policy accept;\n\
             \t\ttcp dport { 5432, 6380, 6381, 8080, 8888, 9333, 18080, 18888, 19333 } jump guard\n\
             \t\ttcp dport { 6443, 10250 } jump control\n\
             \t}\n\
             \n\
             \tchain control {\n\
             \t\tiifname \"lo\" accept\n\
             \t\tip saddr { 192.0.2.0/24 } accept\n\
             \t\tip saddr 10.42.0.0/16 accept\n\
             \t\tcounter drop\n\
             \t}\n\
             \n\
             \tchain guard {\n\
             \t\tiifname \"lo\" accept\n\
             \t\tip saddr @nodes accept\n\
             \t\tip saddr 10.42.0.0/16 accept\n\
             \t\tcounter drop\n\
             \t}\n\
             }\n\
             \n\
             # No pod reaches the control plane on the LAN, whatever policy says: dropped before DNAT.\n\
             table inet hanzo_pod_cp_guard\n\
             delete table inet hanzo_pod_cp_guard\n\
             \n\
             table inet hanzo_pod_cp_guard {\n\
             \tchain prerouting {\n\
             \t\ttype filter hook prerouting priority -300; policy accept;\n\
             \t\tip saddr 10.42.0.0/16 ip daddr { 192.0.2.0/24 } tcp dport { 22, 2379, 3690, 6443, 36900 } counter drop\n\
             \t}\n\
             }\n"
        );
        assert!(!got.contains("2380"), "retired :2380 must not appear in guest guard rules");
        // A cable network answers the control ports and a chosen LAN replaces the default.
        cfg.guard.extra = vec!["198.51.100.0/24".parse().unwrap()];
        cfg.guard.lan = Some(vec![
            "192.0.2.0/24".parse().unwrap(),
            "203.0.113.0/24".parse().unwrap(),
        ]);
        let more = guard_rules(&cfg);
        assert!(more.contains("\t\tip saddr { 192.0.2.0/24, 203.0.113.0/24 } accept\n\t\tip saddr 10.42.0.0/16 accept\n\t\tip saddr { 198.51.100.0/24 } accept\n\t\tcounter drop\n"));
        assert!(more.contains("ip daddr { 192.0.2.0/24, 203.0.113.0/24 } tcp dport { 22, 2379, 3690, 6443, 36900 } counter drop"));
    }

    #[test]
    fn the_guard_rules_load_into_nft() {
        // `nft -c` parses the ruleset and has the kernel check it without applying it. In a new
        // user and network namespace the kernel can do so without host capabilities.
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("guard.nft");
        let mut cfg = config(d.path());
        cfg.guard.extra = vec!["198.51.100.0/24".parse().unwrap()];
        let rules = guard_rules(&cfg);
        std::fs::write(&file, &rules).unwrap();
        let unshare = super::super::run::system_bin("unshare").expect("util-linux is installed");
        let nft = super::super::run::system_bin("nft").expect("nftables is installed");
        let out = crate::proc::bg_std_cmd(unshare)
            .env("LC_ALL", "C")
            .arg("-Urn")
            .arg(&nft)
            .args(["-c", "-f"])
            .arg(&file)
            .output()
            .unwrap();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            // User mapping may be refused even if unshare itself succeeded.
            if (stderr.starts_with("unshare: unshare failed:")
                || stderr.starts_with("unshare: write failed /proc/self/uid_map:")
                || stderr.starts_with("unshare: write failed /proc/self/gid_map:")
                || stderr.starts_with("unshare: write failed /proc/self/setgroups:"))
                && (stderr.trim_end().ends_with("Operation not permitted")
                    || stderr.trim_end().ends_with("Permission denied"))
            {
                // A sandbox may deny new namespaces. Require the packaged parser
                // to reach the end of the real rules with no earlier errors.
                // A deliberate unmatched brace identifies the final parser position.
                // A generic permission failure or a missing tool cannot pass.
                eprintln!("user namespaces restricted, validating nft syntax: {stderr}");
                assert!(parses_to_end(&nft, &file, &rules));
                assert!(!parses_to_end(
                    &nft,
                    &file,
                    &format!("table inet }}\n{rules}")
                ));
                return;
            }
            panic!("{stderr}");
        }
    }

    fn parses_to_end(nft: &Path, file: &Path, rules: &str) -> bool {
        let input = format!("{}\n}}\n", rules.trim_end());
        let marker = format!("{}:{}:", file.display(), input.lines().count());
        std::fs::write(file, input).unwrap();
        let out = crate::proc::bg_std_cmd(nft)
            .env("LC_ALL", "C")
            .args(["-c", "-f"])
            .arg(file)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        // Some versions also attempt cache initialization after parsing.
        // Only tolerate an explicit netlink denial alongside the required
        // end marker. An error earlier in the rules must still fail.
        let mut errors = stderr.lines().filter(|line| {
            line.contains("Error:")
                && !matches!(
                    *line,
                    "netlink: Error: cache initialization failed: Operation not permitted"
                        | "netlink: Error: cache initialization failed: Permission denied"
                )
        });
        !out.status.success()
            && errors.next().is_some_and(|line| {
                line.starts_with(&marker) && line.contains("Error: syntax error")
            })
            && errors.next().is_none()
    }

    #[test]
    fn the_boot_script_is_posix_sh_and_refuses_what_it_must() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("boot.sh");
        std::fs::write(&file, BOOT).unwrap();
        for sh in ["/bin/sh", "/bin/dash"] {
            if Path::new(sh).is_file() {
                let out = crate::proc::bg_std_cmd(sh)
                    .arg("-n")
                    .arg(&file)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{sh} -n: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
        let lines: Vec<&str> = BOOT.lines().collect();
        let has = |line: &str| lines.iter().any(|l| l.trim_start() == line);
        // The data disk is mounted or the VM stops.
        assert!(has("set -eu"));
        assert!(BOOT.contains("mount -t ext4 -o noatime \"$disk\" \"$hanzo_data\" || die"));
        assert!(has(
            "grep -q \" $hanzo_data ext4 \" /proc/mounts || die \"$hanzo_data is not the data disk\""
        ));
        assert!(BOOT.contains("[ -b \"$disk\" ] || die"));
        assert!(BOOT.contains("mount --bind \"$hanzo_data/kubelet-state\" /var/lib/kubelet || die"));
        assert!(BOOT.contains("mount --bind \"$hanzo_data/log\" /var/log/pods || die"));
        // The guard loads or the VM stops, before k3s starts.
        let nft = BOOT
            .find("nft -f \"$cfg/guard.nft\" || die")
            .expect("the guard is loaded or the VM stops");
        let k3s = BOOT
            .find("/opt/host-bin/k3s server --data-dir \"$hanzo_data\"")
            .expect("k3s runs as a child");
        assert!(nft < k3s && BOOT.find("mount -t ext4").unwrap() < nft);
        // The guest has no modprobe and no mke2fs, and the script calls neither.
        for tool in ["modprobe", "mke2fs", "mkfs", "python"] {
            assert!(
                !lines
                    .iter()
                    .filter(|l| !l.trim_start().starts_with('#'))
                    .any(|l| l.contains(tool)),
                "{tool}"
            );
        }
        // k3s runs with bounded Go heap and aggressive GC before exec.
        let gogc = BOOT
            .find("export GOGC=\"${HANZO_K3S_GOGC:-20}\"")
            .expect("GOGC=20 exported before k3s");
        let memlimit = BOOT
            .find("export GOMEMLIMIT=\"${HANZO_K3S_GOMEMLIMIT:-768MiB}\"")
            .expect("GOMEMLIMIT=768MiB exported before k3s");
        assert!(gogc < k3s && memlimit < k3s);
        // k3s is stopped by the signal, then the mounts are released.
        assert!(BOOT.contains("trap stop TERM INT"));
        assert!(BOOT.contains("kill -TERM \"$k3s\""));
        assert!(BOOT.contains("umount \"$m\""));
        assert!(BOOT.contains("echo -900 > /proc/self/oom_score_adj"));
        // CRI /run/hanzo-vm/zap.sock auto-respawn supervisor loop with stale-socket cleanup and <1s initial backoff.
        assert!(BOOT.contains("ZAP_SOCK=\"${HANZO_VM_ZAP_SOCK:-/run/hanzo-vm/zap.sock}\""));
        assert!(BOOT.contains("supervise_cri()"));
        assert!(BOOT.contains("rm -f \"$ZAP_SOCK\""));
        assert!(BOOT.contains("delay=\"0.2\""));
        let cri = BOOT
            .find("supervise_cri \"$cri_bin\"")
            .expect("CRI supervisor started before k3s");
        assert!(nft < cri && cri < k3s);
    }

    #[test]
    fn cluster_datastore_endpoints_merges_all_quasar_peers_for_zero_downtime_failover() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = config(d.path());
        // Simulate a single-node configured datastore; HA peers supply all 3 consensus nodes.
        cfg.datastore = vec!["zap+pq://192.0.2.19:9999".into()];
        let ha_peers = "dgx@192.0.2.19:9999,evo@192.0.2.57:9999,van@192.0.2.235,bad@127.0.0.1:9999";
        let merged = cluster_datastore_endpoints(&cfg.datastore, Some(ha_peers), 9999);
        assert_eq!(
            merged,
            vec![
                "zap+pq://192.0.2.19:9999",
                "zap+pq://192.0.2.57:9999",
                "zap+pq://192.0.2.235:9999",
            ]
        );
        let rendered = k3s_config_with_ha_peers(&cfg, &Seed::new(), &Copied::default(), false, Some(ha_peers)).unwrap();
        assert!(rendered.contains(
            "datastore-endpoint: zap+pq://192.0.2.19:9999,zap+pq://192.0.2.57:9999,zap+pq://192.0.2.235:9999\n"
        ));
    }

    #[test]
    fn the_vm_command_line_golden() {
        let d = tempfile::tempdir().unwrap();
        let cfg = config(d.path());
        let state = Path::new("/state/node");
        let data = cfg.data.path.display().to_string();
        let share = d.path().join("share").display().to_string();
        let bin = d.path().join("bin").display().to_string();
        let want: Vec<String> = [
            "run",
            "--persist",
            "box-vm",
            "--cpus",
            "8",
            "--memory",
            "28672",
            "--disk-size",
            "16384",
            "--net",
            "tap=hvtap0,mac=52:54:00:13:00:3c,ip=192.0.2.60/24,gw=192.0.2.19,dns=192.0.2.1",
            "--attach",
            &data,
            "--allow-host-writes",
            "--stop-timeout",
            "90",
            "--mount",
            "/state/node/config:/etc/hanzo/node:ro",
            "--mount",
            "/state/node/out:/run/hanzo-out:rw",
            "--mount",
            &format!("{bin}:/opt/host-bin:ro"),
            "--mount",
            &format!("{share}:/srv/share:rw"),
            "--",
            "/bin/sh",
            "/etc/hanzo/node/boot.sh",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(vm_args(&cfg, state), want);
        // No dns, a read-only mount.
        let mut bare = cfg.clone();
        bare.net.dns = None;
        bare.mounts[0].write = false;
        let got = vm_args(&bare, state);
        assert!(got.contains(
            &"tap=hvtap0,mac=52:54:00:13:00:3c,ip=192.0.2.60/24,gw=192.0.2.19".to_string()
        ));
        assert!(got.contains(&format!("{share}:/srv/share:ro")));
    }

    #[test]
    fn the_unit_command_line_golden() {
        let d = tempfile::tempdir().unwrap();
        let cfg = config(d.path());
        let state = Path::new("/state/node");
        let got = unit_args(&cfg, "abc123", Path::new("/opt/bin/hanzo-vm"), state);
        let head: Vec<&str> = got.iter().take(11).map(String::as_str).collect();
        assert_eq!(
            head,
            [
                "--user",
                "--quiet",
                "--unit=hanzo-node",
                "--collect",
                "--description=hanzo-node digest=abc123",
                "--working-directory=/",
                "--property=Restart=always",
                "--property=RestartSec=5",
                "--property=TimeoutStopSec=120",
                "--property=KillMode=mixed",
                "/opt/bin/hanzo-vm",
            ]
        );
        assert_eq!(got[11..], vm_args(&cfg, state)[..]);
        // The stop timeout is the guest's time to stop plus thirty seconds to be killed in.
        let mut slow = cfg.clone();
        slow.stop_timeout_s = 300;
        assert!(unit_args(&slow, "x", Path::new("/v"), state)
            .contains(&"--property=TimeoutStopSec=330".to_string()));
    }
}
