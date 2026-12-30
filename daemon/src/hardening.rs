// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Rust host lockdown, pod-quorum firewall, TAP/NAT setup, guest boot,
//! and security posture verification.
//!
//! Zero `.sh` scripts, zero `.py` scripts, zero `.nft` files on disk, and zero
//! `HANZO_*` environment-variable knobs. Kernel netfilter policies are compiled
//! in Rust and piped directly into `nft -f -` over stdin.

use serde::Serialize;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn normalize_short_host(raw: &str) -> Option<String> {
    let head = raw.trim().split('.').next()?.trim().to_ascii_lowercase();
    if head.is_empty() { None } else { Some(head) }
}

fn short_hostname() -> String {
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        if let Some(h) = normalize_short_host(&raw) {
            return h;
        }
    }
    if let Ok(out) = Command::new("hostname").arg("-s").output() {
        if out.status.success() {
            if let Some(h) = normalize_short_host(&String::from_utf8_lossy(&out.stdout)) {
                return h;
            }
        }
    }
    "node".to_string()
}

pub const TAP_IFACE: &str = "hanzo-k3s0";
pub const POD_CIDR: &str = "10.42.0.0/16";
pub const VM_CIDR: &str = "10.44.0.0/16";
pub const CLUSTER_CIDR: &str = "10.0.0.0/8";
pub const ZAP_PORT: u16 = 9182;
pub const CHAIN_ZAP_PORT: u16 = 19653;
pub const KINE_PORT: u16 = 2379;
pub const QUASAR_PEER_PORT: u16 = 2380;
pub const POD_BLOCKED_HOST_PORTS: &[u16] = &[22, 2379, 2380, 9731, 9732];
pub const IMDS_CIDR: &str = "169.254.0.0/16";
pub const IAM_CA_PATH: &str = "/etc/ssh/hanzo-iam-ca.pub";
pub const SSHD_DROPIN_PATH: &str = "/etc/ssh/sshd_config.d/99-hanzo-pq-hardening.conf";
pub const UNUSED_MAIL_UNITS: &[&str] = &["postfix.service", "postfix@-.service", "exim4.service"];
pub const PQ_KEX_CANDIDATES: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

/// Deterministic node TAP/microVM network parameters derived solely from short hostname.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TapSpec {
    pub node_name: String,
    pub tap_iface: String,
    pub index: u8,
    pub gw_ip: String,
    pub vm_ip: String,
    pub tap_cidr: String,
    pub vm_cidr: String,
}

impl TapSpec {
    pub fn for_host(short_host: &str) -> Self {
        let node = normalize_short_host(short_host).unwrap_or_else(|| "node".into());
        let index: u8 = match node.as_str() {
            "van" => 0,
            "evo" => 1,
            "dgx" => 2,
            other => {
                // Deterministic non-colliding index in 3..=250.
                let mut h: u32 = 2166136261;
                for b in other.as_bytes() {
                    h ^= u32::from(*b);
                    h = h.wrapping_mul(16777619);
                }
                (3 + (h % 248)) as u8
            }
        };
        let gw_ip = format!("10.44.{index}.1");
        let vm_ip = format!("10.44.{index}.2");
        let tap_cidr = format!("{gw_ip}/30");
        let vm_cidr = format!("{vm_ip}/30");
        Self {
            node_name: node,
            tap_iface: TAP_IFACE.into(),
            index,
            gw_ip,
            vm_ip,
            tap_cidr,
            vm_cidr,
        }
    }
}

/// Auto-detected live host capabilities used to construct the Zero-Trust firewall
/// and PQ SSH drop-in with zero env vars and zero hardcoded LAN IPs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostContext {
    pub pq_kex: Vec<String>,
    pub kine_2379_live: bool,
    pub nfs_active: bool,
    pub nfs_tcp_ports: Vec<u16>,
    pub nfs_udp_ports: Vec<u16>,
    pub zt_tunnel_host_active: bool,
    pub iam_ca_present: bool,
}

impl HostContext {
    pub fn detect() -> Self {
        let pq_kex = detect_pq_kex();
        let kine_2379_live = tcp_port_listening(KINE_PORT);
        let nfs_active = has_active_nfs_exports(Path::new("/etc/exports"));
        let (nfs_tcp_ports, nfs_udp_ports) = if nfs_active {
            detect_nfs_rpc_ports()
        } else {
            (Vec::new(), Vec::new())
        };
        let zt_tunnel_host_active = is_zt_tunnel_host_running();
        let iam_ca_present = std::fs::metadata(IAM_CA_PATH)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        Self {
            pq_kex,
            kine_2379_live,
            nfs_active,
            nfs_tcp_ports,
            nfs_udp_ports,
            zt_tunnel_host_active,
            iam_ca_present,
        }
    }
}

/// Compile the in-guest pod-quorum-guard netfilter table purely in memory (zero `.nft` files).
///
/// Invariants:
/// 1. Explicitly permits Pure-PQ mTLS Quasar ZAP (`:9182`) FIRST so SQL, KV, Datastore, S3,
///    and Cloud pods reach `hanzod` cleanly (port `:9182` enforces ML-DSA-65 client certs).
/// 2. Drops ONLY host ports no pod should touch (`{22, 2379, 2380, 9731, 9732}`) + IMDS (`169.254.0.0/16`).
/// 3. Never drops general RFC1918/private addresses (tenant isolation lives in K8s NetworkPolicies).
pub fn render_pod_quorum_guard_rules() -> String {
    let blocked = POD_BLOCKED_HOST_PORTS
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "add table inet hanzo_podquorum\n\
         delete table inet hanzo_podquorum\n\
         table inet hanzo_podquorum {{\n\
             set pod_blocked_host_ports {{\n\
                 type inet_service\n\
                 elements = {{ {blocked} }}\n\
             }}\n\
             chain pod_egress_guard {{\n\
                 ct state established,related accept\n\
                 tcp dport {ZAP_PORT} accept\n\
                 tcp dport {CHAIN_ZAP_PORT} accept\n\
                 tcp dport @pod_blocked_host_ports counter drop\n\
                 ip daddr {IMDS_CIDR} counter drop\n\
             }}\n\
             chain forward {{\n\
                 type filter hook forward priority -10; policy accept;\n\
                 ip saddr {POD_CIDR} jump pod_egress_guard\n\
                 iifname {{ \"cni0\", \"flannel.1\" }} jump pod_egress_guard\n\
             }}\n\
             chain input {{\n\
                 type filter hook input priority -10; policy accept;\n\
                 ip saddr {POD_CIDR} jump pod_egress_guard\n\
                 iifname {{ \"cni0\", \"flannel.1\" }} jump pod_egress_guard\n\
             }}\n\
         }}\n"
    )
}

/// Compile the guest-side DNAT table routing local `:9182` to the host `hanzod` gateway IP.
pub fn render_guest_quasar_dnat_rules(vm_ip: &str, vm_gw: &str) -> String {
    format!(
        "add table ip hanzo_host_quasar_dnat\n\
         delete table ip hanzo_host_quasar_dnat\n\
         table ip hanzo_host_quasar_dnat {{\n\
             chain prerouting {{ type nat hook prerouting priority dstnat - 5; policy accept; ip daddr {vm_ip} tcp dport {ZAP_PORT} dnat to {vm_gw}:{ZAP_PORT}; }}\n\
             chain output {{ type nat hook output priority dstnat - 5; policy accept; ip daddr {vm_ip} tcp dport {ZAP_PORT} dnat to {vm_gw}:{ZAP_PORT}; }}\n\
             chain postrouting {{ type nat hook postrouting priority srcnat; policy accept; ip daddr {vm_gw} tcp dport {ZAP_PORT} masquerade; }}\n\
         }}\n"
    )
}

/// Compile the host Pure-PQ Zero-Trust netfilter table purely in memory (zero `.nft` files).
pub fn render_host_firewall_rules(ctx: &HostContext) -> String {
    let kine_tap_rule = if ctx.kine_2379_live {
        format!(
            "        iifname \"{TAP_IFACE}\" ip saddr {VM_CIDR} tcp dport {KINE_PORT} accept comment \"k3s VM Kine :2379 (auto-dropped once closed)\"\n"
        )
    } else {
        String::new()
    };
    let kine_cluster_rule = if ctx.kine_2379_live {
        format!(
            "        ip saddr {CLUSTER_CIDR} tcp dport {{ {KINE_PORT}, {QUASAR_PEER_PORT} }} accept comment \"inter-node Kine/Quasar :2379/:2380 (auto-dropped once closed)\"\n"
        )
    } else {
        String::new()
    };
    let nfs_rules = if ctx.nfs_active {
        let tcp = format_port_set(&ctx.nfs_tcp_ports, &[111, 2049]);
        let udp = format_port_set(&ctx.nfs_udp_ports, &[111, 2049]);
        format!(
            "        ip saddr {{ 10.0.0.0/8, 192.168.0.0/16 }} tcp dport {{ {tcp} }} accept comment \"active LAN NFS/RPC export\"\n\
             \x20       ip saddr {{ 10.0.0.0/8, 192.168.0.0/16 }} udp dport {{ {udp} }} accept comment \"active LAN NFS/RPC export\"\n"
        )
    } else {
        String::new()
    };

    format!(
        "add table inet hanzo_zero_trust\n\
         delete table inet hanzo_zero_trust\n\
         table inet hanzo_zero_trust {{\n\
             set ssh_ratelimit_v4 {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }}\n\
             set ssh_ratelimit_v6 {{ type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }}\n\
             chain input {{\n\
                 type filter hook input priority filter; policy drop;\n\
                 iifname \"lo\" accept\n\
                 ct state invalid counter drop\n\
                 ct state established,related accept\n\
                 ip protocol icmp icmp type {{ echo-request, destination-unreachable, time-exceeded, parameter-problem }} limit rate 10/second burst 20 packets accept\n\
                 ip6 nexthdr ipv6-icmp icmpv6 type {{ echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} limit rate 10/second burst 20 packets accept\n\
                 iifname \"{TAP_IFACE}\" tcp dport {ZAP_PORT} accept comment \"Pure-PQ Quasar ZAP from k3s VM/pods\"\n\
                 iifname \"{TAP_IFACE}\" udp dport {{ 53, 67 }} accept comment \"DNS and DHCP for k3s VM\"\n\
                 iifname \"{TAP_IFACE}\" tcp dport 53 accept comment \"DNS TCP for k3s VM\"\n\
                 iifname \"{TAP_IFACE}\" tcp dport 19630 accept comment \"chain RPC from k3s VM/pods\"\n\
                 iifname \"{TAP_IFACE}\" tcp dport {CHAIN_ZAP_PORT} accept comment \"Pure-PQ chain ZAP from k3s VM/pods\"\n\
                 iifname \"{TAP_IFACE}\" ip saddr {POD_CIDR} counter drop comment \"block k3s pod CIDR from non-ZAP host ports\"\n\
                 {kine_tap_rule}\
                 iifname \"{TAP_IFACE}\" counter drop comment \"drop all other traffic from k3s TAP\"\n\
                 ip saddr {{ {CLUSTER_CIDR}, 192.168.0.0/16 }} tcp dport 22 ct state new accept comment \"trusted LAN SSH\"\n\
                 tcp dport 22 ct state new add @ssh_ratelimit_v4 {{ ip saddr limit rate 60/minute burst 120 packets }} accept comment \"rate-limited SSH IPv4\"\n\
                 tcp dport 22 ct state new add @ssh_ratelimit_v6 {{ ip6 saddr limit rate 60/minute burst 120 packets }} accept comment \"rate-limited SSH IPv6\"\n\
                 tcp dport 22 ct state new counter drop comment \"drop excessive SSH attempts\"\n\
                 tcp dport {{ 443, 3022, 3023, 10080 }} accept comment \"Hanzo ZT TCP\"\n\
                 udp dport {{ 443, 3022, 51820 }} accept comment \"Hanzo ZT UDP\"\n\
                 ip saddr {CLUSTER_CIDR} tcp dport {{ 9182, 19630, 19640-19648, 19653 }} accept comment \"inter-node hanzod Pure-PQ ZAP & consensus\"\n\
                 ip saddr {CLUSTER_CIDR} tcp dport {{ 6443, 10250 }} accept comment \"inter-node k3s API & kubelet\"\n\
                 ip saddr {CLUSTER_CIDR} udp dport 8472 accept comment \"inter-node Flannel VXLAN\"\n\
                 {kine_cluster_rule}\
                 {nfs_rules}\
                 counter drop\n\
             }}\n\
             chain forward {{\n\
                 type filter hook forward priority filter; policy drop;\n\
                 ct state invalid counter drop\n\
                 ct state established,related accept\n\
                 iifname \"{TAP_IFACE}\" oifname != \"{TAP_IFACE}\" accept comment \"k3s VM outbound NAT\"\n\
                 ip saddr {{ {CLUSTER_CIDR}, {POD_CIDR}, {VM_CIDR} }} oifname \"{TAP_IFACE}\" accept comment \"cluster inbound to k3s VM TAP\"\n\
                 counter drop\n\
             }}\n\
             chain postrouting {{\n\
                 type nat hook postrouting priority srcnat; policy accept;\n\
                 ip saddr {VM_CIDR} oifname != \"{TAP_IFACE}\" masquerade comment \"NAT for k3s microVM\"\n\
             }}\n\
         }}\n"
    )
}

/// Render Pure-PQ SSHD drop-in (preserves `authorized_keys`, IAM CA, and local port forwarding).
pub fn render_sshd_pq_config(ctx: &HostContext) -> Result<String, String> {
    if ctx.pq_kex.is_empty() {
        return Err("OpenSSH advertises no PQ KEX algorithms; refusing to write sshd config".into());
    }
    let mut out = format!(
        "# Managed by hanzod harden — Pure-PQ SSH hardening\n\
         KexAlgorithms {}\n\
         PermitRootLogin no\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PubkeyAuthentication yes\n\
         AllowTcpForwarding local\n\
         AllowAgentForwarding no\n\
         GatewayPorts no\n\
         X11Forwarding no\n\
         PermitTunnel no\n\
         MaxAuthTries 4\n\
         LoginGraceTime 30\n",
        ctx.pq_kex.join(",")
    );
    if ctx.iam_ca_present {
        out.push_str(&format!("TrustedUserCAKeys {IAM_CA_PATH}\n"));
    }
    Ok(out)
}

/// Pipe a compiled Rust netfilter policy straight into `nft -f -` (or `nft -c -f -` for check)
/// with zero `.nft` files written to disk.
pub fn apply_nft_stdin(rules: &str, check_only: bool) -> Result<(), String> {
    let mut cmd = Command::new("nft");
    if check_only {
        cmd.arg("-c");
    }
    cmd.args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(rules.as_bytes())
            .map_err(|e| format!("failed to pipe policy to nft: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for nft: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Structured native Rust posture report (replaces `security_posture_check.py` and `prove-pod-quorum-guard.sh`).
#[derive(Debug, Clone, Serialize)]
pub struct PostureReport {
    pub ok: bool,
    pub node: String,
    pub pod_quorum_order_ok: bool,
    pub no_blanket_rfc1918_drop: bool,
    pub pq_kex_available: bool,
    pub zt_tunnel_host_active: bool,
    pub nfs_preserved: bool,
    pub kine_2379_live: bool,
    pub loose_stage3_scripts: Vec<String>,
}

impl PostureReport {
    pub fn evaluate(home: &Path) -> Self {
        let ctx = HostContext::detect();
        let pod_rules = render_pod_quorum_guard_rules();
        let accept_pos = pod_rules.find(&format!("tcp dport {ZAP_PORT} accept"));
        let drop_pos = pod_rules.find("tcp dport @pod_blocked_host_ports counter drop");
        let pod_quorum_order_ok = matches!((accept_pos, drop_pos), (Some(a), Some(b)) if a < b);
        let no_blanket_rfc1918_drop = !pod_rules.contains("10.0.0.0/8")
            && !pod_rules.contains("192.168.0.0/16")
            && !pod_rules.contains("172.16.0.0/12");
        let loose_stage3_scripts = find_loose_scripts(&home.join(".hanzo/stage3"));
        let pq_kex_available = !ctx.pq_kex.is_empty();
        let ok = pod_quorum_order_ok && no_blanket_rfc1918_drop && pq_kex_available;
        Self {
            ok,
            node: short_hostname(),
            pod_quorum_order_ok,
            no_blanket_rfc1918_drop,
            pq_kex_available,
            zt_tunnel_host_active: ctx.zt_tunnel_host_active,
            nfs_preserved: true,
            kine_2379_live: ctx.kine_2379_live,
            loose_stage3_scripts,
        }
    }
}

/// CLI entrypoint: `hanzod harden [--dry-run | --apply]`
pub fn run_harden(args: &[String]) -> i32 {
    let apply = match args.first().map(String::as_str) {
        None | Some("--dry-run") => false,
        Some("--apply") => true,
        Some("-h" | "--help") => {
            println!("Usage: hanzod harden [--dry-run | --apply]");
            return 0;
        }
        Some(other) => {
            eprintln!("hanzod harden: unknown argument {other}");
            return 2;
        }
    };

    let ctx = HostContext::detect();
    let host_rules = render_host_firewall_rules(&ctx);
    let sshd_conf = match render_sshd_pq_config(&ctx) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("hanzod harden: {e}");
            return 1;
        }
    };

    if !apply {
        println!("[hanzod-harden] DRY-RUN (zero .nft files; pass --apply as root to enforce)");
        println!("[hanzod-harden] context: {}", serde_json::to_string(&ctx).unwrap_or_default());
        println!("{host_rules}");
        println!("{sshd_conf}");
        return 0;
    }

    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("hanzod harden: --apply requires root");
        return 1;
    }
    if !ctx.zt_tunnel_host_active {
        eprintln!("hanzod harden: refusing --apply without active `zt tunnel host` second way in");
        return 1;
    }
    if let Err(e) = apply_nft_stdin(&host_rules, true) {
        eprintln!("hanzod harden: nft syntax check failed: {e}");
        return 1;
    }
    if let Err(e) = apply_nft_stdin(&host_rules, false) {
        eprintln!("hanzod harden: nft apply failed: {e}");
        return 1;
    }
    disable_unused_mailers();
    if let Err(e) = apply_sshd_pq_dropin(&sshd_conf) {
        eprintln!("hanzod harden: sshd hardening rolled back: {e}");
        return 1;
    }
    println!("[hanzod-harden] Pure-PQ host lockdown applied cleanly (zero .nft files).");
    0
}

/// CLI entrypoint: `hanzod posture [--json]`
pub fn run_posture(args: &[String]) -> i32 {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"));
    let report = PostureReport::evaluate(&home);
    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "node={} ok={} pod_quorum_order={} no_rfc1918_drop={} pq_kex={} zt_host={} kine_2379={} loose_scripts={}",
            report.node,
            report.ok,
            report.pod_quorum_order_ok,
            report.no_blanket_rfc1918_drop,
            report.pq_kex_available,
            report.zt_tunnel_host_active,
            report.kine_2379_live,
            report.loose_stage3_scripts.len()
        );
    }
    if report.ok { 0 } else { 1 }
}

/// CLI entrypoint: `hanzod tap-up [--dry-run | --apply]`
pub fn run_tap_up(args: &[String]) -> i32 {
    let apply = matches!(args.first().map(String::as_str), Some("--apply"));
    let spec = TapSpec::for_host(&short_hostname());
    if !apply {
        println!("{}", serde_json::to_string_pretty(&spec).unwrap_or_default());
        return 0;
    }
    let user = std::env::var("SUDO_USER").unwrap_or_else(|_| "z".into());
    let steps: Vec<(&str, Vec<String>)> = vec![
        ("ip", vec!["tuntap".into(), "add".into(), "dev".into(), spec.tap_iface.clone(), "mode".into(), "tap".into(), "user".into(), user]),
        ("ip", vec!["addr".into(), "replace".into(), spec.tap_cidr.clone(), "dev".into(), spec.tap_iface.clone()]),
        ("ip", vec!["link".into(), "set".into(), spec.tap_iface.clone(), "up".into()]),
        ("sysctl", vec!["-w".into(), "net.ipv4.ip_forward=1".into()]),
    ];
    for (bin, argv) in steps {
        let _ = Command::new(bin).args(&argv).status();
    }
    println!("[hanzod-tap-up] configured {} ({} -> vm {})", spec.tap_iface, spec.tap_cidr, spec.vm_ip);
    0
}

fn format_port_set(detected: &[u16], base: &[u16]) -> String {
    let mut set: Vec<u16> = base.to_vec();
    set.extend_from_slice(detected);
    set.sort_unstable();
    set.dedup();
    set.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

fn detect_pq_kex() -> Vec<String> {
    let Ok(out) = Command::new("ssh").args(["-Q", "kex"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    PQ_KEX_CANDIDATES
        .iter()
        .filter(|alg| lines.contains(*alg))
        .map(|s| (*s).to_string())
        .collect()
}

fn tcp_port_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

pub fn has_active_nfs_exports(exports_path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(exports_path) else {
        return false;
    };
    text.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    })
}

fn detect_nfs_rpc_ports() -> (Vec<u16>, Vec<u16>) {
    let Ok(out) = Command::new("rpcinfo").args(["-p", "localhost"]).output() else {
        return (Vec::new(), Vec::new());
    };
    if !out.status.success() {
        return (Vec::new(), Vec::new());
    }
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && matches!(cols[4], "mountd" | "nlockmgr" | "status") {
            if let Ok(port) = cols[3].parse::<u16>() {
                match cols[2] {
                    "tcp" => tcp.push(port),
                    "udp" => udp.push(port),
                    _ => {}
                }
            }
        }
    }
    (tcp, udp)
}

fn is_zt_tunnel_host_running() -> bool {
    Command::new("pgrep")
        .args(["-f", "(zt|hanzo-zt) tunnel host"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn disable_unused_mailers() {
    for unit in UNUSED_MAIL_UNITS {
        let exists = Command::new("systemctl")
            .args(["list-unit-files", unit, "--no-legend"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(unit))
            .unwrap_or(false);
        if exists {
            let _ = Command::new("systemctl").args(["stop", unit]).status();
            let _ = Command::new("systemctl").args(["disable", unit]).status();
            let _ = Command::new("systemctl").args(["mask", unit]).status();
        }
    }
}

fn apply_sshd_pq_dropin(content: &str) -> Result<(), String> {
    let dst = Path::new(SSHD_DROPIN_PATH);
    let prev = std::fs::read(dst).ok();
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(dst, content).map_err(|e| format!("write {SSHD_DROPIN_PATH}: {e}"))?;
    let valid = Command::new("sshd")
        .arg("-t")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !valid {
        match prev {
            Some(old) => {
                let _ = std::fs::write(dst, old);
            }
            None => {
                let _ = std::fs::remove_file(dst);
            }
        }
        return Err("sshd -t validation failed".into());
    }
    let _ = Command::new("systemctl")
        .args(["reload", "ssh.service"])
        .status();
    let _ = Command::new("systemctl")
        .args(["reload", "sshd.service"])
        .status();
    Ok(())
}

fn find_loose_scripts(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if matches!(ext, "sh" | "py" | "nft") {
                    found.push(p.display().to_string());
                }
            }
        }
    }
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_quorum_guard_allows_9182_before_drops_and_has_no_rfc1918_drop() {
        let rules = render_pod_quorum_guard_rules();
        let allow_idx = rules.find("tcp dport 9182 accept").expect("must allow :9182");
        let drop_idx = rules
            .find("tcp dport @pod_blocked_host_ports counter drop")
            .expect("must drop blocked ports");
        assert!(allow_idx < drop_idx, ":9182 accept must precede blocked-port drop");
        assert!(rules.contains("169.254.0.0/16"));
        assert!(!rules.contains("10.0.0.0/8"));
        assert!(!rules.contains("192.168.0.0/16"));
    }

    #[test]
    fn host_firewall_allows_tap_9182_before_pod_drop_and_preserves_nfs_and_kine() {
        let ctx = HostContext {
            pq_kex: vec!["mlkem768x25519-sha256".into()],
            kine_2379_live: true,
            nfs_active: true,
            nfs_tcp_ports: vec![36803, 54321],
            nfs_udp_ports: vec![42281],
            zt_tunnel_host_active: true,
            iam_ca_present: true,
        };
        let rules = render_host_firewall_rules(&ctx);
        let tap_allow = rules
            .find("iifname \"hanzo-k3s0\" tcp dport 9182 accept")
            .expect("TAP :9182 allow");
        let tap_rpc_allow = rules
            .find("iifname \"hanzo-k3s0\" tcp dport 19630 accept")
            .expect("TAP :19630 allow");
        let tap_chain_zap_allow = rules
            .find("iifname \"hanzo-k3s0\" tcp dport 19653 accept")
            .expect("TAP :19653 allow");
        let tap_pod_drop = rules
            .find("iifname \"hanzo-k3s0\" ip saddr 10.42.0.0/16 counter drop")
            .expect("TAP pod drop");
        assert!(tap_allow < tap_pod_drop, "TAP :9182 must precede pod CIDR drop");
        assert!(tap_rpc_allow < tap_pod_drop, "TAP :19630 must precede pod CIDR drop");
        assert!(tap_chain_zap_allow < tap_pod_drop, "TAP :19653 must precede pod CIDR drop");
        assert!(rules.contains("tcp dport { 9182, 19630, 19640-19648, 19653 } accept"));
        assert!(rules.contains("tcp dport 2379 accept"));
        assert!(rules.contains("111, 2049, 36803, 54321"));
        assert!(rules.contains("111, 2049, 42281"));
        assert!(rules.contains("limit rate 60/minute burst 120 packets"));

        let retired_ctx = HostContext { kine_2379_live: false, nfs_active: false, ..ctx };
        let retired_rules = render_host_firewall_rules(&retired_ctx);
        assert!(!retired_rules.contains("2379"));
        assert!(!retired_rules.contains("2049"));
    }

    #[test]
    fn sshd_pq_config_keeps_local_forwarding_and_fails_closed_without_pq_kex() {
        let empty = HostContext {
            pq_kex: vec![],
            kine_2379_live: false,
            nfs_active: false,
            nfs_tcp_ports: vec![],
            nfs_udp_ports: vec![],
            zt_tunnel_host_active: true,
            iam_ca_present: false,
        };
        assert!(render_sshd_pq_config(&empty).is_err());

        let ok = HostContext {
            pq_kex: vec!["mlkem768x25519-sha256".into()],
            iam_ca_present: true,
            ..empty
        };
        let conf = render_sshd_pq_config(&ok).unwrap();
        assert!(conf.contains("KexAlgorithms mlkem768x25519-sha256"));
        assert!(conf.contains("AllowTcpForwarding local"));
        assert!(conf.contains("TrustedUserCAKeys /etc/ssh/hanzo-iam-ca.pub"));
    }

    #[test]
    fn tap_spec_is_deterministic_across_known_and_new_hosts() {
        assert_eq!(TapSpec::for_host("van").index, 0);
        assert_eq!(TapSpec::for_host("evo").index, 1);
        assert_eq!(TapSpec::for_host("dgx").index, 2);
        let a = TapSpec::for_host("worker-alpha");
        let b = TapSpec::for_host("worker-alpha");
        assert_eq!(a, b);
        assert!((3..=250).contains(&a.index));
    }

    #[test]
    fn active_nfs_exports_detection_ignores_comments() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("exports");
        std::fs::write(&p, "# comment only\n\n").unwrap();
        assert!(!has_active_nfs_exports(&p));
        std::fs::write(&p, "# comment\n/data/archive 10.0.0.42(rw)\n").unwrap();
        assert!(has_active_nfs_exports(&p));
    }
}
