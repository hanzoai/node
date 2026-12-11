// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Read-only unified fleet inventory for `hanzod` (`GET /v1/node/inventory`).
//!
//! Combines native accelerator services (`enso`, `zen`, `kai`), Kubernetes
//! control-plane/workload inspection, and in-process Quasar HA status using
//! pure Rust (zero bash, `systemctl`, or `kubectl` subprocesses):
//! - Native Linux systemd inspection via unit-file presence and `/proc/<pid>/cgroup`.
//! - Async Tokio TCP/HTTP `/health` probes with bounded timeouts.
//! - Native kubeconfig YAML parsing (`serde_yaml`), API TCP reachability probe,
//!   `/proc/<pid>/cgroup` `kubepods.slice` container/pod discovery, and optional
//!   direct HTTP pod listing (never exposing credentials, keys, or tokens).

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PROBE_TIMEOUT: Duration = Duration::from_millis(600);

#[derive(Debug, Clone)]
pub struct NativeServiceSpec {
    pub name: &'static str,
    pub unit: String,
    pub endpoint: String,
    pub health_path: &'static str,
}

#[derive(Debug, Clone)]
pub struct InventoryConfig {
    pub native_services: Vec<NativeServiceSpec>,
    pub kubeconfig_candidates: Vec<PathBuf>,
    pub k8s_namespace: String,
    pub k8s_api_override: Option<String>,
    pub k8s_bearer_token: Option<String>,
    pub systemd_unit_dirs: Vec<PathBuf>,
    pub proc_root: PathBuf,
}

impl InventoryConfig {
    pub fn from_env() -> Self {
        let env_or = |key: &str, default: &str| -> String {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        let home = dirs::home_dir().unwrap_or_default();
        let mut kubeconfig_candidates = Vec::new();
        if let Ok(kc) = std::env::var("KUBECONFIG") {
            for part in std::env::split_paths(&kc) {
                if !part.as_os_str().is_empty() {
                    kubeconfig_candidates.push(part);
                }
            }
        }
        kubeconfig_candidates.push(home.join(".kube").join("hanzo.yaml"));
        kubeconfig_candidates.push(home.join(".kube").join("config"));
        kubeconfig_candidates.push(PathBuf::from("/etc/rancher/k3s/k3s.yaml"));

        let k8s_api_override = std::env::var("HANZO_INVENTORY_K8S_API")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let k8s_bearer_token = std::env::var("HANZO_INVENTORY_K8S_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        Self {
            native_services: vec![
                NativeServiceSpec {
                    name: "enso",
                    unit: env_or("HANZO_INVENTORY_ENSO_UNIT", "hanzo-local-enso.service"),
                    endpoint: env_or("HANZO_INVENTORY_ENSO_ADDR", "127.0.0.1:8080"),
                    health_path: "/health",
                },
                NativeServiceSpec {
                    name: "zen",
                    unit: env_or("HANZO_INVENTORY_ZEN_UNIT", "hanzo-local-zen.service"),
                    endpoint: env_or("HANZO_INVENTORY_ZEN_ADDR", "127.0.0.1:8081"),
                    health_path: "/health",
                },
                NativeServiceSpec {
                    name: "kai",
                    unit: env_or("HANZO_INVENTORY_KAI_UNIT", "hanzo-local-kai.service"),
                    endpoint: env_or("HANZO_INVENTORY_KAI_ADDR", "127.0.0.1:8082"),
                    health_path: "/health",
                },
            ],
            kubeconfig_candidates,
            k8s_namespace: env_or("HANZO_INVENTORY_K8S_NAMESPACE", "hanzo"),
            k8s_api_override,
            k8s_bearer_token,
            systemd_unit_dirs: vec![
                home.join(".config").join("systemd").join("user"),
                PathBuf::from("/etc/systemd/system"),
                PathBuf::from("/usr/lib/systemd/system"),
            ],
            proc_root: PathBuf::from("/proc"),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NativeServiceReport {
    pub name: String,
    pub kind: &'static str,
    pub unit: String,
    pub unit_installed: bool,
    pub systemd_state: &'static str,
    pub pids: Vec<u32>,
    pub endpoint: String,
    pub health_path: &'static str,
    pub reachable: bool,
    pub healthy: bool,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocalKubePod {
    pub uid: String,
    pub qos_class: String,
    pub containers: usize,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KubeApiPod {
    pub namespace: String,
    pub name: String,
    pub phase: String,
    pub ready: bool,
    pub node: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KubeconfigSummary {
    pub path: String,
    pub current_context: Option<String>,
    pub cluster_name: Option<String>,
    pub api_server: Option<String>,
    pub auth_mode: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct KubernetesReport {
    pub kubeconfig: Option<String>,
    pub kubeconfig_exists: bool,
    pub current_context: Option<String>,
    pub cluster_name: Option<String>,
    pub api_server: Option<String>,
    pub auth_mode: &'static str,
    pub api_reachable: bool,
    pub api_latency_ms: Option<u64>,
    pub k3s_systemd_state: &'static str,
    pub namespace: String,
    pub local_pods: Vec<LocalKubePod>,
    pub api_workloads: Option<Vec<KubeApiPod>>,
}

#[derive(Debug, Clone, Default)]
pub struct ProcCgroupIndex {
    pub unit_pids: BTreeMap<String, Vec<u32>>,
    pub kube_pods: Vec<LocalKubePod>,
}

/// Extract a systemd `.service` unit name from a `/proc/<pid>/cgroup` line.
pub fn parse_systemd_unit_from_cgroup(cgroup_text: &str) -> Option<String> {
    for line in cgroup_text.lines() {
        let path = line.rsplit_once(':').map(|(_, p)| p).unwrap_or(line).trim();
        for seg in path.split('/').rev() {
            if seg.ends_with(".service") && !seg.is_empty() {
                return Some(seg.to_string());
            }
        }
    }
    None
}

/// Extract `(pod_uid, qos_class, container_id)` from a Kubernetes `kubepods.slice` cgroup line.
pub fn parse_kubepod_from_cgroup(cgroup_text: &str) -> Option<(String, String, String)> {
    for line in cgroup_text.lines() {
        let path = line.rsplit_once(':').map(|(_, p)| p).unwrap_or(line).trim();
        if !path.contains("kubepods") {
            continue;
        }
        let mut qos = "guaranteed".to_string();
        let mut pod_uid: Option<String> = None;
        let mut container_id = String::new();
        for seg in path.split('/') {
            if seg.contains("burstable") {
                qos = "burstable".to_string();
            } else if seg.contains("besteffort") {
                qos = "besteffort".to_string();
            }
            if let Some(idx) = seg.find("-pod") {
                let rest = &seg[idx + 4..];
                let raw_uid = rest.strip_suffix(".slice").unwrap_or(rest);
                if !raw_uid.is_empty() {
                    pod_uid = Some(raw_uid.replace('_', "-"));
                }
            } else if let Some(rest) = seg.strip_prefix("pod") {
                let raw_uid = rest.strip_suffix(".slice").unwrap_or(rest);
                if raw_uid.len() >= 16 {
                    pod_uid = Some(raw_uid.replace('_', "-"));
                }
            }
            if seg.starts_with("cri-containerd-") || seg.starts_with("docker-") || seg.starts_with("crio-") {
                container_id = seg
                    .strip_suffix(".scope")
                    .unwrap_or(seg)
                    .to_string();
            }
        }
        if let Some(uid) = pod_uid {
            return Some((uid, qos, container_id));
        }
    }
    None
}

/// Scan `<proc_root>/<pid>/cgroup` once to index active systemd units and local k8s pods.
pub fn scan_proc_cgroups(proc_root: &Path) -> ProcCgroupIndex {
    let mut unit_pids: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut pod_map: BTreeMap<String, (String, BTreeSet<String>, Vec<u32>)> = BTreeMap::new();

    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return ProcCgroupIndex::default();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(cg) = std::fs::read_to_string(entry.path().join("cgroup")) else {
            continue;
        };
        if let Some(unit) = parse_systemd_unit_from_cgroup(&cg) {
            unit_pids.entry(unit).or_default().push(pid);
        }
        if let Some((uid, qos, cid)) = parse_kubepod_from_cgroup(&cg) {
            let rec = pod_map
                .entry(uid)
                .or_insert_with(|| (qos, BTreeSet::new(), Vec::new()));
            if !cid.is_empty() {
                rec.1.insert(cid);
            }
            rec.2.push(pid);
        }
    }

    for pids in unit_pids.values_mut() {
        pids.sort_unstable();
    }
    let kube_pods = pod_map
        .into_iter()
        .map(|(uid, (qos_class, containers, mut pids))| {
            pids.sort_unstable();
            LocalKubePod {
                uid,
                qos_class,
                containers: containers.len().max(1),
                pids,
            }
        })
        .collect();

    ProcCgroupIndex {
        unit_pids,
        kube_pods,
    }
}

/// Parse kubeconfig YAML safely without exposing certificates, keys, or tokens.
pub fn parse_kubeconfig_yaml(path: &Path, yaml_str: &str) -> Option<KubeconfigSummary> {
    let doc: serde_yaml::Value = serde_yaml::from_str(yaml_str).ok()?;
    let current_context = doc
        .get("current-context")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let mut cluster_name: Option<String> = None;
    let mut user_name: Option<String> = None;
    if let Some(contexts) = doc.get("contexts").and_then(|v| v.as_sequence()) {
        for ctx in contexts {
            let name = ctx.get("name").and_then(|v| v.as_str());
            if current_context.is_none() || name == current_context.as_deref() {
                if let Some(inner) = ctx.get("context") {
                    cluster_name = inner.get("cluster").and_then(|v| v.as_str()).map(str::to_string);
                    user_name = inner.get("user").and_then(|v| v.as_str()).map(str::to_string);
                }
                break;
            }
        }
    }

    let mut api_server: Option<String> = None;
    if let Some(clusters) = doc.get("clusters").and_then(|v| v.as_sequence()) {
        for cl in clusters {
            let name = cl.get("name").and_then(|v| v.as_str());
            if cluster_name.is_none() || name == cluster_name.as_deref() {
                if let Some(srv) = cl
                    .get("cluster")
                    .and_then(|c| c.get("server"))
                    .and_then(|v| v.as_str())
                {
                    api_server = Some(srv.trim().to_string());
                    if cluster_name.is_none() {
                        cluster_name = name.map(str::to_string);
                    }
                    break;
                }
            }
        }
    }

    let mut auth_mode = "none";
    if let Some(users) = doc.get("users").and_then(|v| v.as_sequence()) {
        for u in users {
            let name = u.get("name").and_then(|v| v.as_str());
            if user_name.is_none() || name == user_name.as_deref() {
                if let Some(info) = u.get("user") {
                    if info.get("client-certificate-data").is_some()
                        || info.get("client-certificate").is_some()
                    {
                        auth_mode = "client-cert";
                    } else if info.get("token").is_some() {
                        auth_mode = "bearer-token";
                    }
                }
                break;
            }
        }
    }

    Some(KubeconfigSummary {
        path: path.display().to_string(),
        current_context,
        cluster_name,
        api_server,
        auth_mode,
    })
}

/// Extract `host:port` from an HTTP(S) URL for direct TCP reachability probing.
pub fn url_to_host_port(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else {
        return None;
    };
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    if authority.starts_with('[') {
        if authority.contains("]:") {
            return Some(authority.to_string());
        }
        return Some(format!("{authority}:{default_port}"));
    }
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        Some(format!("{authority}:{default_port}"))
    }
}

fn unit_file_exists(unit_dirs: &[PathBuf], unit: &str) -> bool {
    unit_dirs.iter().any(|dir| dir.join(unit).is_file())
}

async fn probe_http_health(endpoint: &str, health_path: &str) -> (bool, bool, Option<u16>, Option<u64>) {
    let started = Instant::now();
    let Ok(Ok(mut stream)) = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(endpoint)).await
    else {
        return (false, false, None, None);
    };
    let req = format!(
        "GET {health_path} HTTP/1.1\r\nHost: {endpoint}\r\nUser-Agent: hanzod-inventory\r\nConnection: close\r\n\r\n"
    );
    if tokio::time::timeout(PROBE_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return (true, false, None, Some(started.elapsed().as_millis() as u64));
    }
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(PROBE_TIMEOUT, stream.read(&mut buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let latency = started.elapsed().as_millis() as u64;
    let status = std::str::from_utf8(&buf[..n])
        .ok()
        .and_then(|s| s.lines().next())
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    let healthy = status.is_some_and(|code| (200..500).contains(&code));
    (true, healthy, status, Some(latency))
}

async fn probe_tcp_open(addr: &str) -> (bool, Option<u64>) {
    let started = Instant::now();
    match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => (true, Some(started.elapsed().as_millis() as u64)),
        _ => (false, None),
    }
}

/// Parse a Kubernetes `PodList` JSON response into compact read-only pod summaries.
pub fn parse_k8s_pod_list_json(val: &Value) -> Vec<KubeApiPod> {
    let mut out = Vec::new();
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        let meta = item.get("metadata");
        let status = item.get("status");
        let spec = item.get("spec");
        let name = meta
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let namespace = meta
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        let phase = status
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_string();
        let ready = status
            .and_then(|s| s.get("conditions"))
            .and_then(Value::as_array)
            .is_some_and(|conds| {
                conds.iter().any(|c| {
                    c.get("type").and_then(Value::as_str) == Some("Ready")
                        && c.get("status").and_then(Value::as_str) == Some("True")
                })
            });
        let node = spec
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .map(str::to_string);
        out.push(KubeApiPod {
            namespace,
            name,
            phase,
            ready,
            node,
        });
    }
    out
}

async fn fetch_k8s_api_pods_http(
    api_server: &str,
    namespace: &str,
    bearer: Option<&str>,
) -> Option<Vec<KubeApiPod>> {
    // Only issue direct unverified-TLS-free HTTP requests (or authenticated HTTPS
    // when a trusted CA + bearer token is configured) to avoid hanging on self-signed
    // mTLS kubeconfig endpoints.
    let base = api_server.trim_end_matches('/');
    if !base.starts_with("http://") && bearer.is_none() {
        return None;
    }
    let url = format!("{base}/api/v1/namespaces/{namespace}/pods");
    let token = bearer.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(800))
            .build();
        let mut req = agent.get(&url);
        if let Some(tok) = token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req.call().ok()?;
        let body: Value = resp.into_json().ok()?;
        Some(parse_k8s_pod_list_json(&body))
    })
    .await
    .ok()
    .flatten()
}

/// Collect the complete read-only unified fleet inventory for this node.
pub async fn collect_inventory(
    cfg: &InventoryConfig,
    hostname: &str,
    ha_status: Option<Value>,
) -> Value {
    let proc_root = cfg.proc_root.clone();
    let cgroups = tokio::task::spawn_blocking(move || scan_proc_cgroups(&proc_root))
        .await
        .unwrap_or_default();

    // Probe all native accelerator services concurrently.
    let mut probe_handles = Vec::with_capacity(cfg.native_services.len());
    for svc in &cfg.native_services {
        let endpoint = svc.endpoint.clone();
        let health_path = svc.health_path;
        probe_handles.push(tokio::spawn(async move {
            probe_http_health(&endpoint, health_path).await
        }));
    }
    let mut native_reports = Vec::with_capacity(cfg.native_services.len());
    for (svc, handle) in cfg.native_services.iter().zip(probe_handles) {
        let (reachable, healthy, http_status, latency_ms) =
            handle.await.unwrap_or((false, false, None, None));
        let pids = cgroups.unit_pids.get(&svc.unit).cloned().unwrap_or_default();
        let installed = unit_file_exists(&cfg.systemd_unit_dirs, &svc.unit);
        let systemd_state = if !pids.is_empty() {
            "active"
        } else if installed {
            "inactive"
        } else {
            "not-found"
        };
        native_reports.push(NativeServiceReport {
            name: svc.name.to_string(),
            kind: "native_accelerator",
            unit: svc.unit.clone(),
            unit_installed: installed,
            systemd_state,
            pids,
            endpoint: svc.endpoint.clone(),
            health_path: svc.health_path,
            reachable,
            healthy,
            http_status,
            latency_ms,
        });
    }

    // Native Kubernetes inspection (kubeconfig YAML + TCP reachability + cgroup pods + optional API query).
    let mut kc_summary: Option<KubeconfigSummary> = None;
    for cand in &cfg.kubeconfig_candidates {
        if cand.is_file() {
            if let Ok(raw) = std::fs::read_to_string(cand) {
                kc_summary = parse_kubeconfig_yaml(cand, &raw);
                if kc_summary.is_some() {
                    break;
                }
            }
        }
    }
    let api_server = cfg
        .k8s_api_override
        .clone()
        .or_else(|| kc_summary.as_ref().and_then(|s| s.api_server.clone()));
    let (api_reachable, api_latency_ms) = match api_server.as_deref().and_then(url_to_host_port) {
        Some(hp) => probe_tcp_open(&hp).await,
        None => (false, None),
    };
    let k3s_active = cgroups.unit_pids.contains_key("k3s.service")
        || cgroups.unit_pids.contains_key("k3s-agent.service");
    let k3s_installed = unit_file_exists(&cfg.systemd_unit_dirs, "k3s.service")
        || unit_file_exists(&cfg.systemd_unit_dirs, "k3s-agent.service");
    let k3s_systemd_state = if k3s_active {
        "active"
    } else if k3s_installed {
        "inactive"
    } else {
        "not-found"
    };

    let api_workloads = if api_reachable {
        match api_server.as_deref() {
            Some(srv) => {
                fetch_k8s_api_pods_http(srv, &cfg.k8s_namespace, cfg.k8s_bearer_token.as_deref())
                    .await
            }
            None => None,
        }
    } else {
        None
    };

    let k8s_report = KubernetesReport {
        kubeconfig: kc_summary.as_ref().map(|s| s.path.clone()),
        kubeconfig_exists: kc_summary.is_some(),
        current_context: kc_summary.as_ref().and_then(|s| s.current_context.clone()),
        cluster_name: kc_summary.as_ref().and_then(|s| s.cluster_name.clone()),
        api_server,
        auth_mode: kc_summary.as_ref().map(|s| s.auth_mode).unwrap_or("none"),
        api_reachable,
        api_latency_ms,
        k3s_systemd_state,
        namespace: cfg.k8s_namespace.clone(),
        local_pods: cgroups.kube_pods,
        api_workloads,
    };

    let native_healthy = native_reports.iter().filter(|s| s.healthy).count();
    let ha_quorum = ha_status
        .as_ref()
        .and_then(|v| v.get("has_quorum"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    json!({
        "ok": true,
        "hostname": hostname,
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "native_services": native_reports,
        "kubernetes": k8s_report,
        "ha": ha_status,
        "summary": {
            "native_services_total": native_reports.len(),
            "native_services_healthy": native_healthy,
            "k8s_api_reachable": k8s_report.api_reachable,
            "k8s_local_pod_count": k8s_report.local_pods.len(),
            "k8s_api_workload_count": k8s_report.api_workloads.as_ref().map(Vec::len),
            "ha_quorum": ha_quorum
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn spawn_mock_http(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        addr
    }

    #[test]
    fn parses_systemd_units_and_kubepods_from_cgroups() {
        assert_eq!(
            parse_systemd_unit_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hanzo-local-enso.service\n"
            )
            .as_deref(),
            Some("hanzo-local-enso.service")
        );
        assert_eq!(
            parse_systemd_unit_from_cgroup("0::/system.slice/k3s.service\n").as_deref(),
            Some("k3s.service")
        );
        assert_eq!(parse_systemd_unit_from_cgroup("0::/init.scope\n"), None);

        let pod = parse_kubepod_from_cgroup(
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pode67019a3_a27f_497a_b67e_92c70dd50258.slice/cri-containerd-021219baf924.scope\n",
        )
        .expect("kubepod parsed");
        assert_eq!(pod.0, "e67019a3-a27f-497a-b67e-92c70dd50258");
        assert_eq!(pod.1, "burstable");
        assert_eq!(pod.2, "cri-containerd-021219baf924");
    }

    #[test]
    fn parses_kubeconfig_without_leaking_credentials() {
        let yaml = r#"
apiVersion: v1
kind: Config
current-context: hanzo-prod
clusters:
- name: hanzo-prod
  cluster:
    certificate-authority-data: c2VjcmV0LWNh
    server: https://127.0.0.1:6443
contexts:
- name: hanzo-prod
  context:
    cluster: hanzo-prod
    user: hanzo-admin
users:
- name: hanzo-admin
  user:
    client-certificate-data: c2VjcmV0LWNlcnQ=
    client-key-data: c2VjcmV0LWtleQ==
"#;
        let summary = parse_kubeconfig_yaml(Path::new("/tmp/hanzo.yaml"), yaml).unwrap();
        assert_eq!(summary.current_context.as_deref(), Some("hanzo-prod"));
        assert_eq!(summary.cluster_name.as_deref(), Some("hanzo-prod"));
        assert_eq!(summary.api_server.as_deref(), Some("https://127.0.0.1:6443"));
        assert_eq!(summary.auth_mode, "client-cert");
        assert_eq!(
            url_to_host_port("https://127.0.0.1:6443").as_deref(),
            Some("127.0.0.1:6443")
        );
        assert_eq!(
            url_to_host_port("http://127.0.0.1").as_deref(),
            Some("127.0.0.1:80")
        );
    }

    #[tokio::test]
    async fn collects_unified_native_accelerator_and_k8s_inventory() {
        let enso_addr = spawn_mock_http("200 OK", r#"{"ok":true}"#).await;
        let zen_addr = spawn_mock_http("200 OK", r#"{"ok":true}"#).await;
        let kai_addr = spawn_mock_http("503 Service Unavailable", r#"{"ok":false}"#).await;
        let k8s_addr = spawn_mock_http(
            "200 OK",
            r#"{"items":[{"metadata":{"name":"sql-0","namespace":"hanzo"},"spec":{"nodeName":"evo"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}"#,
        )
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let unit_dir = tmp.path().join("systemd");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(unit_dir.join("hanzo-local-enso.service"), "[Unit]\n").unwrap();
        std::fs::write(unit_dir.join("hanzo-local-zen.service"), "[Unit]\n").unwrap();
        std::fs::write(unit_dir.join("k3s.service"), "[Unit]\n").unwrap();

        let proc_dir = tmp.path().join("proc");
        std::fs::create_dir_all(proc_dir.join("101")).unwrap();
        std::fs::write(
            proc_dir.join("101/cgroup"),
            "0::/user.slice/hanzo-local-enso.service\n",
        )
        .unwrap();
        std::fs::create_dir_all(proc_dir.join("202")).unwrap();
        std::fs::write(proc_dir.join("202/cgroup"), "0::/system.slice/k3s.service\n").unwrap();
        std::fs::create_dir_all(proc_dir.join("303")).unwrap();
        std::fs::write(
            proc_dir.join("303/cgroup"),
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabcd_1234.slice/cri-containerd-aaa.scope\n",
        )
        .unwrap();

        let kc_path = tmp.path().join("hanzo.yaml");
        std::fs::write(
            &kc_path,
            format!(
                "current-context: local\nclusters:\n- name: local\n  cluster:\n    server: http://{k8s_addr}\ncontexts:\n- name: local\n  context:\n    cluster: local\n    user: u\nusers:\n- name: u\n  user:\n    token: dummy\n"
            ),
        )
        .unwrap();

        let cfg = InventoryConfig {
            native_services: vec![
                NativeServiceSpec {
                    name: "enso",
                    unit: "hanzo-local-enso.service".into(),
                    endpoint: enso_addr,
                    health_path: "/health",
                },
                NativeServiceSpec {
                    name: "zen",
                    unit: "hanzo-local-zen.service".into(),
                    endpoint: zen_addr,
                    health_path: "/health",
                },
                NativeServiceSpec {
                    name: "kai",
                    unit: "hanzo-local-kai.service".into(),
                    endpoint: kai_addr,
                    health_path: "/health",
                },
            ],
            kubeconfig_candidates: vec![kc_path],
            k8s_namespace: "hanzo".into(),
            k8s_api_override: None,
            k8s_bearer_token: None,
            systemd_unit_dirs: vec![unit_dir],
            proc_root: proc_dir,
        };

        let inv = collect_inventory(
            &cfg,
            "dgx",
            Some(json!({"has_quorum": true, "writer_id": "dgx", "term": 272})),
        )
        .await;

        assert_eq!(inv["ok"], true);
        assert_eq!(inv["hostname"], "dgx");
        assert_eq!(inv["summary"]["native_services_total"], 3);
        assert_eq!(inv["summary"]["native_services_healthy"], 2);
        assert_eq!(inv["summary"]["k8s_api_reachable"], true);
        assert_eq!(inv["summary"]["k8s_local_pod_count"], 1);
        assert_eq!(inv["summary"]["k8s_api_workload_count"], 1);
        assert_eq!(inv["summary"]["ha_quorum"], true);

        let svcs = inv["native_services"].as_array().unwrap();
        assert_eq!(svcs[0]["name"], "enso");
        assert_eq!(svcs[0]["systemd_state"], "active");
        assert_eq!(svcs[0]["healthy"], true);
        assert_eq!(svcs[1]["name"], "zen");
        assert_eq!(svcs[1]["systemd_state"], "inactive");
        assert_eq!(svcs[1]["healthy"], true);
        assert_eq!(svcs[2]["name"], "kai");
        assert_eq!(svcs[2]["systemd_state"], "not-found");
        assert_eq!(svcs[2]["healthy"], false);
        assert_eq!(svcs[2]["http_status"], 503);

        assert_eq!(inv["kubernetes"]["k3s_systemd_state"], "active");
        assert_eq!(inv["kubernetes"]["local_pods"][0]["uid"], "abcd-1234");
        assert_eq!(inv["kubernetes"]["api_workloads"][0]["name"], "sql-0");
        assert_eq!(inv["kubernetes"]["api_workloads"][0]["ready"], true);
    }
}
