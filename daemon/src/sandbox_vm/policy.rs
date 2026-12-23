// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Policy, fail-closed caller admission, resource ceilings, and CLI argument
//! construction for `/v1/sandbox`.

use super::{
    generate_id, parse_bool, parse_csv, refuse, sanitize_id, DEFAULT_CPUS, DEFAULT_DISK_MB,
    DEFAULT_MEMORY_MB, HARD_MAX_CPUS, HARD_MAX_DISK_MB, HARD_MAX_MEMORY_MB, MAX_ALLOW_HOSTS,
    MAX_ZT_SERVICES, MIN_DISK_MB, MIN_MEMORY_MB, VMM_OVERHEAD_MB,
};
use crate::table::Standing;
use crate::zap::Response;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Returns true if `host` names a loopback, RFC1918 LAN, link-local, metadata,
/// CGNAT, ULA, or local domain target that a sandbox must never reach.
pub fn is_private_or_local_host(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() {
        return true;
    }
    let host_only = if trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err() {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let lower = host_only.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".zt")
        || lower.ends_with(".lan")
        || lower == "host.docker.internal"
    {
        return true;
    }
    if let Ok(ip) = host_only.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| is_private_or_local_host(&v4.to_string()))
            }
        };
    }
    false
}

#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    pub max_cpus: u32,
    pub max_memory_mb: u64,
    pub max_disk_mb: u64,
    pub max_sandboxes: usize,
    pub allow_public_net: bool,
    pub allowed_principals: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub zt_identity: Option<PathBuf>,
    pub zt_controller: Option<String>,
    pub kernel: Option<PathBuf>,
    pub rootfs: Option<PathBuf>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            max_cpus: 8,
            max_memory_mb: 8192,
            max_disk_mb: 32768,
            max_sandboxes: 16,
            allow_public_net: false,
            allowed_principals: vec![
                "hanzo/hanzo-cloud".into(),
                "admin/hanzo-cloud".into(),
                "hanzo/cloud".into(),
                "admin/cloud".into(),
            ],
            allowed_audiences: vec!["hanzo-cloud".into()],
            zt_identity: None,
            zt_controller: None,
            kernel: None,
            rootfs: None,
        }
    }
}

impl SandboxPolicy {
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let def = Self::default();
        let max_cpus = get("HANZO_SANDBOX_MAX_CPUS")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .map(|c| c.clamp(1, HARD_MAX_CPUS))
            .unwrap_or(def.max_cpus);
        let max_memory_mb = get("HANZO_SANDBOX_MAX_MEMORY_MB")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|m| m.clamp(MIN_MEMORY_MB, HARD_MAX_MEMORY_MB))
            .unwrap_or(def.max_memory_mb);
        let max_disk_mb = get("HANZO_SANDBOX_MAX_DISK_MB")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|d| d.clamp(MIN_DISK_MB, HARD_MAX_DISK_MB))
            .unwrap_or(def.max_disk_mb);
        let max_sandboxes = get("HANZO_SANDBOX_MAX_COUNT")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, 128))
            .unwrap_or(def.max_sandboxes);
        let allow_public_net = parse_bool(get("HANZO_SANDBOX_ALLOW_PUBLIC_NET"));
        let env_principals = parse_csv(get("HANZO_SANDBOX_ALLOWED_PRINCIPALS"));
        let env_audiences = parse_csv(get("HANZO_SANDBOX_ALLOWED_AUDIENCES"));
        let path_opt = |k: &str| {
            get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        Self {
            max_cpus,
            max_memory_mb,
            max_disk_mb,
            max_sandboxes,
            allow_public_net,
            allowed_principals: if env_principals.is_empty() {
                def.allowed_principals
            } else {
                env_principals
            },
            allowed_audiences: if env_audiences.is_empty() {
                def.allowed_audiences
            } else {
                env_audiences
            },
            zt_identity: path_opt("HANZO_SANDBOX_ZT_IDENTITY"),
            zt_controller: get("HANZO_SANDBOX_ZT_CONTROLLER")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            kernel: path_opt("HANZO_SANDBOX_KERNEL"),
            rootfs: path_opt("HANZO_SANDBOX_ROOTFS"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCaller {
    pub label: String,
    pub sub: String,
}

/// Fail-closed caller gate for `/v1/sandbox`: requires Cloud's verified machine/service credential.
pub fn admit_caller(standing: &Standing<'_>, policy: &SandboxPolicy) -> Result<ServiceCaller, Response> {
    let p = match standing {
        Standing::Token(p) => *p,
        Standing::Open | Standing::Socket => {
            return Err(refuse(
                401,
                "a verified cloud machine/service credential is required for /v1/sandbox",
            ));
        }
    };
    if p.token_type != "access-token" {
        return Err(refuse(401, "not an access token"));
    }
    if p.class != "application" {
        return Err(refuse(
            403,
            "only a verified cloud machine/service credential may drive /v1/sandbox",
        ));
    }
    if p.imp {
        return Err(refuse(403, "an impersonated token cannot drive /v1/sandbox"));
    }
    if p.acted {
        return Err(refuse(403, "an actor token cannot drive /v1/sandbox"));
    }
    let label = p.label();
    let principal_ok = policy.allowed_principals.iter().any(|allowed| allowed == &label);
    let audience_ok = if !p.azp.is_empty() {
        policy.allowed_audiences.iter().any(|allowed| allowed == &p.azp)
    } else {
        p.aud
            .iter()
            .any(|a| policy.allowed_audiences.iter().any(|allowed| allowed == a))
    };
    if !principal_ok && !audience_ok {
        return Err(refuse(
            403,
            "machine credential is not authorized for /v1/sandbox",
        ));
    }
    Ok(ServiceCaller {
        label,
        sub: p.sub.clone(),
    })
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CreateSandboxReq {
    pub id: Option<String>,
    pub tenant_id: Option<String>,
    pub cpus: Option<u32>,
    pub memory_mb: Option<u64>,
    pub disk_mb: Option<u64>,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub allow_net: bool,
    #[serde(default)]
    pub zt_services: Vec<String>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExecSandboxReq {
    #[serde(default)]
    pub argv: Vec<String>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlan {
    pub id: String,
    pub tenant_id: String,
    pub cpus: u32,
    pub memory_mb: u64,
    pub disk_mb: u64,
    pub persistent: bool,
    pub zt: bool,
    pub allow_net: bool,
    pub zt_services: Vec<String>,
    pub allow_hosts: Vec<String>,
}

impl SandboxPlan {
    pub fn from_req(
        req: &CreateSandboxReq,
        caller: &ServiceCaller,
        policy: &SandboxPolicy,
    ) -> Result<Self, Response> {
        let tenant_id = req
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&caller.label)
            .to_string();
        if tenant_id.len() > 128 || tenant_id.chars().any(char::is_control) {
            return Err(refuse(400, "invalid tenant_id"));
        }
        let id = match req.id.as_deref() {
            Some(raw) => sanitize_id(raw)?,
            None => generate_id(&tenant_id),
        };
        let cpus = req.cpus.unwrap_or(DEFAULT_CPUS);
        if cpus == 0 || cpus > policy.max_cpus {
            return Err(refuse(
                400,
                &format!("cpus must be in 1..={}", policy.max_cpus),
            ));
        }
        let memory_mb = req.memory_mb.unwrap_or(DEFAULT_MEMORY_MB);
        if memory_mb < MIN_MEMORY_MB || memory_mb > policy.max_memory_mb {
            return Err(refuse(
                400,
                &format!("memory_mb must be in {MIN_MEMORY_MB}..={}", policy.max_memory_mb),
            ));
        }
        let disk_mb = req.disk_mb.unwrap_or(DEFAULT_DISK_MB);
        if disk_mb < MIN_DISK_MB || disk_mb > policy.max_disk_mb {
            return Err(refuse(
                400,
                &format!("disk_mb must be in {MIN_DISK_MB}..={}", policy.max_disk_mb),
            ));
        }
        if req.zt_services.len() > MAX_ZT_SERVICES {
            return Err(refuse(400, &format!("at most {MAX_ZT_SERVICES} zt_services allowed")));
        }
        for svc in &req.zt_services {
            if svc.is_empty()
                || svc.starts_with('-')
                || svc.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(refuse(400, &format!("invalid zt_service '{svc}'")));
            }
        }
        if req.allow_hosts.len() > MAX_ALLOW_HOSTS {
            return Err(refuse(400, &format!("at most {MAX_ALLOW_HOSTS} allow_hosts allowed")));
        }
        if !req.allow_net && !req.allow_hosts.is_empty() {
            return Err(refuse(400, "allow_hosts requires allow_net=true"));
        }
        if req.allow_net {
            if !policy.allow_public_net {
                return Err(refuse(
                    403,
                    "public network egress is disabled by host sandbox policy; sandboxes run in --zt dark-network mode",
                ));
            }
            for host in &req.allow_hosts {
                if host.starts_with('-')
                    || host.chars().any(|c| c.is_control() || c.is_whitespace())
                    || is_private_or_local_host(host)
                {
                    return Err(refuse(
                        403,
                        &format!("sandboxes may never reach host, loopback, or LAN target '{host}'"),
                    ));
                }
            }
        }
        let zt = !req.allow_net;
        Ok(Self {
            id,
            tenant_id,
            cpus,
            memory_mb,
            disk_mb,
            persistent: req.persistent,
            zt,
            allow_net: req.allow_net,
            zt_services: req.zt_services.clone(),
            allow_hosts: req.allow_hosts.clone(),
        })
    }

    pub fn reserved_bytes(&self) -> usize {
        (self.memory_mb.saturating_add(VMM_OVERHEAD_MB) as usize).saturating_mul(1024 * 1024)
    }
}

/// Construct exact `hanzo-vm` CLI args for a sibling sandbox microVM.
/// Never passes `--net-tap`, `--mount`, `--expose-host`, or `--allow-absolute-mounts`.
pub fn build_sandbox_args(
    plan: &SandboxPlan,
    kernel: &Path,
    rootfs: &Path,
    policy: &SandboxPolicy,
) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "--stdio".to_string(),
        format!("--cpus={}", plan.cpus),
        format!("--memory={}", plan.memory_mb),
        format!("--disk-size={}", plan.disk_mb),
        format!("--kernel={}", kernel.display()),
        format!("--rootfs={}", rootfs.display()),
    ];
    if plan.persistent {
        args.push(format!("--persist={}", plan.id));
    }
    if plan.zt {
        args.push("--zt".to_string());
        if let Some(ref ident) = policy.zt_identity {
            args.push(format!("--zt-identity={}", ident.display()));
        }
        if let Some(ref ctrl) = policy.zt_controller {
            args.push(format!("--zt-controller={ctrl}"));
        }
        for svc in &plan.zt_services {
            args.push(format!("--zt-service={svc}"));
        }
    } else if plan.allow_net {
        args.push("--allow-net".to_string());
        args.push("--public-only".to_string());
        for host in &plan.allow_hosts {
            args.push(format!("--allow-host={host}"));
        }
    }
    args
}


/// Verified principal synthesized when a caller presents the constant-time
/// service credential stored at `HANZO_SANDBOX_TOKEN_FILE`.
pub fn service_principal() -> crate::auth::Principal {
    crate::auth::Principal {
        owner: "hanzo".into(),
        name: "hanzo-cloud".into(),
        sub: "service:hanzo-cloud".into(),
        aud: vec!["hanzo-cloud".into()],
        azp: "hanzo-cloud".into(),
        token_type: "access-token".into(),
        class: "application".into(),
        scope: "sandbox:manage".into(),
        imp: false,
        acted: false,
        orgs: vec![],
    }
}
