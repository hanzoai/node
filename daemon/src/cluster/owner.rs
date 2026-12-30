// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Immutable launch interlock, never an assertion about an external VM's health.

use std::ffi::OsStr;

#[cfg(target_os = "linux")]
const PIN: &str = "/etc/hanzo/k3s-owner.sha256";
#[cfg(target_os = "linux")]
const LOCK: &str = "/etc/hanzo/k3s-supervisor.lock";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    Local,
    External,
    Invalid,
    #[cfg(target_os = "linux")]
    Reserved,
}

impl Owner {
    pub(super) fn from_env() -> Self {
        let configured = Self::parse(
            std::env::var_os("HANZO_K3S_VM_OWNER").as_deref(),
            std::env::var_os("HANZO_K3S_VM").as_deref(),
            std::env::var_os("HANZO_K3S_VM_ENABLED").as_deref(),
        );
        #[cfg(target_os = "linux")]
        let configured = configured.with_reservation(std::path::Path::new("/"));
        configured
    }

    // This can only deny control. Existence does not prove any external
    // process is running. A rollback which loses the environment must never
    // re-enable direct discovery while a supervisor is provisioned.
    #[cfg(target_os = "linux")]
    fn with_reservation(self, root: &std::path::Path) -> Self {
        use std::{fs::symlink_metadata, io::ErrorKind::NotFound};
        if self != Self::Local {
            return self;
        }
        let dir = root.join("etc/hanzo");
        match symlink_metadata(dir) {
            Err(e) if e.kind() == NotFound => return self,
            Ok(m) if m.is_dir() => {}
            _ => return Self::Reserved,
        }
        for path in [PIN, LOCK] {
            match symlink_metadata(root.join(&path[1..])) {
                Err(e) if e.kind() == NotFound => {}
                _ => return Self::Reserved,
            }
        }
        self
    }

    fn parse(mode: Option<&OsStr>, direct: Option<&OsStr>, alias: Option<&OsStr>) -> Self {
        match mode {
            None => Self::Local,
            Some(owner)
                if owner == "external"
                    && direct == Some(OsStr::new("0"))
                    && alias.is_none_or(|v| v == "0") =>
            {
                Self::External
            }
            Some(_) => Self::Invalid,
        }
    }

    pub(super) fn check_ha_reload(self, direct: bool) -> Result<(), String> {
        if direct {
            return Err("HA upgrade held: daemon reload can interrupt a local K3s guest".into());
        }
        match self {
            Self::Local | Self::External => Ok(()),
            _ => Err("HA upgrade held: K3s ownership is unresolved".into()),
        }
    }

    pub(super) fn hold(self) -> Option<&'static str> {
        match self {
            Self::Local => None,
            #[cfg(target_os = "linux")]
            Self::Reserved => Some("K3s VM ownership reserved or unverifiable; check /etc/hanzo k3s-owner.sha256 and k3s-supervisor.lock before local control"),
            Self::External => Some("external K3s VM owner; local lifecycle control disabled"),
            Self::Invalid => Some("invalid HANZO_K3S_VM_OWNER or conflicting direct VM settings; local lifecycle control disabled"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ha_reload_holds_direct_and_ambiguous_guest_ownership() {
        assert!(Owner::Local.check_ha_reload(true).is_err());
        assert!(Owner::External.check_ha_reload(true).is_err());
        for direct in [false, true] {
            assert!(Owner::Invalid.check_ha_reload(direct).is_err());
            #[cfg(target_os = "linux")]
            assert!(Owner::Reserved.check_ha_reload(direct).is_err());
        }
        assert!(Owner::Local.check_ha_reload(false).is_ok());
        assert!(Owner::External.check_ha_reload(false).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reservation_survives_lost_environment_without_claiming_ownership() {
        use std::{fs, os::unix::fs::symlink};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join("etc/hanzo");
        let local = Owner::parse(None, Some(OsStr::new("1")), None);
        assert_eq!(local.with_reservation(root), Owner::Local);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(local.with_reservation(root), Owner::Local);
        for name in [PIN, LOCK] {
            let file = root.join(&name[1..]);
            fs::write(&file, []).unwrap();
            let observed = local.with_reservation(root);
            assert_eq!(observed, Owner::Reserved);
            assert!(observed.hold().unwrap().contains("k3s-supervisor.lock"));
            assert_eq!(Owner::External.with_reservation(root), Owner::External);
            assert_eq!(Owner::Invalid.with_reservation(root), Owner::Invalid);
            fs::remove_file(&file).unwrap();
            symlink("missing", &file).unwrap();
            assert_eq!(local.with_reservation(root), Owner::Reserved);
            fs::remove_file(file).unwrap();
            assert_eq!(observed, Owner::Reserved);
            assert_eq!(local.with_reservation(root), Owner::Local);
        }
        fs::remove_dir(&dir).unwrap();
        symlink("missing", dir).unwrap();
        assert_eq!(local.with_reservation(root), Owner::Reserved);
    }

    #[test]
    fn only_absent_owner_allows_local_control() {
        let off = Some(OsStr::new("0"));
        let on = Some(OsStr::new("1"));
        let external = Some(OsStr::new("external"));
        assert_eq!(Owner::parse(None, on, None), Owner::Local);
        assert_eq!(Owner::parse(None, None, None), Owner::Local);
        assert_eq!(Owner::parse(external, off, None), Owner::External);
        assert_eq!(Owner::parse(external, off, off), Owner::External);
        for (mode, direct, alias) in [
            (external, None, None),
            (external, on, None),
            (external, off, on),
            (Some(OsStr::new("")), off, None),
            (Some(OsStr::new("external ")), off, None),
            (Some(OsStr::new("auto")), off, None),
        ] {
            assert_eq!(Owner::parse(mode, direct, alias), Owner::Invalid);
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(
                Owner::parse(Some(OsStr::from_bytes(&[255])), off, None),
                Owner::Invalid
            );
        }
    }
}

#[cfg(test)]
impl super::ClusterCore {
    pub(crate) fn held_fixture(
        root: &std::path::Path,
        ledger: std::sync::Arc<crate::ledger::Ledger>,
        upstream: crate::cloud::Upstream,
        invalid: bool,
    ) -> std::sync::Arc<Self> {
        use super::{Env, SystemVm, VmNode};
        use crate::system_vm::{SystemVmConfig, SystemVmHost};
        use std::sync::Arc;
        let mut env = Env::machine(root.join("kubeconfig"));
        env.root = root.join("node");
        env.run = Arc::new(|_| panic!("unexpected manager call"));
        env.load = Arc::new(|| panic!("unexpected vm-node reconciliation"));
        let vm = VmNode::new(ledger.clone(), env);
        let direct = SystemVm::with_host(
            ledger.clone(),
            SystemVmConfig {
                enabled: true,
                boot_cmd: Some("fixture".into()),
                ..Default::default()
            },
            SystemVmHost {
                home: root.join("system"),
                vmm: Arc::new(|| panic!("unexpected VM lookup")),
                reserve: Arc::new(|_, _| panic!("unexpected memory admission")),
                check_ownership: true,
            },
        );
        let mut core = Self::with_vms(ledger, upstream, direct, vm);
        Arc::get_mut(&mut core).unwrap().owner = if invalid {
            Owner::Invalid
        } else {
            Owner::External
        };
        core
    }
}

#[cfg(test)]
#[tokio::test]
async fn external_owner_blocks_launch_adoption_restart_and_stop_on_both_aliases() {
    use super::*;
    for invalid in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let upstream: Upstream = Arc::new(StdMutex::new(Some("127.0.0.1:1".parse().unwrap())));
        let core = ClusterCore::held_fixture(
            tmp.path(),
            Arc::new(Ledger::open(tmp.path().join("ledger"))),
            upstream.clone(),
            invalid,
        );
        tokio::join!(core.autostart_if_enabled(), core.boot_vm_node());
        assert!(!core.is_ready());
        let status = core.status().await;
        assert_eq!(status["state"], "unverified");
        assert_eq!(status["capabilities"]["system_vm"], false);
        assert_eq!(
            status["driver"],
            if invalid { "invalid" } else { "external" }
        );
        for prefix in ["/v1/cluster", "/v1/k3s"] {
            for action in ["up", "down"] {
                let post = |body| Request {
                    method: "POST".into(),
                    target: format!("{prefix}/{action}"),
                    headers: vec![],
                    body,
                };
                for body in [
                    "",
                    r#"{"mode":"auto"}"#,
                    r#"{"mode":"vm-k3s"}"#,
                    r#"{"mode":"vm-node"}"#,
                    r#"{"mode":"vm-node","restart":true}"#,
                    r#"{"mode":"native-k3s"}"#,
                    r#"{"mode":"cloud-host"}"#,
                    r#"{"mode":"tasksd","restart":true}"#,
                ] {
                    let reply = core
                        .handle(
                            prefix,
                            "fixture",
                            &Standing::Socket,
                            post(body.as_bytes().to_vec()),
                        )
                        .await;
                    assert_eq!(reply.status, 409, "{prefix}/{action} {body}");
                }
            }
            ClusterSub {
                core: core.clone(),
                prefix,
                name: "cluster",
            }
            .stop()
            .await;
        }
        assert_eq!(core.down("lifecycle").await.status, 409);
        assert!(!core.system_vm.is_active());
        assert!(upstream.lock().unwrap().is_some());
        assert!(!tmp.path().join("system").exists());
    }
}

// Offline qualification only. No supervisor or service-manager calls in production.
#[cfg(all(target_os = "linux", test))]
mod proof;
