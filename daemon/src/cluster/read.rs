// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `GET /v1/cluster/resources`: the live state of the cluster that `kubectl get` shows, read
//! for a SuperAdmin and for no one else, one kind of one namespace at a time.
//!
//! What may be read is a list, not a rule: Deployments, DaemonSets, ConfigMaps,
//! NetworkPolicies, Roles and ClusterRoles, their bindings, Events and
//! ValidatingAdmissionPolicies with their bindings. Anything else is refused, and Secrets are
//! refused by name before the list is consulted: no spelling of that kind reaches `kubectl`.
//! Every read, and every refusal, is a line in the action ledger written before `kubectl`
//! runs; a read the ledger cannot record is not made.

use super::ClusterCore;
use crate::table::Standing;
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

/// Plural resource name and whether it lives in a namespace.
const READABLE: &[(&str, bool)] = &[
    ("deployments", true),
    ("daemonsets", true),
    ("configmaps", true),
    ("networkpolicies", true),
    ("roles", true),
    ("rolebindings", true),
    ("events", true),
    ("clusterroles", false),
    ("clusterrolebindings", false),
    ("validatingadmissionpolicies", false),
    ("validatingadmissionpolicybindings", false),
];

/// What one reply may carry: a whole cluster's events do not fit a response, so the caller
/// narrows by namespace or name instead.
const LIMIT: usize = 32 << 20;
const TIMEOUT: Duration = Duration::from_secs(30);

/// A read that passed every check: the argument vector `kubectl` runs with.
#[derive(Debug, PartialEq)]
pub(super) struct Plan {
    pub resource: &'static str,
    pub namespace: Option<String>,
    pub name: Option<String>,
}

impl Plan {
    fn args(&self, kubeconfig: &Path) -> Vec<String> {
        let mut a = vec![
            "--kubeconfig".to_string(),
            kubeconfig.display().to_string(),
            "--request-timeout=15s".to_string(),
            "get".to_string(),
            self.resource.to_string(),
        ];
        a.extend(self.name.clone());
        match self.namespace.as_deref() {
            Some("all") => a.push("-A".into()),
            Some(ns) => a.extend(["-n".into(), ns.to_string()]),
            None => {}
        }
        a.extend(["-o".into(), "json".into(), "--show-managed-fields".into()]);
        a
    }

    fn what(&self) -> String {
        format!(
            "{} {} {}",
            self.resource,
            self.namespace.as_deref().unwrap_or("-"),
            self.name.as_deref().unwrap_or("-")
        )
    }
}

/// Why a read was refused.
#[derive(Debug, PartialEq)]
pub(super) enum Refusal {
    /// Not a SuperAdmin with a verified token.
    Standing,
    /// Secrets, in any spelling.
    Secrets,
    /// Not a kind this route reads, or a value that is not a name.
    Invalid(String),
}

impl Refusal {
    fn status(&self) -> u16 {
        match self {
            Refusal::Standing | Refusal::Secrets => 403,
            Refusal::Invalid(_) => 400,
        }
    }

    fn message(&self) -> String {
        match self {
            Refusal::Standing => {
                "reading the cluster is for a SuperAdmin with a verified token".into()
            }
            Refusal::Secrets => "Secrets are never readable here".into(),
            Refusal::Invalid(why) => why.clone(),
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Refusal::Standing => "not_superadmin",
            Refusal::Secrets => "secrets",
            Refusal::Invalid(_) => "invalid",
        }
    }
}

/// SuperAdmin is `owner == "admin"` on a token the issuer's keys verified. A socket
/// caller's own identity, an API key, or an unauthenticated probe stand for no one.
fn superadmin(standing: &Standing) -> bool {
    matches!(standing, Standing::Token(p) if p.is_superadmin())
}

fn param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

/// A namespace: a DNS label, or `all`.
fn namespace(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 63
        && !v.starts_with('-')
        && !v.ends_with('-')
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An object name: DNS subdomain characters and `:`, which ClusterRoles carry
/// (`system:node`). Never a leading `-`: `kubectl` would read it as a flag.
fn object(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 253
        && !v.starts_with('-')
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'))
}

/// Judges a request: who may ask, what for.
pub(super) fn plan(standing: &Standing, target: &str) -> Result<Plan, Refusal> {
    if !superadmin(standing) {
        return Err(Refusal::Standing);
    }
    let kind = param(target, "kind")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if kind.contains("secret") {
        return Err(Refusal::Secrets);
    }
    let Some((resource, namespaced)) = READABLE.iter().find(|(r, _)| *r == kind) else {
        return Err(Refusal::Invalid(format!(
            "kind must be one of {}",
            READABLE
                .iter()
                .map(|(r, _)| *r)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };
    let ns = param(target, "namespace");
    let name = param(target, "name");
    if let Some(n) = name {
        if !object(n) {
            return Err(Refusal::Invalid("name is not an object name".into()));
        }
    }
    let namespace_arg = match (namespaced, ns) {
        (true, None) => {
            return Err(Refusal::Invalid(
                "namespace is required: a name, or `all`".into(),
            ))
        }
        (true, Some(n)) if !namespace(n) => {
            return Err(Refusal::Invalid("namespace is not a namespace name".into()))
        }
        (true, Some("all")) if name.is_some() => {
            return Err(Refusal::Invalid(
                "an object is named inside one namespace, not across all".into(),
            ))
        }
        (true, Some(n)) => Some(n.to_string()),
        (false, Some(_)) => return Err(Refusal::Invalid(format!("{resource} has no namespace"))),
        (false, None) => None,
    };
    Ok(Plan {
        resource,
        namespace: namespace_arg,
        name: name.map(str::to_string),
    })
}

impl ClusterCore {
    /// Answers `GET /resources`. The kubeconfig and `kubectl` come from the caller so a test
    /// can name its own.
    pub(super) async fn read(
        &self,
        who: &str,
        standing: &Standing<'_>,
        req: &Request,
        kubectl: Option<&Path>,
        kubeconfig: &Path,
    ) -> Response {
        if !req.method.eq_ignore_ascii_case("GET") {
            return Response::error(405, "GET /resources");
        }
        let plan = match plan(standing, &req.target) {
            Ok(p) => p,
            Err(r) => {
                let what = if r == Refusal::Secrets {
                    "secrets".to_string()
                } else {
                    param(&req.target, "kind")
                        .unwrap_or("-")
                        .chars()
                        .take(64)
                        .collect()
                };
                self.ledger.record_with(
                    who,
                    "cluster.read.refused",
                    &what,
                    json!({ "reason": r.reason() }),
                );
                return Response::error(r.status(), &r.message());
            }
        };
        // Written before the read: a read the ledger cannot hold does not happen.
        let audit = self.ledger.try_record_with(
            who,
            "cluster.read",
            &plan.what(),
            json!({ "resource": plan.resource, "namespace": plan.namespace, "name": plan.name }),
        );
        if let Err(e) = audit {
            return Response::error(
                503,
                &format!("the read was not made: the ledger refused it: {e}"),
            );
        }
        let Some(kubectl) = kubectl else {
            return Response::error(503, "kubectl is not installed on this host");
        };
        if !kubeconfig.is_file() {
            return Response::error(503, "this host has no kubeconfig");
        }
        let run = tokio::time::timeout(
            TIMEOUT,
            crate::proc::bg_tokio_cmd(kubectl)
                .args(plan.args(kubeconfig))
                .kill_on_drop(true)
                .output(),
        )
        .await;
        match run {
            Ok(Ok(out)) if out.status.success() => {
                if out.stdout.len() > LIMIT {
                    return Response::error(
                        413,
                        "the answer is larger than a reply may be: name a namespace or an object",
                    );
                }
                match serde_json::from_slice::<Value>(&out.stdout) {
                    Ok(v) => Response::json(200, &v),
                    Err(e) => Response::error(502, &format!("kubectl answered no JSON: {e}")),
                }
            }
            Ok(Ok(out)) => Response::error(
                502,
                &format!("kubectl: {}", String::from_utf8_lossy(&out.stderr).trim()),
            ),
            Ok(Err(e)) => Response::error(502, &format!("kubectl did not run: {e}")),
            Err(_) => Response::error(504, "kubectl did not answer in time"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{OrgRef, Principal};
    use crate::cloud::Upstream;
    use crate::ledger::Ledger;
    use crate::table::Reply;
    use std::sync::{Arc, Mutex};

    fn person(owner: &str, role: &str) -> Principal {
        Principal {
            owner: owner.into(),
            name: "z".into(),
            sub: format!("{owner}/z"),
            aud: vec!["hanzo-cli".into()],
            azp: "hanzo-cli".into(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: "openid".into(),
            imp: false,
            acted: false,
            orgs: vec![OrgRef {
                org: owner.into(),
                role: role.into(),
            }],
        }
    }

    fn get(target: &str) -> Request {
        Request {
            method: "GET".into(),
            target: target.into(),
            headers: vec![],
            body: vec![],
        }
    }

    struct Rig {
        dir: tempfile::TempDir,
        core: Arc<ClusterCore>,
    }

    impl Rig {
        fn new() -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
            let upstream: Upstream = Arc::new(Mutex::new(None));
            let core = ClusterCore::new(ledger, upstream);
            Rig { dir, core }
        }

        /// A `kubectl` that writes its arguments beside itself and answers a list.
        fn kubectl(&self) -> std::path::PathBuf {
            let path = self.dir.path().join("kubectl");
            let argv = self.dir.path().join("argv");
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\necho \"$@\" >> {}\nprintf '{{\"kind\":\"List\",\"items\":[]}}'\n",
                    argv.display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn kubeconfig(&self) -> std::path::PathBuf {
            let path = self.dir.path().join("kubeconfig");
            std::fs::write(&path, "apiVersion: v1\n").unwrap();
            path
        }

        fn ran(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.path().join("argv"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        fn ledger(&self) -> Vec<Value> {
            std::fs::read_to_string(self.dir.path().join("ledger"))
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }

        async fn read(&self, standing: Standing<'_>, who: &str, target: &str) -> Response {
            let kubectl = self.kubectl();
            let kubeconfig = self.kubeconfig();
            self.core
                .read(who, &standing, &get(target), Some(&kubectl), &kubeconfig)
                .await
        }
    }

    #[tokio::test]
    async fn a_superadmin_reads_a_deployment_in_any_namespace_and_the_read_is_audited() {
        let rig = Rig::new();
        let admin = person("admin", "owner");
        let r = rig
            .read(
                Standing::Token(&admin),
                "admin/z",
                "/v1/cluster/resources?kind=deployments&namespace=hanzo-build&name=runner",
            )
            .await;
        assert_eq!(r.status, 200);
        let kube = rig.kubeconfig();
        assert_eq!(
            rig.ran(),
            vec![format!(
                "--kubeconfig {} --request-timeout=15s get deployments runner -n hanzo-build -o json --show-managed-fields",
                kube.display()
            )]
        );
        let log = rig.ledger();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0]["action"], "cluster.read");
        assert_eq!(log[0]["who"], "admin/z");
        assert_eq!(log[0]["what"], "deployments hanzo-build runner");
    }

    #[tokio::test]
    async fn every_kind_that_may_be_read_is_read_and_cluster_kinds_take_no_namespace() {
        let rig = Rig::new();
        let admin = person("admin", "owner");
        for (kind, namespaced) in READABLE {
            let target = if *namespaced {
                format!("/v1/cluster/resources?kind={kind}&namespace=all")
            } else {
                format!("/v1/cluster/resources?kind={kind}")
            };
            assert_eq!(
                rig.read(Standing::Token(&admin), "admin/z", &target)
                    .await
                    .status,
                200,
                "{kind}"
            );
            if !namespaced {
                let with = format!("{target}&namespace=hanzo");
                assert_eq!(
                    rig.read(Standing::Token(&admin), "admin/z", &with)
                        .await
                        .status,
                    400,
                    "{kind}"
                );
            }
        }
        let ran = rig.ran();
        assert_eq!(ran.len(), READABLE.len());
        assert!(ran.iter().any(|a| a.contains("get configmaps -A -o json")));
        assert!(ran.iter().any(|a| a.contains("get clusterroles -o json")));
        assert!(ran
            .iter()
            .any(|a| a.contains("get validatingadmissionpolicies -o json")));
    }

    #[tokio::test]
    async fn secrets_are_refused_in_every_spelling_and_kubectl_never_runs() {
        let rig = Rig::new();
        let admin = person("admin", "owner");
        for kind in [
            "secrets",
            "secret",
            "Secrets",
            "SECRET",
            "secrets.v1",
            "secrets,configmaps",
            "configmaps,secrets",
            "deployments,secrets",
            "sec%72ets",
            "%73ecrets",
            "secrets/foo",
        ] {
            for ns in ["all", "kube-system"] {
                let target = format!("/v1/cluster/resources?kind={kind}&namespace={ns}&name=tls");
                let r = rig.read(Standing::Token(&admin), "admin/z", &target).await;
                assert!(
                    matches!(r.status, 400 | 403),
                    "kind={kind} ns={ns} answered {}",
                    r.status
                );
                assert!(
                    kind.contains('%') || r.status == 403,
                    "kind={kind} must be refused as Secrets, not as a bad kind"
                );
            }
        }
        assert!(rig.ran().is_empty(), "kubectl ran: {:?}", rig.ran());
        let log = rig.ledger();
        assert!(log.iter().all(|l| l["action"] == "cluster.read.refused"));
        assert!(log
            .iter()
            .any(|l| l["reason"] == "secrets" && l["what"] == "secrets"));
    }

    #[tokio::test]
    async fn only_a_verified_superadmin_token_reads() {
        let rig = Rig::new();
        let target = "/v1/cluster/resources?kind=configmaps&namespace=hanzo";
        let org_admin = person("hanzo", "admin");
        let owner = person("hanzo", "owner");
        let almost = person("admin2", "owner");
        for (label, who, standing) in [
            ("an org admin", "hanzo/z", Standing::Token(&org_admin)),
            ("an org owner", "hanzo/z", Standing::Token(&owner)),
            ("another owner", "admin2/z", Standing::Token(&almost)),
            ("the machine's socket", "admin/z", Standing::Socket),
            ("an open probe", "admin/z", Standing::Open),
        ] {
            let r = rig.read(standing, who, target).await;
            assert_eq!(r.status, 403, "{label}");
        }
        assert!(rig.ran().is_empty());
        let log = rig.ledger();
        assert_eq!(log.len(), 5);
        assert!(log
            .iter()
            .all(|l| l["action"] == "cluster.read.refused" && l["reason"] == "not_superadmin"));
    }

    #[tokio::test]
    async fn what_is_not_a_kind_or_a_name_is_refused_before_kubectl() {
        let rig = Rig::new();
        let admin = person("admin", "owner");
        for target in [
            "/v1/cluster/resources",
            "/v1/cluster/resources?kind=pods&namespace=hanzo",
            "/v1/cluster/resources?kind=nodes",
            "/v1/cluster/resources?kind=deployments",
            "/v1/cluster/resources?kind=deployments&namespace=",
            "/v1/cluster/resources?kind=deployments&namespace=HANZO",
            "/v1/cluster/resources?kind=deployments&namespace=-A",
            "/v1/cluster/resources?kind=deployments&namespace=a;b",
            "/v1/cluster/resources?kind=deployments&namespace=all&name=x",
            "/v1/cluster/resources?kind=deployments&namespace=hanzo&name=--all-namespaces",
            "/v1/cluster/resources?kind=deployments&namespace=hanzo&name=a%20b",
            "/v1/cluster/resources?kind=deployments&namespace=hanzo&name=a,b",
            "/v1/cluster/resources?kind=clusterroles&name=-o",
        ] {
            let r = rig.read(Standing::Token(&admin), "admin/z", target).await;
            assert_eq!(r.status, 400, "{target}");
        }
        assert!(rig.ran().is_empty());
        let named = rig
            .read(
                Standing::Token(&admin),
                "admin/z",
                "/v1/cluster/resources?kind=clusterroles&name=system:node",
            )
            .await;
        assert_eq!(named.status, 200);
    }

    #[tokio::test]
    async fn a_read_the_ledger_cannot_hold_is_not_made() {
        let rig = Rig::new();
        // A directory where the ledger file would be: appending fails.
        std::fs::create_dir(rig.dir.path().join("ledger")).unwrap();
        let admin = person("admin", "owner");
        let r = rig
            .read(
                Standing::Token(&admin),
                "admin/z",
                "/v1/cluster/resources?kind=events&namespace=hanzo-build",
            )
            .await;
        assert_eq!(r.status, 503);
        assert!(rig.ran().is_empty());
    }

    #[tokio::test]
    async fn the_route_answers_get_only_and_without_kubectl_says_so() {
        let rig = Rig::new();
        let admin = person("admin", "owner");
        let post = Request {
            method: "POST".into(),
            target: "/v1/cluster/resources?kind=events&namespace=hanzo".into(),
            headers: vec![],
            body: vec![],
        };
        let kubeconfig = rig.kubeconfig();
        let r = rig
            .core
            .read(
                "admin/z",
                &Standing::Token(&admin),
                &post,
                None,
                &kubeconfig,
            )
            .await;
        assert_eq!(r.status, 405);
        let r = rig
            .core
            .read(
                "admin/z",
                &Standing::Token(&admin),
                &get("/v1/cluster/resources?kind=events&namespace=hanzo"),
                None,
                &kubeconfig,
            )
            .await;
        assert_eq!(r.status, 503);
        let kubectl = rig.kubectl();
        let none = rig.dir.path().join("absent");
        let r = rig
            .core
            .read(
                "admin/z",
                &Standing::Token(&admin),
                &get("/v1/cluster/resources?kind=events&namespace=hanzo"),
                Some(&kubectl),
                &none,
            )
            .await;
        assert_eq!(r.status, 503);
    }

    #[tokio::test]
    async fn the_subsystem_gates_by_the_standing_it_is_given() {
        use crate::table::Subsystem;
        let rig = Rig::new();
        let sub = super::super::ClusterSub {
            core: rig.core.clone(),
            prefix: "/v1/cluster",
            name: "cluster",
        };
        let target = "/v1/cluster/resources?kind=secrets&namespace=hanzo";
        let admin = person("admin", "owner");
        let Reply::Whole(r) = sub
            .frame_for("admin/z", Standing::Token(&admin), get(target))
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(r.status, 403);
        let Reply::Whole(r) = sub
            .frame(
                "admin/z",
                get("/v1/cluster/resources?kind=configmaps&namespace=hanzo"),
            )
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(r.status, 403, "the plain frame has no token behind it");
    }
}
